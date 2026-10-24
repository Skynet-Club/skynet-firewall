#!/bin/bash
# 天网哨兵 端到端验证
#
# 用法：sudo scripts/verify.sh
#
# 为什么必须整个脚本以 root 跑：这里的每一步都要动 nftables。
# 不要在里面写 sudo —— 终端工具注入的凭据只对被直接调起的命令生效，
# 脚本内部的 sudo 一律报 "A terminal is required to authenticate"。
#
# 四件事各出一条证据：
#   ① 新连接被挡（无规则 200 → 有规则 000 → 删规则 200）
#   ② 已建立的连接不受影响（关键：ct state new 的意义就在这里）
#   ③ 内核计数器真的在涨（nft 自己记账，不是我们数的）
#   ④ 收尾无残留表

set -uo pipefail

if [ "$(id -u)" != "0" ]; then
    echo "需要 root：sudo $0"
    exit 1
fi

TABLE=fwmon
PORT_NEW=3389      # 场景①：新连接
PORT_LIVE=5900     # 场景②：已建立的长连接
WORK=$(mktemp -d)
SRV_PID=""
CLI_PID=""

cleanup() {
    [ -n "$CLI_PID" ] && kill "$CLI_PID" 2>/dev/null
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
    nft delete table inet "$TABLE" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

pass=0; fail=0
ok()   { echo "  ✓ $1"; pass=$((pass+1)); }
bad()  { echo "  ✗ $1"; fail=$((fail+1)); }

rules() {
    cat > "$WORK/fw.nft" <<EOF
table inet $TABLE {
  chain in {
    type filter hook input priority 0; policy accept;
    tcp dport { $PORT_NEW, $PORT_LIVE } ct state new counter drop
  }
}
EOF
}

# curl 连不上时 -w 本身就输出 000，所以不能再 || echo 000 —— 那会拼成 "000000"，
# 字符串比较永远失败，看起来像"规则没生效"，实际是脚本自己写错了。
http_code() {
    local code
    code=$(curl -s -m 2 -o /dev/null -w "%{http_code}" "http://127.0.0.1:$1/" 2>/dev/null)
    echo "${code:-000}"
}

# 等服务起来（python 启动有快有慢，固定 sleep 会偶发失败）
wait_port() {
    for _ in $(seq 1 25); do
        [ "$(http_code "$1")" != "000" ] && return 0
        sleep 0.3
    done
    return 1
}

echo "=============================================="
echo " 天网哨兵 端到端验证"
echo "=============================================="

# ---------- ① 新连接被挡 ----------
echo
echo "① 新连接（端口 $PORT_NEW）"
python3 -m http.server "$PORT_NEW" --bind 127.0.0.1 >/dev/null 2>&1 &
SRV_PID=$!
wait_port "$PORT_NEW"

before=$(http_code "$PORT_NEW")
[ "$before" = "200" ] && ok "无规则时能连上（HTTP $before）" || bad "无规则时连不上（HTTP $before），靶子没起来"

rules
nft -f "$WORK/fw.nft" && ok "规则已载入" || bad "规则载入失败"

after=$(http_code "$PORT_NEW")
[ "$after" = "000" ] && ok "有规则时连不上（HTTP $after）" || bad "规则没挡住（HTTP $after）"

nft delete table inet "$TABLE" 2>/dev/null
restored=$(http_code "$PORT_NEW")
[ "$restored" = "200" ] && ok "删规则后恢复（HTTP $restored）" || bad "删规则后没恢复（HTTP $restored）"

kill "$SRV_PID" 2>/dev/null; SRV_PID=""
sleep 0.5

# ---------- ③ 内核计数（用同一份规则再跑一次） ----------
echo
echo "③ 内核计数器"
rules
nft -f "$WORK/fw.nft" 2>/dev/null
for _ in 1 2 3 4 5; do curl -s -m 1 -o /dev/null "http://127.0.0.1:$PORT_NEW/" 2>/dev/null; done
sleep 0.3
counted=$(nft list table inet "$TABLE" 2>/dev/null | grep -o 'packets [0-9]*' | head -1 | awk '{print $2}')
if [ -n "$counted" ] && [ "$counted" -ge 5 ]; then
    ok "nft 记到了 $counted 个被挡的包（期望 ≥5）"
else
    bad "计数器没涨（读到 '${counted:-空}'）"
fi

# 程序自己读的必须和 nft 说的一致
helper="$(dirname "$0")/../target/release/fwhelper"
if [ -x "$helper" ]; then
    readback=$("$helper" --dump-counters 2>/dev/null)
    echo "    程序读回：$readback"
    pr=$(echo "$readback" | grep -o 'packets=[0-9]*' | cut -d= -f2)
    if [ "${pr:-0}" = "$counted" ]; then
        ok "程序读回的包数与 nft 一致（$pr）"
    else
        bad "程序读回 $pr，nft 说 $counted —— 解析对不上"
    fi
else
    echo "    （跳过读回校验：找不到 $helper）"
fi
nft delete table inet "$TABLE" 2>/dev/null

# ---------- ② 已建立的连接不受影响 ----------
echo
echo "② 已建立的长连接（端口 $PORT_LIVE）"
cat > "$WORK/srv.py" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(1)
c, _ = s.accept()
try:
    for _ in range(40):
        c.sendall(b"x" * 65536)
        time.sleep(0.25)
except Exception:
    pass
PY
cat > "$WORK/cli.py" <<'PY'
import socket, sys, time
port = int(sys.argv[1]); dur = float(sys.argv[2]); mark = float(sys.argv[3])
c = socket.create_connection(("127.0.0.1", port))
c.settimeout(2.0)
t0 = time.time(); total = 0; at_mark = 0
while time.time() - t0 < dur:
    try:
        d = c.recv(65536)
    except socket.timeout:
        continue
    if not d:
        break
    total += len(d)
    if at_mark == 0 and time.time() - t0 >= mark:
        at_mark = total
print(f"{at_mark} {total}")
PY

python3 "$WORK/srv.py" "$PORT_LIVE" >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.8

# 客户端跑 9 秒，第 3 秒时载入规则
python3 "$WORK/cli.py" "$PORT_LIVE" 9 3 > "$WORK/cli.out" 2>&1 &
CLI_PID=$!
sleep 3

rules
nft -f "$WORK/fw.nft" 2>/dev/null
echo "    （第 3 秒已载入规则，只挡 ct state new）"

wait "$CLI_PID" 2>/dev/null; CLI_PID=""
read -r at_rule end < "$WORK/cli.out" || true
at_rule=${at_rule:-0}; end=${end:-0}

after_rule=$((end - at_rule))
if [ "$after_rule" -gt 200000 ]; then
    ok "规则生效后连接继续传输，又收到 $after_rule 字节（总计 $end）"
else
    bad "规则生效后连接被掐断（生效前 $at_rule，之后只多 $after_rule 字节）"
fi

kill "$SRV_PID" 2>/dev/null; SRV_PID=""
nft delete table inet "$TABLE" 2>/dev/null

# ---------- ④ 收尾 ----------
echo
echo "④ 收尾"
if nft list tables 2>/dev/null | grep -q "$TABLE"; then
    bad "还有残留的 $TABLE 表"
else
    ok "没有残留表"
fi

echo
echo "=============================================="
echo " 通过 $pass 项，失败 $fail 项"
echo "=============================================="
[ "$fail" -eq 0 ]
