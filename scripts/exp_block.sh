#!/bin/bash
# 拦截能力实验：只碰 /sys/fs/cgroup/fwmon 与自建表 inet fwmon，退出时清理干净。
# 实验对象是自己起的探测进程，不涉及任何系统进程。
set -u
LOG=/tmp/fw_exp.log
exec >"$LOG" 2>&1
echo "=== 开始 $(date '+%F %T') ==="

PID=""
ORIG=""
cleanup() {
  nft delete table inet fwmon 2>/dev/null
  if [ -n "$PID" ] && [ -d "/proc/$PID" ] && [ -n "$ORIG" ]; then
    echo "$PID" > "/sys/fs/cgroup/$ORIG/cgroup.procs" 2>/dev/null
    echo "已把探测进程迁回 $ORIG"
  fi
  [ -n "$PID" ] && kill "$PID" 2>/dev/null
  pkill -f fw_exp_probe.sh 2>/dev/null
  sleep 1
  # 子进程也搬出去，cgroup 空了才能删
  if [ -d /sys/fs/cgroup/fwmon/test ]; then
    for p in $(cat /sys/fs/cgroup/fwmon/test/cgroup.procs 2>/dev/null); do
      [ -n "$ORIG" ] && echo "$p" > "/sys/fs/cgroup/$ORIG/cgroup.procs" 2>/dev/null
    done
    rmdir /sys/fs/cgroup/fwmon/test 2>/dev/null
  fi
  rmdir /sys/fs/cgroup/fwmon 2>/dev/null
  echo "=== 清理完成，残留检查 ==="
  nft list tables 2>/dev/null | sed 's/^/  /'
  ls -d /sys/fs/cgroup/fwmon 2>/dev/null || echo "  /sys/fs/cgroup/fwmon 已移除"
}
trap cleanup EXIT

echo "--- 0. 现有 nft 表（回滚基线） ---"
nft list tables 2>&1 | sed 's/^/  /'

echo "--- 1. 起探测进程（每秒 curl 一次，记 ok/fail） ---"
cat > /tmp/fw_exp_probe.sh <<'EOF'
while true; do
  code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' https://www.baidu.com 2>/dev/null)
  if [ "$code" = "200" ]; then echo "ok $(date +%s)" >> /tmp/fw_probe.txt; else echo "fail $code $(date +%s)" >> /tmp/fw_probe.txt; fi
  sleep 1
done
EOF
: > /tmp/fw_probe.txt
bash /tmp/fw_exp_probe.sh &
PID=$!
sleep 4
echo "  pid=$PID  基线探测：" $(tail -3 /tmp/fw_probe.txt | tr '\n' ' ')

ORIG=$(awk -F: '/^0::/{print $3}' /proc/$PID/cgroup | sed 's|^/||')
echo "  原 cgroup: $ORIG"

echo "--- 2. 建 cgroup 并迁移进程 ---"
mkdir -p /sys/fs/cgroup/fwmon/test || { echo "  !! 建目录失败"; exit 1; }
if echo "$PID" > /sys/fs/cgroup/fwmon/test/cgroup.procs; then
  echo "  迁移成功"
else
  echo "  !! 迁移失败"; exit 1
fi
sleep 1
echo "  迁移后 cgroup: $(awk -F: '/^0::/{print $3}' /proc/$PID/cgroup)"
[ -d "/proc/$PID" ] && echo "  进程存活 ✓" || echo "  !! 进程被杀（systemd 反应过度）"

echo "--- 3. 加 nft 规则（socket cgroupv2 level 2） ---"
cat > /tmp/fw_rules.nft <<'EOF'
table inet fwmon {
  chain out {
    type filter hook output priority 0; policy accept;
    socket cgroupv2 level 2 "fwmon/test" drop
  }
}
EOF
if nft -f /tmp/fw_rules.nft; then echo "  规则已加载 ✓"; else echo "  !! 规则加载失败"; exit 1; fi
nft list table inet fwmon 2>&1 | sed 's/^/    /'

echo "--- 4. 观察 8 秒（期望从 ok 变 fail） ---"
sleep 8
echo "  阻断期间：" $(tail -6 /tmp/fw_probe.txt | tr '\n' ' ')

echo "--- 5. 删规则，观察恢复 ---"
nft delete table inet fwmon && echo "  规则已删 ✓"
sleep 6
echo "  解除后：" $(tail -5 /tmp/fw_probe.txt | tr '\n' ' ')

echo "--- 6. 迁回原 cgroup ---"
echo "$PID" > "/sys/fs/cgroup/$ORIG/cgroup.procs" && echo "  已迁回 ✓"
echo "  现在 cgroup: $(awk -F: '/^0::/{print $3}' /proc/$PID/cgroup)"

echo "--- 7. 结果统计 ---"
python3 - <<'PY'
lines=[l.split()[0] for l in open('/tmp/fw_probe.txt') if l.strip()]
ok=lines.count('ok'); fail=len(lines)-ok
print(f"  共 {len(lines)} 次探测：ok {ok} 次，fail {fail} 次")
PY
