#!/bin/bash
# 短连接探针：量出「1 秒轮询到底漏了多少连接」。
#
# 为什么需要它：agent 的流量是几百毫秒的短连接风暴，采集器每秒才扫一次 /proc，
# 只看得到「活过一个采样点」的连接。这个脚本用 bpftrace 数真实的 connect 次数（内核视角），
# 再跟同样 1 秒一次、同样用 ss 的采样对账，差额就是盲区的大小。
#
# 用法（必须 root：本机 unprivileged_bpf_disabled=2，非 root 载不了 BPF）：
#   sudo scripts/shortconn_probe.sh [时长秒，默认 35]
#
# 产出：/tmp/shortconn_report.txt（也打到屏幕）。不改任何系统状态、不建规则。
set -u

DUR=${1:-35}
PROBE=/tmp/probe-shortconn
BPF_OUT=/tmp/shortconn_bpf.txt
SS_OUT=/tmp/shortconn_ss.txt
REPORT=/tmp/shortconn_report.txt

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root：sudo $0 ${DUR}" >&2
  echo "（BPF 在本机只允许 root 载入：/proc/sys/kernel/unprivileged_bpf_disabled=2）" >&2
  exit 1
fi

command -v bpftrace >/dev/null || { echo "缺 bpftrace：apt-get install -y bpftrace" >&2; exit 1; }
command -v ss >/dev/null || { echo "缺 ss（iproute2）" >&2; exit 1; }

# 给探针一个独一无二的进程名，好在 bpftrace 里按 comm 精确过滤，
# 不会跟系统里其他 python3（zulip、gateway…）混在一起。
cp /usr/bin/python3 "$PROBE"
chmod 755 "$PROBE"

# 先确认这个 tracepoint 真的在（少了它 bpftrace 只会给一行 error，容易看漏）
if [ ! -r /sys/kernel/tracing/events/syscalls/sys_enter_connect/id ]; then
  echo "找不到 sys_enter_connect tracepoint：内核可能没开 CONFIG_FTRACE_SYSCALLS" >&2
  exit 1
fi

rm -f "$BPF_OUT" "$SS_OUT" "$REPORT"

# ① 内核视角：数 probe-shortconn 发起的 connect 次数
bpftrace -e '
tracepoint:syscalls:sys_enter_connect /comm == "probe-shortconn" / { @connects = count(); }
interval:s:2 { printf("TICK n=%d\n", @connects); }
' >"$BPF_OUT" 2>&1 &
BPF=$!
sleep 1

# ② 应用视角：1 秒一次 ss（跟采集器完全同一个口径）
(
  for _ in $(seq 1 "$DUR"); do
    echo "---"
    ss -tan state established 2>/dev/null | tail -n +2 | awk '{print $4, $5}'
    sleep 1
  done
) >"$SS_OUT" 2>&1 &
SS=$!

sleep 1
# ③ 制造 50 条短连接：每条 connect 完立刻关，存活几十毫秒
for _ in $(seq 1 50); do
  "$PROBE" -c "import socket
try:
    s = socket.create_connection(('api.github.com', 443), 2.0); s.close()
except Exception: pass" 2>/dev/null
  sleep 0.2
done

sleep 2
kill "$BPF" "$SS" 2>/dev/null
wait "$BPF" 2>/dev/null
wait "$SS" 2>/dev/null

# ④ 对账
{
  echo "天网哨兵 · 短连接盲区测量"
  echo "时间：$(date '+%F %T')    时长：${DUR}s    短连接：50 条（每条 connect 后立刻 close）"
  echo
  echo "① 内核（bpftrace，sys_enter_connect 计数）"
  # bpftrace 退出时会把 map 打出来（@connects: 50），那是最准的总数；没有才退回 TICK
  CONNECTS=$(grep -oE '^@connects: *[0-9]+' "$BPF_OUT" | tail -1 | grep -oE '[0-9]+$')
  [ -n "$CONNECTS" ] || CONNECTS=$(grep -o 'n=[0-9]*' "$BPF_OUT" | tail -1 | cut -d= -f2)
  echo "   内核记到的 connect 次数：${CONNECTS:-（bpftrace 没有输出，看第 ③ 段）}"
  echo
  echo "② 应用（ss 每秒一次，ESTABLISHED 里出现过的不同连接）"
  python3 - "$SS_OUT" <<'PY'
import sys
from collections import defaultdict

path = sys.argv[1]
seen = set()
ticks = 0
rows = 0
cur = []
for line in open(path, errors='replace'):
    line = line.rstrip('\n')
    if line == '---':
        if cur:
            ticks += 1
            for r in cur:
                parts = r.split()
                if len(parts) >= 2:
                    rows += 1
                    seen.add((parts[0], parts[1]))
        cur = []
    elif line.strip():
        cur.append(line)
if cur:
    ticks += 1
    for r in cur:
        parts = r.split()
        if len(parts) >= 2:
            rows += 1
            seen.add((parts[0], parts[1]))
print(f"   采样 {ticks} 次，累计看到 {rows} 行，去重后 {len(seen)} 个不同连接")
PY
  echo
  echo "③ bpftrace 的错误（如果有）"
  ERRS=$(grep -iE "error|not permitted|failed" "$BPF_OUT" | head -5)
  if [ -n "$ERRS" ]; then echo "$ERRS" | sed 's/^/   /'; else echo "   无"; fi
} | tee "$REPORT"

chmod 644 "$REPORT" "$BPF_OUT" "$SS_OUT"
rm -f "$PROBE"
echo
echo "报告已写到 $REPORT"
