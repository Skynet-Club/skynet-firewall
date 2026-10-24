#!/bin/bash
# 字节数校准：把同一段流量用三份账对一遍
#
#   curl/客户端说     —— 应用层收到的字节（文件本身）
#   tcpdump 说        —— 线上真实过的 TCP 载荷（分「去重」和「含重传」两种口径）
#   天网哨兵说        —— 内核 TCP 记的 bytes_received
#
# 用法：sudo scripts/calibrate.sh [字节数]
#
# 要点：客户端收满后**先不关连接**，停在那儿几秒，好让采样抓到最终值。
# 连接一断，ss 里就没了，累计量也跟着没了——这是第一次校准只读到 19.3MB 的原因。

set -uo pipefail

if [ "$(id -u)" != "0" ]; then
    echo "需要 root（要抓包）：sudo $0"
    exit 1
fi

SIZE=${1:-20000000}
PORT=18081
WORK=$(mktemp -d)
HERE=$(cd "$(dirname "$0")" && pwd)
HELPER="$HERE/../target/release/fwhelper"
SPID=""; CPID=""

cleanup() {
    [ -n "$CPID" ] && kill "$CPID" 2>/dev/null
    [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
    pkill -x tcpdump 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

if [ ! -x "$HELPER" ]; then
    echo "找不到 $HELPER，先 cargo build --release"
    exit 1
fi

head -c "$SIZE" /dev/urandom > "$WORK/blob.bin"

cat > "$WORK/srv.py" <<'PY'
import socket, sys, time
port = int(sys.argv[1]); path = sys.argv[2]
data = open(path, "rb").read()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(1)
c, _ = s.accept()
try:
    # 分块发：一次性 sendall 20MB 会被 GSO 聚成几个超大包，
    # tcpdump 在 loopback 上只能看到 4 个包、还都被 snaplen 截断。
    CHUNK = 200_000
    for i in range(0, len(data), CHUNK):
        c.sendall(data[i:i + CHUNK])
        time.sleep(0.05)
    time.sleep(6)          # 发完保持连接，别急着关
except Exception:
    pass
PY

cat > "$WORK/cli.py" <<'PY'
import socket, sys, time
port = int(sys.argv[1]); want = int(sys.argv[2])
c = socket.create_connection(("127.0.0.1", port))
c.settimeout(3.0)
got = 0
while got < want:
    d = c.recv(1 << 20)
    if not d:
        break
    got += len(d)
print(got, flush=True)
time.sleep(7)              # 收满也不关，留给采样窗口
PY

python3 "$WORK/srv.py" "$PORT" "$WORK/blob.bin" >/dev/null 2>&1 &
SPID=$!
sleep 1

# 抓包必须先就位：晚起半秒，开头那几 MB 就漏了
tcpdump -i lo -Z root -s 0 -w "$WORK/cap.pcap" tcp port "$PORT" > "$WORK/tcpdump.log" 2>&1 &
sleep 1.5

python3 "$WORK/cli.py" "$PORT" "$SIZE" > "$WORK/cli.out" 2>&1 &
CPID=$!
if [ ! -s "$WORK/tcpdump.log" ]; then
    : # 正常：tcpdump 启动时只往 stderr 打一行版本
fi

for i in $(seq 1 24); do
    "$HELPER" --once --uid 1000 > "$WORK/s$i.json" 2>/dev/null
    sleep 0.4
done

wait "$CPID" 2>/dev/null; CPID=""
pkill -x tcpdump 2>/dev/null
sleep 1

echo "=============================================="
echo " 字节数校准（目标 $SIZE 字节）"
echo "=============================================="

APP=$(cat "$WORK/cli.out" | head -1)
echo "  客户端收到        : $APP 字节"

python3 - "$WORK/cap.pcap" "$PORT" <<'PY'
import struct, sys
path, port = sys.argv[1], int(sys.argv[2])
data = open(path, "rb").read()
endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
link = struct.unpack(endian + "I", data[20:24])[0]
l2 = {0: 4, 108: 4, 1: 14}[link]
off = 24
total = 0; uniq = 0; seen = set()
while off + 16 <= len(data):
    _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    pkt = data[off:off + incl]; off += incl
    if len(pkt) < l2 + 40: continue
    ip = pkt[l2:]; ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 6: continue
    tcp = ip[ihl:]
    sport = struct.unpack(">H", tcp[0:2])[0]
    if sport != port: continue
    payload = struct.unpack(">H", ip[2:4])[0] - ihl - ((tcp[12] >> 4) * 4)
    if payload <= 0: continue
    seq = struct.unpack(">I", tcp[4:8])[0]
    total += payload
    if seq not in seen:
        seen.add(seq); uniq += payload
print(f"  tcpdump 含重传    : {total} 字节")
print(f"  tcpdump 去重后    : {uniq} 字节")
PY

python3 - "$WORK" "$PORT" <<'PY'
import glob, json, sys
work, port = sys.argv[1], int(sys.argv[2])
# 不能看应用级累计：本机所有 python3 进程（gateway、zulip…）会混在一起。
# 只看这一条连接——本地端口不是被测端口、对端是它的那条。
best = 0
for f in glob.glob(work + "/s*.json"):
    try:
        d = json.load(open(f))
    except Exception:
        continue
    for a in d.get("apps", []):
        for c in a.get("conn_list", []):
            lp = str(c.get("local_port"))
            peer = c.get("peer", "")
            # 只认这次连接：本地端口就是被测端口，或对端端口是它。
            # 不过滤的话会拿到系统里下载过最多字节的那个应用，数字看着漂亮但无关。
            if lp == str(port) or peer.endswith(":" + str(port)):
                best = max(best, c.get("recv", 0))
print(f"  天网哨兵读到      : {best} 字节")
PY

if [ -s "$WORK/tcpdump.log" ]; then
    echo "  ---"
    echo "  tcpdump 输出：$(head -2 "$WORK/tcpdump.log" | tr '\n' ' ')"
fi
echo "=============================================="
