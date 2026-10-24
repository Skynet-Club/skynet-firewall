#!/usr/bin/env python3
"""数一个 pcap 里 TCP 载荷的总字节数。

只用于校准：把抓包算出来的字节，跟 curl 报告的实际下载量、以及
天网哨兵显示的 bytes_received 对一遍，看差多少。

用法：
    python3 scripts/pcap_bytes.py cap.pcap [端口]

只统计指定端口（不给则统计全部 TCP）。输出各方向分开的字节数，
因为下载场景里我们关心的是「服务端 → 客户端」那一路。
"""
import struct
import sys


def parse(path, want_port=None):
    with open(path, "rb") as f:
        data = f.read()

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
    else:
        raise SystemExit(f"看不懂的 pcap magic: {magic!r}")

    link = struct.unpack(endian + "I", data[20:24])[0]
    # DLT_NULL(0) / DLT_LOOP(108) 是 4 字节; DLT_EN10MB(1) 是 14 字节
    l2 = {0: 4, 108: 4, 1: 14}.get(link)
    if l2 is None:
        raise SystemExit(f"不支持的链路层类型 {link}（只处理 loopback 和以太网）")

    off = 24
    to_client = 0  # 服务端 → 客户端（下载方向）
    to_server = 0  # 客户端 → 服务端
    pkts = 0

    n = len(data)
    while off + 16 <= n:
        _, _, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        if len(pkt) < l2 + 20:
            continue

        ip = pkt[l2:]
        ver = ip[0] >> 4
        if ver != 4:
            continue  # 只处理 IPv4，校准场景够用
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6:
            continue
        total_len = struct.unpack(">H", ip[2:4])[0]
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])

        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack(">HH", tcp[0:4])
        doff = (tcp[12] >> 4) * 4
        if doff < 20:
            continue

        if want_port is not None and want_port not in (sport, dport):
            continue

        payload = total_len - ihl - doff
        if payload <= 0:
            continue
        pkts += 1
        if sport == want_port:
            to_client += payload
        elif dport == want_port:
            to_server += payload
        else:
            # 两端都不是目标端口（理论上被上面的过滤挡掉）
            _ = (src, dst)

    return pkts, to_client, to_server


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    port = int(sys.argv[2]) if len(sys.argv) > 2 else None
    p, down, up = parse(sys.argv[1], port)
    print(f"packets={p} to_client={down} to_server={up}")
