"""Write small pcap files of whole TCP or UDP conversations (tests for the IDS signatures).

python3 pcap.py out.pcap tcp CLIENT_IP CPORT SERVER_IP SPORT HEX_CLIENT_DATA [HEX_SERVER_DATA]
python3 pcap.py out.pcap udp CLIENT_IP CPORT SERVER_IP SPORT HEX_DATA
"""
import socket
import struct
import sys


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip(src, dst, proto, payload):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(src, sport, dst, dport, seq, ack, flags, data=b""):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(hdr) + len(data))
    c = csum(pseudo + hdr + data)
    return ip(src, dst, 6, hdr[:16] + struct.pack("!H", c) + hdr[18:] + data)


def udp(src, sport, dst, dport, data):
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
    return ip(src, dst, 17, hdr + data)


def frame(packet):
    return b"\x02\0\0\0\0\x02" + b"\x02\0\0\0\0\x01" + b"\x08\x00" + packet


def main():
    out, kind, cip, cport, sip, sport = sys.argv[1:7]
    cport, sport = int(cport), int(sport)
    packets = []
    if kind == "udp":
        packets.append(udp(cip, cport, sip, sport, bytes.fromhex(sys.argv[7])))
    else:
        cdata = bytes.fromhex(sys.argv[7])
        sdata = bytes.fromhex(sys.argv[8]) if len(sys.argv) > 8 else b""
        c, s = 1000, 5000
        S, A, P, F = 0x02, 0x10, 0x08, 0x01
        packets += [tcp(cip, cport, sip, sport, c, 0, S), tcp(sip, sport, cip, cport, s, c + 1, S | A), tcp(cip, cport, sip, sport, c + 1, s + 1, A)]
        c += 1
        s += 1
        if cdata:
            packets.append(tcp(cip, cport, sip, sport, c, s, P | A, cdata))
            c += len(cdata)
            packets.append(tcp(sip, sport, cip, cport, s, c, A))
        if sdata:
            packets.append(tcp(sip, sport, cip, cport, s, c, P | A, sdata))
            s += len(sdata)
            packets.append(tcp(cip, cport, sip, sport, c, s, A))
        packets += [tcp(cip, cport, sip, sport, c, s, F | A), tcp(sip, sport, cip, cport, s, c + 1, F | A), tcp(cip, cport, sip, sport, c + 1, s + 1, A)]
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(packets):
            pkt = frame(p)
            f.write(struct.pack("<IIII", 1800000000 + i, 0, len(pkt), len(pkt)) + pkt)


main()
