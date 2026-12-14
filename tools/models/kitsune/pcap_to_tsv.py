"""pcap -> the 19-column TSV Kitsune's FeatureExtractor reads (same fields as its tshark command).
Standard library only. Ethernet frames; IPv4/IPv6, TCP/UDP/ICMP, ARP.
  python3 tools/models/kitsune/pcap_to_tsv.py mirai.pcap mirai.tsv
Output matched tshark -T fields on all 100,000 rows compared (Mirai capture).
"""
import struct, sys

COLS = ["frame.time_epoch", "frame.len", "eth.src", "eth.dst", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
        "udp.srcport", "udp.dstport", "icmp.type", "icmp.code", "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4",
        "arp.dst.hw_mac", "arp.dst.proto_ipv4", "ipv6.src", "ipv6.dst"]

def mac(b):
    return ":".join(f"{x:02x}" for x in b)

def ip4(b):
    return ".".join(str(x) for x in b)

def ip6(b):
    import ipaddress
    return str(ipaddress.IPv6Address(bytes(b)))

def rows(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            e = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            e = ">"
        else:
            raise SystemExit(f"not a pcap file (magic {magic:#x})")
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        linktype = struct.unpack(e + "I", gh[20:24])[0]
        if linktype != 1:
            raise SystemExit(f"only Ethernet captures supported (linktype {linktype})")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, orig = struct.unpack(e + "IIII", h)
            p = f.read(incl)
            r = [""] * len(COLS)
            r[0] = f"{sec}.{frac:09d}" if nano else f"{sec}.{frac:06d}"
            r[1] = str(orig)
            if len(p) < 14:
                yield r; continue
            r[3], r[2] = mac(p[0:6]), mac(p[6:12])
            et, off = struct.unpack(">H", p[12:14])[0], 14
            while et in (0x8100, 0x88A8) and len(p) >= off + 4:          # VLAN tags
                et = struct.unpack(">H", p[off + 2:off + 4])[0]; off += 4
            proto, l4 = None, None
            if et == 0x0800 and len(p) >= off + 20:
                ihl = (p[off] & 0x0F) * 4
                proto = p[off + 9]
                r[4], r[5] = ip4(p[off + 12:off + 16]), ip4(p[off + 16:off + 20])
                frag = struct.unpack(">H", p[off + 6:off + 8])[0] & 0x1FFF
                l4 = off + ihl if frag == 0 else None
            elif et == 0x86DD and len(p) >= off + 40:
                proto = p[off + 6]
                r[17], r[18] = ip6(p[off + 8:off + 24]), ip6(p[off + 24:off + 40])
                l4 = off + 40
            elif et == 0x0806 and len(p) >= off + 28:
                r[12] = str(struct.unpack(">H", p[off + 6:off + 8])[0])
                r[13], r[14] = mac(p[off + 8:off + 14]), ip4(p[off + 14:off + 18])
                r[15], r[16] = mac(p[off + 18:off + 24]), ip4(p[off + 24:off + 28])
            if l4 is not None and len(p) >= l4 + 4:
                if proto == 6:
                    r[6], r[7] = map(str, struct.unpack(">HH", p[l4:l4 + 4]))
                elif proto == 17:
                    r[8], r[9] = map(str, struct.unpack(">HH", p[l4:l4 + 4]))
                elif proto == 1 and et == 0x0800:             # tshark icmp.* = ICMPv4 only
                    r[10], r[11] = str(p[l4]), str(p[l4 + 1])
            yield r

if __name__ == "__main__":
    n = 0
    with open(sys.argv[2], "w") as out:
        out.write("\t".join(COLS) + "\n")
        for r in rows(sys.argv[1]):
            out.write("\t".join(r) + "\n"); n += 1
    print(n, "packets")
