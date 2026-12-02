"""Lenient, structure-preserving reader/writer for pcap and pcapng captures.

The counterexample generators mutate *packet bytes* and *capture lengths* only;
every other byte of the file (global header, section/interface blocks, options,
trailing garbage left by the fuzzer that produced many tcpdump test captures)
is preserved verbatim so a mutated input is parsed by libpcap exactly like the
original up to the mutated packet.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional, Union

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True),
}
PCAPNG_SHB = 0x0A0D0D0A


@dataclass
class Packet:
    kind: str                 # "pcap" | "epb" | "spb" | "opb"
    data: bytearray
    orig_len: int
    pre: bytes = b""          # format-specific header bytes before caplen/len fields
    post: bytes = b""         # options after the data (pcapng)
    ts: bytes = b""           # pcap: ts_sec+ts_usec (8 bytes)


@dataclass
class Capture:
    fmt: str                  # "pcap" | "pcapng" | "raw"
    endian: str = "<"
    header: bytes = b""       # pcap global header (24 bytes)
    items: List[Union[Packet, bytes]] = field(default_factory=list)
    trailer: bytes = b""      # unparsed remainder, kept verbatim

    # -- views ---------------------------------------------------------------
    def packets(self) -> List[Packet]:
        return [it for it in self.items if isinstance(it, Packet)]

    def packet_indices(self) -> List[int]:
        return [i for i, it in enumerate(self.items) if isinstance(it, Packet)]

    def copy(self) -> "Capture":
        items = []
        for it in self.items:
            if isinstance(it, Packet):
                items.append(Packet(it.kind, bytearray(it.data), it.orig_len, it.pre, it.post, it.ts))
            else:
                items.append(it)
        return Capture(self.fmt, self.endian, self.header, items, self.trailer)

    def keep_first_packets(self, n: int) -> "Capture":
        """Drop every packet after the n-th (non-packet blocks before it are kept)."""
        out = self.copy()
        seen, cut = 0, len(out.items)
        for i, it in enumerate(out.items):
            if isinstance(it, Packet):
                seen += 1
                if seen == n:
                    cut = i + 1
                    break
        out.items = out.items[:cut]
        out.trailer = b""
        return out

    # -- serialisation -------------------------------------------------------
    def to_bytes(self, snaplen: Optional[int] = None) -> bytes:
        e = self.endian
        if self.fmt == "raw":
            return self.header + self.trailer
        out = bytearray()
        if self.fmt == "pcap":
            hdr = bytearray(self.header)
            if snaplen is not None and len(hdr) >= 20:
                hdr[16:20] = struct.pack(e + "I", snaplen)
            out += hdr
            for it in self.items:
                if isinstance(it, Packet):
                    out += it.ts + struct.pack(e + "II", len(it.data), it.orig_len) + it.data
                else:
                    out += it
        else:  # pcapng
            for it in self.items:
                if not isinstance(it, Packet):
                    out += it
                    continue
                pad = (-len(it.data)) % 4
                if it.kind == "epb":
                    body = it.pre + struct.pack(e + "II", len(it.data), it.orig_len) + it.data + b"\0" * pad + it.post
                    btype = 6
                elif it.kind == "opb":
                    body = it.pre + struct.pack(e + "II", len(it.data), it.orig_len) + it.data + b"\0" * pad + it.post
                    btype = 2
                else:  # spb: captured length is implied by the block length
                    body = struct.pack(e + "I", it.orig_len) + it.data + b"\0" * pad
                    btype = 3
                total = 12 + len(body)
                out += struct.pack(e + "II", btype, total) + body + struct.pack(e + "I", total)
        out += self.trailer
        return bytes(out)


def _parse_pcap(buf: bytes) -> Capture:
    e, _ns = PCAP_MAGICS[buf[:4]]
    cap = Capture("pcap", e, buf[:24])
    off = 24
    while off + 16 <= len(buf):
        ts = buf[off:off + 8]
        incl, orig = struct.unpack(e + "II", buf[off + 8:off + 16])
        if incl > 16 * 1024 * 1024 or off + 16 + incl > len(buf):
            break
        cap.items.append(Packet("pcap", bytearray(buf[off + 16:off + 16 + incl]), orig, ts=ts))
        off += 16 + incl
    cap.trailer = buf[off:]
    return cap


def _parse_pcapng(buf: bytes) -> Capture:
    # Byte order comes from the section header's byte-order magic.
    bom = buf[8:12]
    e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
    cap = Capture("pcapng", e)
    off = 0
    while off + 12 <= len(buf):
        btype, total = struct.unpack(e + "II", buf[off:off + 8])
        if total < 12 or total % 4 or off + total > len(buf):
            break
        block = buf[off:off + total]
        body = block[8:-4]
        try:
            if btype == 6 and len(body) >= 20:          # Enhanced Packet Block
                caplen, origlen = struct.unpack(e + "II", body[12:20])
                if 20 + caplen > len(body):
                    raise ValueError
                data = body[20:20 + caplen]
                post = body[20 + caplen + ((-caplen) % 4):]
                cap.items.append(Packet("epb", bytearray(data), origlen, pre=body[:12], post=post))
            elif btype == 2 and len(body) >= 20:        # Obsolete Packet Block
                caplen, origlen = struct.unpack(e + "II", body[12:20])
                if 20 + caplen > len(body):
                    raise ValueError
                data = body[20:20 + caplen]
                post = body[20 + caplen + ((-caplen) % 4):]
                cap.items.append(Packet("opb", bytearray(data), origlen, pre=body[:12], post=post))
            elif btype == 3 and len(body) >= 4:         # Simple Packet Block
                origlen = struct.unpack(e + "I", body[:4])[0]
                data = body[4:4 + min(origlen, len(body) - 4)]
                cap.items.append(Packet("spb", bytearray(data), origlen))
            else:
                cap.items.append(bytes(block))
        except ValueError:
            cap.items.append(bytes(block))
        off += total
    cap.trailer = buf[off:]
    return cap


def parse(buf: bytes) -> Capture:
    if len(buf) >= 24 and buf[:4] in PCAP_MAGICS:
        return _parse_pcap(buf)
    if len(buf) >= 28 and struct.unpack("<I", buf[:4])[0] == PCAPNG_SHB:
        return _parse_pcapng(buf)
    return Capture("raw", header=b"", trailer=buf)


def load(path) -> Capture:
    with open(path, "rb") as f:
        return parse(f.read())
