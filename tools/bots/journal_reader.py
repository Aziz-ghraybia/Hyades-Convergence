#!/usr/bin/env python3
"""Read events straight from Splunk index files (rawdata/journal.gz), without running Splunk.

Why: the temporary Splunk container needs ~4 GB of RAM. This reader streams the journal with a
few MB of RAM and yields the same thing the Splunk export gives: time, host, source, sourcetype, raw.

Journal layout (observed in the BOTS v3 buckets; validated against a real Splunk export, see
docs/RUNBOOK.md):
  0x03 / 0x04 / 0x05 / 0x06  varint length + text   new host / source / sourcetype / string
                                                     (dictionaries, 1-based, referenced by events)
  0x11 - 0x1F  state         low bits say which follow, in this order: 0x08 host idx, 0x04 source idx,
                             0x02 sourcetype idx (varints), 0x01 base time (uint32 LE, epoch s)
  0x20 - 0x2F  event         varint length, then: stream id (8 bytes), stream offset, sub-offset,
                             index time, sub-seconds, metadata count (varints), metadata
                             (2 varints each), raw text up to the end of the length
  0x0A         file header   fixed 18 bytes, at the start
  0x00         padding       single byte
  0x09         private       varint length + data (skipped)
Anything else stops the reader with the offset, rather than guessing.

Standard library only.
"""
import gzip, struct

class JournalError(Exception):
    pass

class _Stream:
    """Byte reader over a gzip stream with a small rolling buffer."""
    CHUNK = 1 << 20
    def __init__(self, f):
        self.f, self.buf, self.pos, self.base = f, b"", 0, 0
    def _fill(self, n):
        while len(self.buf) - self.pos < n:
            more = self.f.read(self.CHUNK)
            if not more:
                return False
            self.buf = self.buf[self.pos:] + more
            self.base += self.pos
            self.pos = 0
        return True
    def offset(self):
        return self.base + self.pos
    def eof(self):
        return not self._fill(1)
    def byte(self):
        if not self._fill(1):
            raise EOFError
        b = self.buf[self.pos]; self.pos += 1
        return b
    def read(self, n):
        if not self._fill(n):
            raise JournalError(f"truncated record at offset {self.offset()}")
        out = self.buf[self.pos:self.pos + n]; self.pos += n
        return out
    def varint(self):
        v = s = 0
        while True:
            b = self.byte(); v |= (b & 0x7F) << s; s += 7
            if not b & 0x80:
                return v

def _varint(b, i):
    v = s = 0
    while True:
        x = b[i]; i += 1; v |= (x & 0x7F) << s; s += 7
        if not x & 0x80:
            return v, i

def read_journal(path):
    """Yield dicts: time (float epoch), host, source, sourcetype, raw (str)."""
    hosts, sources, sts = [None], [None], [None]
    host = source = st = None
    base = 0
    with gzip.open(path, "rb") as f:
        r = _Stream(f)
        while not r.eof():
            at = r.offset()
            op = r.byte()
            if op == 0x00:                                 # padding
                continue
            if op == 0x0A:
                r.read(17)
            elif op == 0x09:                               # Splunk-private: length + data, skipped
                r.read(r.varint())
            elif op in (0x03, 0x04, 0x05, 0x06):
                text = r.read(r.varint()).decode("utf-8", "replace")
                if op == 0x03: hosts.append(text.split("::", 1)[-1])
                elif op == 0x04: sources.append(text.split("::", 1)[-1])
                elif op == 0x05: sts.append(text.split("::", 1)[-1])
            elif 0x11 <= op <= 0x1F:
                if op & 0x08: host = hosts[r.varint()]
                if op & 0x04: source = sources[r.varint()]
                if op & 0x02: st = sts[r.varint()]
                if op & 0x01: base = struct.unpack("<I", r.read(4))[0]
            elif 0x20 <= op <= 0x2F:
                body = r.read(r.varint())
                i = 8                                      # stream id
                _, i = _varint(body, i)                    # stream offset
                _, i = _varint(body, i)                    # stream sub-offset
                _, i = _varint(body, i)                    # index time
                sub, i = _varint(body, i)                  # sub-seconds
                n_meta, i = _varint(body, i)
                for _ in range(2 * n_meta):
                    _, i = _varint(body, i)
                yield {"time": base + sub / 1e6 if sub < 1_000_000 else float(base), "host": host,
                       "source": source, "sourcetype": st, "raw": body[i:].decode("utf-8", "replace")}
            else:
                raise JournalError(f"unknown opcode 0x{op:02x} at offset {at} in {path}")
