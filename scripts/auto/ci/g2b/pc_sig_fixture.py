#!/usr/bin/python3
"""G2b P-C: derives the signature-check fixtures from the real node binary
(rules section 9 item 12: from the real thing, with where-from).

  pc_sig_fixture.py <node> <out dir>

<node> is node-v22.23.5-darwin-arm64/bin/node from nodejs.org's
node-v22.23.5-darwin-arm64.tar.gz (sha256 e7131995...6742f3d, its
SHASUMS256.txt); the binary's sha256 is ff9365cc...c53cd8. Writes:
  node-22.23.5.head  the Mach-O header and load commands, verbatim
  node-22.23.5.sig   the embedded signature (LC_CODE_SIGNATURE's bytes)
                     with each CodeDirectory cut at its hashOffset: the
                     code-page hashes are dropped and the blob's length,
                     the index offsets and the SuperBlob's length are
                     rewritten; every other byte is the binary's. The
                     check reads only the CodeDirectory's flags and the
                     entitlement blobs, which stay as signed.
Layouts from xnu-12377.121.6 osfmk/kern/cs_blobs.h (CS_SuperBlob,
CS_BlobIndex, CS_CodeDirectory) and EXTERNAL_HEADERS/mach-o/loader.h.
"""
import struct
import sys

src, out = sys.argv[1:3]
b = open(src, "rb").read()
assert struct.unpack_from("<I", b, 0)[0] == 0xFEEDFACF
ncmds, sizeofcmds = struct.unpack_from("<II", b, 16)
head = b[: 32 + sizeofcmds]
off = 32
sig = None
for _ in range(ncmds):
    cmd, size = struct.unpack_from("<II", b, off)
    if cmd == 0x1D:
        sig = struct.unpack_from("<II", b, off + 8)
    off += size
dataoff, datasize = sig
sb = b[dataoff : dataoff + datasize]
magic, length, count = struct.unpack_from(">III", sb, 0)
assert magic == 0xFADE0CC0
blobs = []
for i in range(count):
    typ, o = struct.unpack_from(">II", sb, 12 + 8 * i)
    bm, bl = struct.unpack_from(">II", sb, o)
    blob = bytearray(sb[o : o + bl])
    if bm == 0xFADE0C02:
        hash_offset = struct.unpack_from(">I", blob, 16)[0]
        blob = blob[:hash_offset]
        struct.pack_into(">I", blob, 4, len(blob))
    blobs.append((typ, bytes(blob)))
index_end = 12 + 8 * count
new = bytearray(index_end)
at = index_end
for i, (typ, blob) in enumerate(blobs):
    struct.pack_into(">II", new, 12 + 8 * i, typ, at)
    new += blob
    at += len(blob)
struct.pack_into(">III", new, 0, magic, len(new), count)
open(out + "/node-22.23.5.head", "wb").write(head)
open(out + "/node-22.23.5.sig", "wb").write(bytes(new))
print(len(head), len(new))
