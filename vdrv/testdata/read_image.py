#!/usr/bin/env python3
"""Independent reader of VDRV images, used to test the library.

Written from docs/format.md, not from the Go code, and built on OpenSSL
instead of the Go cryptography packages. If it disagrees with the library,
either the library or the document is wrong.

Needs the "cryptography" package and, for passwords, the openssl command 3.2+.

Usage: read_image.py IMAGE raw|recovery|password HEXKEY [KEYFILE...]
Prints a JSON object: path -> [type, size, SHA-256 of the content, mtime].
"""
import hashlib
import hmac
import json
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

BLOCK = 4096
LARGE = 65536


class Bad(Exception):
    pass


def need(cond, what):
    if not cond:
        raise Bad(what)


def u(b, off, size):
    return int.from_bytes(b[off:off + size], "little")


def hkdf(secret, salt, info, n=32):
    prk = hmac.new(salt, secret, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


def hchacha20(key, nonce16):
    m = 0xffffffff
    s = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key) + struct.unpack("<4I", nonce16))

    def qr(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & m
            v = s[z] ^ s[x]
            s[z] = ((v << r) | (v >> (32 - r))) & m

    for _ in range(10):
        qr(0, 4, 8, 12), qr(1, 5, 9, 13), qr(2, 6, 10, 14), qr(3, 7, 11, 15)
        qr(0, 5, 10, 15), qr(1, 6, 11, 12), qr(2, 7, 8, 13), qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xopen(key, nonce, box, aad):
    """XChaCha20-Poly1305 decryption."""
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])).decrypt(b"\0" * 4 + nonce[16:], box, aad)


def argon2id(password, salt, passes, memory, lanes):
    r = subprocess.run(
        ["openssl", "kdf", "-binary", "-keylen", "32", "-kdfopt", "hexpass:" + password.hex(),
         "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", "iter:%d" % passes, "-kdfopt", "memcost:%d" % memory,
         "-kdfopt", "lanes:%d" % lanes, "ARGON2ID"], capture_output=True)
    need(r.returncode == 0, "openssl kdf: " + r.stderr.decode())
    return r.stdout


class Image:
    def __init__(self, path, key_type, secret, key_files):
        self.f = open(path, "rb")
        self.read_header(key_type, secret, key_files)
        self.used = {0, 1, 2, 256, 257, 258}
        self.read_super()

    def raw(self, addr, size=BLOCK):
        self.f.seek(addr * BLOCK)
        b = self.f.read(size)
        need(len(b) == size, "image too short")
        return b

    # Section 4 and 5
    def read_header(self, key_type, secret, key_files):
        copies = [self.raw(0), self.raw(256)]
        for h in copies:
            need(h[:8] == b"VDRV\0\0\0\0", "header magic")
            need(hashlib.sha256(h[:4032]).digest() == h[4032:4064], "header SHA-256")
        need(copies[0] == copies[1], "header copies differ")
        h = copies[0]
        need(u(h, 8, 2) == 1 and u(h, 10, 2) == 0, "version")
        need(u(h, 12, 4) == 4096 and u(h, 48, 4) == 4096 and u(h, 52, 2) == 1, "header constants")
        need(not any(h[54:128]) and not any(h[2176:4032]), "header flags and reserved bytes")
        self.uuid = h[16:32]
        self.blocks = u(h, 40, 8)
        files = b"".join(sorted(hashlib.sha256(open(p, "rb").read()).digest() for p in key_files))
        master = None
        for n in range(8):
            s = h[128 + n * 256:128 + (n + 1) * 256]
            if s[0] == 0:
                need(not any(s), "empty slot is not zero")
                continue
            need(u(s, 2, 2) == 1 and not any(s[13:16]) and not any(s[120:]), "slot fields")
            if s[0] != key_type or (s[1] & 1) != bool(files):
                continue
            sec = secret
            if key_type == 1:
                sec = argon2id(secret, s[16:48], u(s, 4, 4), u(s, 8, 4), s[12])
            slot_key = hkdf(sec + files, s[16:48], b"vdrv/v1/slot")
            try:
                master = xopen(slot_key, s[48:72], s[72:120], self.uuid + struct.pack("<I", n) + s[:48])
                break
            except Exception:
                continue
        need(master is not None, "no slot fits the key")
        need(hmac.new(hkdf(master, self.uuid, b"vdrv/v1/header"), h[:4064], hashlib.sha256).digest() == h[4064:],
             "header HMAC")
        self.super_key = hkdf(master, self.uuid, b"vdrv/v1/super")
        self.block_key = hkdf(master, self.uuid, b"vdrv/v1/block")

    # Section 8
    def read_super(self):
        best = None
        for parity, addrs in ((0, (1, 257)), (1, (2, 258))):
            for a in addrs:
                b = self.raw(a)
                if b[:8] != b"VDRVSUP\0" or u(b, 8, 8) % 2 != parity:
                    continue
                need(u(b, 16, 2) == 1 and not any(b[18:24]), "superblock fields")
                p = xopen(self.super_key, b[24:48], b[48:], self.uuid + struct.pack("<I", parity) + b[:24])
                if best is None or u(b, 8, 8) > best[0]:
                    best = (u(b, 8, 8), p, addrs)
        need(best is not None, "no superblock")
        need(self.raw(best[2][0]) == self.raw(best[2][1]), "superblock copies differ")
        self.gen, p, _ = best
        need(not any(p[25:32]) and not any(p[160:]), "superblock reserved bytes")
        self.used_count, self.next_inode, self.bitmap_height = u(p, 8, 8), u(p, 16, 8), p[24]
        self.tree_ref, self.bitmap_ref = p[32:96], p[96:160]

    # Section 6
    def block(self, ref, kind):
        addr, mirror = u(ref, 0, 6), u(ref, 6, 6)
        need(u(ref, 12, 2) == 1, "key number in a reference")
        need(ref[14] == kind, "block type %d, expected %d" % (ref[14], kind))
        need(ref[15] in (0, 1), "size in a reference")
        size = LARGE if ref[15] else BLOCK
        need(size == BLOCK or kind == 3 and addr % 16 == 0, "large block")
        need((mirror != 0) == (kind != 3), "second copy")
        need(1 <= u(ref, 16, 8) <= self.gen, "generation of a block")
        plain = None
        for a in (addr, mirror) if mirror else (addr,):
            for i in range(a, a + size // BLOCK):
                need(i < self.blocks and i not in self.used, "block %d used twice or out of range" % i)
                self.used.add(i)
            p = xopen(self.block_key, ref[24:48], self.raw(a, size) + ref[48:64], self.uuid + ref[:24])
            need(plain is None or p == plain, "copies differ")
            plain = p
        return plain

    def walk_map(self, ref, height, base, visit):
        if not any(ref):
            return
        if height == 0:
            visit(base, ref)
            return
        node = self.block(ref, 2)
        for i in range(64):
            self.walk_map(node[i * 64:(i + 1) * 64], height - 1, base + i * 64 ** (height - 1), visit)

    # Section 7
    def walk_tree(self, ref, level, low, out):
        n = self.block(ref, 1)
        need(level is None or n[0] == level, "tree level")
        need(n[1] == 0 and not any(n[6:16]), "tree node reserved bytes")
        count, start = u(n, 2, 2), u(n, 4, 2)
        entries, spans = [], []
        for i in range(count):
            off = u(n, 16 + 2 * i, 2)
            kl, vl = u(n, off, 2), u(n, off + 2, 2)
            entries.append((n[off + 4:off + 4 + kl], n[off + 4 + kl:off + 4 + kl + vl]))
            spans.append((off, off + 4 + kl + vl))
        # Entries fill the node from its end without gaps or overlaps.
        pos = start
        for a, b in sorted(spans):
            need(a == pos, "gap between tree entries")
            pos = b
        need(pos == BLOCK and start >= 16 + 2 * count, "tree entry area")
        for k, v in entries:
            if n[0] == 0:
                need(low is None or k >= low, "key below its separator")
                need(not out or out[-1][0] < k, "key order")
                out.append((k, v))
            else:
                need(len(v) == 64, "child reference")
                self.walk_tree(v, n[0] - 1, k, out)

    def content(self, inode, rec, inline):
        size, place, height = u(rec, 8, 8), rec[1], rec[2]
        if place == 0:
            need(not any(rec[64:]), "block map of an inline file")
            data = inline.pop(inode, b"")
            need(len(data) == size and size <= 1024, "inline size")
            return data
        need(place in (1, 2), "placement")
        chunk = BLOCK if place == 1 else LARGE
        chunks = {}

        def visit(i, ref):
            if ref[14] == 5:
                need(place == 2, "split block in a small file")
                node = self.block(ref, 5)
                need(not any(node[16 * 64:]), "tail of a split node")
                parts = [node[j * 64:(j + 1) * 64] for j in range(16)]
                need(all(p[15] == 0 for p in parts), "part of a split block")
                chunks[i] = b"".join(self.block(p, 3) if any(p) else bytes(BLOCK) for p in parts)
            else:
                chunks[i] = self.block(ref, 3)
                need(len(chunks[i]) == chunk, "data block size")

        self.walk_map(rec[64:128], height, 0, visit)
        total = (size + chunk - 1) // chunk
        need(all(i < total for i in chunks), "block past the end")
        data = b"".join(chunks.get(i, bytes(chunk)) for i in range(total))
        need(not any(data[size:]), "data past the end")
        return data[:size]

    def files(self):
        records = []
        self.walk_tree(self.tree_ref, None, None, records)
        inodes, entries, inline = {}, {}, {}
        for k, v in records:
            inode, kind, suffix = int.from_bytes(k[:8], "big"), k[8], k[9:]
            need(0 < inode < self.next_inode, "inode number")
            if kind == 1:
                need(len(v) == 128 and not suffix and not any(v[3:8]) and not any(v[40:64]), "inode record")
                inodes[inode] = v
            elif kind == 2:
                need(len(v) == 9, "directory entry")
                name = suffix.decode("utf-8")
                need(1 <= len(suffix) <= 255 and "/" not in name and "\0" not in name and name not in (".", ".."), "name")
                entries.setdefault(inode, []).append((name, u(v, 0, 8), v[8]))
            else:
                need(kind == 3 and not suffix, "record kind")
                inline[inode] = v
        need(inodes[1][0] == 2 and u(inodes[1], 32, 8) == 1, "root directory")
        need(inodes[2][0] == 2 and u(inodes[2], 32, 8) == 2 and 2 not in entries, "directory of unnamed files")
        out, seen = {}, {1, 2}

        def walk(d, prefix):
            for name, inode, kind in entries.pop(d, []):
                need(inode not in seen, "inode with two names")
                seen.add(inode)
                rec = inodes[inode]
                need(rec[0] == kind and u(rec, 32, 8) == d, "entry does not match its inode")
                mtime = int.from_bytes(rec[16:24], "little", signed=True)
                if kind == 2:
                    out[prefix + name] = ["dir", 0, "", mtime]
                    walk(inode, prefix + name + "/")
                else:
                    data = self.content(inode, rec, inline)
                    out[prefix + name] = ["file", len(data), hashlib.sha256(data).hexdigest(), mtime]

        walk(1, "")
        need(seen == set(inodes) and not entries and not inline, "unreachable records")
        self.check_bitmap()
        return out

    # Section 9
    def check_bitmap(self):
        leaves = {}
        self.walk_map(self.bitmap_ref, self.bitmap_height, 0, lambda i, r: leaves.__setitem__(i, self.block(r, 4)))
        per = BLOCK * 8
        need(all(i < (self.blocks + per - 1) // per for i in leaves), "bitmap too long")
        marked = set()
        for i, b in leaves.items():
            for j, byte in enumerate(b):
                for bit in range(8) if byte else ():
                    if byte >> bit & 1:
                        marked.add(i * per + j * 8 + bit)
        end = (self.blocks + per - 1) // per * per
        need({x for x in marked if x >= self.blocks} == set(range(self.blocks, end)), "bits past the end")
        need({x for x in marked if x < self.blocks} == self.used, "bitmap differs from the blocks in use")
        need(len(self.used) == self.used_count, "number of blocks in use")


def main():
    path, kind, key, *files = sys.argv[1:]
    img = Image(path, {"password": 1, "raw": 2, "recovery": 3}[kind], bytes.fromhex(key), files)
    json.dump(img.files(), sys.stdout)


if __name__ == "__main__":
    main()
