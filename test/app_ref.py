"""Independent reference for the files of the command-line tools (docs/file-format.md), built on
the byte-oriented HiAE reference in hiae_ref.py. Used by test/test_apps.sh.

usage: app_ref.py encrypt KEY PREFIX CHUNK IN OUT   chunked format, fixed 12-byte nonce prefix
       app_ref.py legacy-encrypt KEY NONCE IN OUT   earlier format: ciphertext || tag
       app_ref.py mac KEY NONCE IN                  prints HiAE_mac(KEY, NONCE, IN)
(KEY, PREFIX and NONCE in hex)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hiae_ref import HiAE  # noqa: E402

MAGIC = b"HiAEFILE"
LAST = 0x80000000


def header(chunk, prefix):
    return MAGIC + bytes([1, 1, 0, 0]) + chunk.to_bytes(4, "little") + prefix + bytes(4)


def encrypt_file(key, prefix, chunk, data):
    h = HiAE()
    hdr = header(chunk, prefix)
    out = [hdr]
    pieces = [data[i:i + chunk] for i in range(0, len(data), chunk)] or [b""]
    for i, m in enumerate(pieces):
        ctr = i | (LAST if i == len(pieces) - 1 else 0)
        ct, tag = h.encrypt(key, prefix + ctr.to_bytes(4, "little"), hdr, m)
        out += [ct, tag]
    return b"".join(out)


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    h = HiAE()
    if cmd == "encrypt":
        key, prefix, chunk = bytes.fromhex(args[0]), bytes.fromhex(args[1]), int(args[2])
        data = open(args[3], "rb").read()
        open(args[4], "wb").write(encrypt_file(key, prefix, chunk, data))
    elif cmd == "legacy-encrypt":
        key, nonce = bytes.fromhex(args[0]), bytes.fromhex(args[1])
        ct, tag = h.encrypt(key, nonce, b"", open(args[2], "rb").read())
        open(args[3], "wb").write(ct + tag)
    elif cmd == "mac":
        key, nonce = bytes.fromhex(args[0]), bytes.fromhex(args[1])
        print(h.encrypt(key, nonce, open(args[2], "rb").read(), b"")[1].hex())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
