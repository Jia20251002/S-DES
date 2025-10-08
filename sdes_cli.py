# -*- coding: utf-8 -*-
"""
命令行版 S-DES：8-bit 加/解密、ASCII 模式、暴力破解
依赖：仅 Python 标准库；与 sdes_core.py 放在同一目录
"""
import sys, argparse, time
from sdes_core import (
    bits_str_to_list, bits_list_to_str, byte_to_bits, bits_to_byte,
    sdes_encrypt_block, sdes_decrypt_block,
    encrypt_ascii, decrypt_ascii, brute_force_keys
)

def cmd_enc(args):
    p = bits_str_to_list(args.plain)
    k = bits_str_to_list(args.key)
    c = sdes_encrypt_block(p, k)
    print(bits_list_to_str(c))

def cmd_dec(args):
    c = bits_str_to_list(args.cipher)
    k = bits_str_to_list(args.key)
    p = sdes_decrypt_block(c, k)
    print(bits_list_to_str(p))

def cmd_asciienc(args):
    out = encrypt_ascii(args.text, args.key)
    sys.stdout.buffer.write(out)

def cmd_asciidec_file(args):
    with open(args.file, 'rb') as f:
        data = f.read()
    s = decrypt_ascii(data, args.key)
    print(s)

def cmd_brute(args):
    pairs = []
    for item in args.pairs.split(';'):
        p, c = item.split(',')
        pairs.append((int(p), int(c)))
    t0 = time.time()
    keys = brute_force_keys(pairs, threads=args.threads)
    dt = time.time() - t0
    print("\n".join(keys))
    print(f"# Found {len(keys)} keys in {dt:.4f}s", file=sys.stderr)

def main():
    ap = argparse.ArgumentParser(description="S-DES CLI")
    sub = ap.add_subparsers(required=True)

    ap_enc = sub.add_parser('enc', help='Encrypt 8-bit block')
    ap_enc.add_argument('plain', help='8-bit binary, e.g. 11010111')
    ap_enc.add_argument('key', help='10-bit binary key')
    ap_enc.set_defaults(func=cmd_enc)

    ap_dec = sub.add_parser('dec', help='Decrypt 8-bit block')
    ap_dec.add_argument('cipher', help='8-bit binary')
    ap_dec.add_argument('key', help='10-bit binary key')
    ap_dec.set_defaults(func=cmd_dec)

    ap_aenc = sub.add_parser('asciienc', help='Encrypt ASCII text -> bytes to stdout')
    ap_aenc.add_argument('text', help='ASCII text')
    ap_aenc.add_argument('key', help='10-bit binary key')
    ap_aenc.set_defaults(func=cmd_asciienc)

    ap_adec = sub.add_parser('asciidec_file', help='Decrypt file bytes -> ASCII to stdout')
    ap_adec.add_argument('file', help='cipher file path')
    ap_adec.add_argument('key', help='10-bit binary key')
    ap_adec.set_defaults(func=cmd_asciidec_file)

    ap_brute = sub.add_parser('brute', help='Bruteforce key(s) with P,C pairs')
    ap_brute.add_argument('pairs', help='e.g. "215,232;0,85"')
    ap_brute.add_argument('threads', nargs='?', default=0, type=int, help='0=single-thread, else >0')
    ap_brute.set_defaults(func=cmd_brute)

    args = ap.parse_args()
    args.func(args)

if __name__ == '__main__':
    main()
