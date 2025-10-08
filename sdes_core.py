# -*- coding: utf-8 -*-
"""
S-DES 核心算法（严格按题面参数 + 非累积移位密钥扩展）
提供纯函数，便于 CLI/GUI/单元测试/交叉测试复用
"""

from typing import List, Tuple, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

# -------- 题面参数 ----------
P10 = [3,5,2,7,4,10,1,9,8,6]
P8  = [6,3,7,4,8,5,10,9]
IP  = [2,6,3,1,4,8,5,7]
IP_INV = [4,1,3,5,7,2,8,6]
EP  = [4,1,2,3,2,3,4,1]
P4  = [2,4,3,1]
S1 = [
    [1,0,3,2],
    [3,2,1,0],
    [0,2,1,3],
    [3,1,0,2],
]
# 题目特别说明：S2 以此处为准
S2 = [
    [0,1,2,3],
    [2,3,1,0],
    [3,0,1,2],
    [2,1,0,3],
]

# -------- 基础工具 ----------
def bits_str_to_list(bits: str) -> List[int]:
    if not bits or any(c not in '01' for c in bits):
        raise ValueError("只允许 0/1 比特串")
    return [int(c) for c in bits]

def bits_list_to_str(bits: List[int]) -> str:
    return ''.join(str(b) for b in bits)

def apply_perm(bits: List[int], perm: List[int]) -> List[int]:
    return [bits[i-1] for i in perm]

def xor_bits(a: List[int], b: List[int]) -> List[int]:
    return [x ^ y for x, y in zip(a, b)]

def left_shift_rotate(seq: List[int], amount: int) -> List[int]:
    n = len(seq); amount %= n
    return seq[amount:] + seq[:amount]

def byte_to_bits(b: int) -> List[int]:
    return [(b >> i) & 1 for i in reversed(range(8))]

def bits_to_byte(bits: List[int]) -> int:
    v = 0
    for b in bits: v = (v << 1) | b
    return v

# -------- 密钥扩展（非累积移位） ----------
def key_schedule_10_to_subkeys(k10_bits: List[int]) -> Tuple[List[int], List[int]]:
    """
    k_i = P8(Shift^i(P10(K))), i=1,2
    注意：k1 与 k2 都从 P10(K) 各自左移 1/2 位（非在 k1 的基础上继续移）
    """
    if len(k10_bits) != 10:
        raise ValueError("密钥必须是 10 位")
    t = apply_perm(k10_bits, P10)
    L, R = t[:5], t[5:]

    L1, R1 = left_shift_rotate(L,1), left_shift_rotate(R,1)
    k1 = apply_perm(L1 + R1, P8)

    L2, R2 = left_shift_rotate(L,2), left_shift_rotate(R,2)
    k2 = apply_perm(L2 + R2, P8)
    return k1, k2

# -------- 轮函数 ----------
def sbox_lookup(sbox: List[List[int]], four_bits: List[int]) -> List[int]:
    r = (four_bits[0] << 1) | four_bits[3]
    c = (four_bits[1] << 1) | four_bits[2]
    v = sbox[r][c]
    return [(v >> 1) & 1, v & 1]

def F(right4: List[int], subkey8: List[int]) -> List[int]:
    expanded = apply_perm(right4, EP)
    xored = xor_bits(expanded, subkey8)
    L4, R4 = xored[:4], xored[4:]
    s1_out = sbox_lookup(S1, L4)
    s2_out = sbox_lookup(S2, R4)
    return apply_perm(s1_out + s2_out, P4)

def feistel_round(L: List[int], R: List[int], subkey8: List[int]) -> Tuple[List[int], List[int]]:
    return xor_bits(L, F(R, subkey8)), R

# -------- 加/解密（8-bit 分组） ----------
def sdes_encrypt_block(p8_bits: List[int], k10_bits: List[int]) -> List[int]:
    if len(p8_bits) != 8: raise ValueError("明文分组必须是 8 位")
    k1, k2 = key_schedule_10_to_subkeys(k10_bits)
    ip = apply_perm(p8_bits, IP)
    L, R = ip[:4], ip[4:]
    L, R = feistel_round(L, R, k1)
    L, R = R, L           # SW
    L, R = feistel_round(L, R, k2)
    return apply_perm(L + R, IP_INV)

def sdes_decrypt_block(c8_bits: List[int], k10_bits: List[int]) -> List[int]:
    if len(c8_bits) != 8: raise ValueError("密文分组必须是 8 位")
    k1, k2 = key_schedule_10_to_subkeys(k10_bits)
    ip = apply_perm(c8_bits, IP)
    L, R = ip[:4], ip[4:]
    L, R = feistel_round(L, R, k2)
    L, R = R, L           # SW
    L, R = feistel_round(L, R, k1)
    return apply_perm(L + R, IP_INV)

# -------- ASCII 逐字节 ----------
def encrypt_ascii(plain_text: str, k10_bits_str: str) -> bytes:
    k10 = bits_str_to_list(k10_bits_str)
    out = bytearray()
    for ch in plain_text.encode('latin1', errors='ignore'):
        cbits = sdes_encrypt_block(byte_to_bits(ch), k10)
        out.append(bits_to_byte(cbits))
    return bytes(out)

def decrypt_ascii(cipher_bytes: bytes, k10_bits_str: str) -> str:
    k10 = bits_str_to_list(k10_bits_str)
    out = bytearray()
    for ch in cipher_bytes:
        pbits = sdes_decrypt_block(byte_to_bits(ch), k10)
        out.append(bits_to_byte(pbits))
    return out.decode('latin1', errors='ignore')

# -------- 暴力破解 ----------
def _enc_value_8bit(v: int, k10: List[int]) -> int:
    return bits_to_byte(sdes_encrypt_block(byte_to_bits(v), k10))

def brute_force_keys(pairs: Iterable[Tuple[int, int]], threads: int = 0) -> List[str]:
    """
    给定一组 (P,C) 十进制（0..255），返回所有满足的 10-bit 密钥（字符串）
    """
    pairs = list(pairs)
    def check_key(k):
        kbits = [(k >> i) & 1 for i in reversed(range(10))]
        return all(_enc_value_8bit(p, kbits) == c for p, c in pairs)

    res = []
    if threads and threads > 1:
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futs = {ex.submit(check_key, k): k for k in range(1024)}
            for fut in as_completed(futs):
                if fut.result():
                    res.append(format(futs[fut], '010b'))
    else:
        for k in range(1024):
            if check_key(k):
                res.append(format(k, '010b'))
    return res
