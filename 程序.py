# -*- coding: utf-8 -*-
"""
S-DES (Simplified DES) - Tkinter 一体化演示
覆盖关卡：基本加/解密、交叉测试一致性（参数与流程严格按题面）、ASCII 模式、暴力破解（多线程）、封闭测试（多密钥现象）
依赖：仅标准库（Tkinter + concurrent.futures），无需安装第三方

作者：你的小组成员信息（可填写）
"""

import tkinter as tk
from tkinter import messagebox, scrolledtext, filedialog
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
from typing import List, Tuple, Iterable

# =============================
# 题面参数（严格一致）
# =============================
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
# 题目特别说明：S2 与 PPT 不同，以此处为准
S2 = [
    [0,1,2,3],
    [2,3,1,0],
    [3,0,1,2],
    [2,1,0,3],
]

# =============================
# 工具与核心算法（函数化便于复用/交叉测试）
# =============================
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
    n = len(seq)
    amount %= n
    return seq[amount:] + seq[:amount]

def key_schedule_10_to_subkeys(k10_bits: List[int]):
    """
    k_i = P8(Shift^i(P10(K))), i=1,2
    注意：这里实现为“非累积移位”：k1 与 k2 都从 P10(K) 各自左移 1/2 位后过 P8
    """
    if len(k10_bits) != 10:
        raise ValueError("密钥必须是 10 位")
    t = apply_perm(k10_bits, P10)
    L, R = t[:5], t[5:]

    L1 = left_shift_rotate(L, 1)
    R1 = left_shift_rotate(R, 1)
    k1 = apply_perm(L1 + R1, P8)

    L2 = left_shift_rotate(L, 2)
    R2 = left_shift_rotate(R, 2)
    k2 = apply_perm(L2 + R2, P8)
    return k1, k2

def sbox_lookup(sbox: List[List[int]], four_bits: List[int]) -> List[int]:
    r = (four_bits[0] << 1) | four_bits[3]
    c = (four_bits[1] << 1) | four_bits[2]
    v = sbox[r][c]  # 0..3
    return [ (v >> 1) & 1, v & 1 ]

def F(right4: List[int], subkey8: List[int]) -> List[int]:
    expanded = apply_perm(right4, EP)
    xored = xor_bits(expanded, subkey8)
    L4, R4 = xored[:4], xored[4:]
    s1_out = sbox_lookup(S1, L4)
    s2_out = sbox_lookup(S2, R4)
    combined = s1_out + s2_out
    return apply_perm(combined, P4)

def feistel_round(L: List[int], R: List[int], subkey8: List[int]):
    f = F(R, subkey8)
    Lp = xor_bits(L, f)
    return Lp, R

def sdes_encrypt_block(p8_bits: List[int], k10_bits: List[int]) -> List[int]:
    if len(p8_bits) != 8:
        raise ValueError("明文分组必须是 8 位")
    k1, k2 = key_schedule_10_to_subkeys(k10_bits)
    ip = apply_perm(p8_bits, IP)
    L, R = ip[:4], ip[4:]
    L, R = feistel_round(L, R, k1)
    L, R = R, L  # SW
    L, R = feistel_round(L, R, k2)
    return apply_perm(L + R, IP_INV)

def sdes_decrypt_block(c8_bits: List[int], k10_bits: List[int]) -> List[int]:
    if len(c8_bits) != 8:
        raise ValueError("密文分组必须是 8 位")
    k1, k2 = key_schedule_10_to_subkeys(k10_bits)
    ip = apply_perm(c8_bits, IP)
    L, R = ip[:4], ip[4:]
    L, R = feistel_round(L, R, k2)
    L, R = R, L  # SW
    L, R = feistel_round(L, R, k1)
    return apply_perm(L + R, IP_INV)

def byte_to_bits(b: int) -> List[int]:
    return [(b >> i) & 1 for i in reversed(range(8))]

def bits_to_byte(bits: List[int]) -> int:
    v = 0
    for b in bits:
        v = (v << 1) | b
    return v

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

def _enc_value_8bit(v: int, k10: List[int]) -> int:
    return bits_to_byte(sdes_encrypt_block(byte_to_bits(v), k10))

def brute_force_keys(pairs: Iterable[Tuple[int, int]], threads: int = 0) -> List[str]:
    """
    暴力破解：给定一个或多个 (P,C) 对（十进制 0..255），返回**所有**满足的 10-bit 密钥（字符串）
    """
    pairs = list(pairs)

    def check_key(k):
        kbits = [(k >> i) & 1 for i in reversed(range(10))]
        return all(_enc_value_8bit(p, kbits) == c for p, c in pairs)

    candidates = []
    if threads and threads > 1:
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futs = {ex.submit(check_key, k): k for k in range(1024)}
            for fut in as_completed(futs):
                if fut.result():
                    candidates.append(format(futs[fut], '010b'))
    else:
        for k in range(1024):
            if check_key(k):
                candidates.append(format(k, '010b'))
    return candidates

# =============================
# Tkinter GUI
# =============================
class SDESApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("S-DES (Tkinter)")
        self.geometry("840x600")
        self._build_ui()

    def _build_ui(self):
        frm = tk.Frame(self)
        frm.pack(padx=10, pady=8, fill="x")

        # Row 0: Key
        tk.Label(frm, text="10-bit 密钥 K:").grid(row=0, column=0, sticky="w")
        self.ent_key = tk.Entry(frm, width=30)
        self.ent_key.grid(row=0, column=1, sticky="we")
        self.ent_key.insert(0, "1010000010")

        # Row 1: ASCII mode + threads
        self.var_ascii = tk.IntVar()
        tk.Checkbutton(frm, text="ASCII 模式（逐字节）", variable=self.var_ascii).grid(row=1, column=0, sticky="w")
        tk.Label(frm, text="暴力破解线程数：").grid(row=1, column=1, sticky="e")
        self.ent_threads = tk.Entry(frm, width=6)
        self.ent_threads.insert(0, "0")
        self.ent_threads.grid(row=1, column=2, sticky="w")

        # Row 2-3: Plain/Cipher
        tk.Label(frm, text="明文 (8-bit 或字符串)：").grid(row=2, column=0, sticky="w")
        self.ent_plain = tk.Entry(frm, width=60)
        self.ent_plain.grid(row=2, column=1, columnspan=2, sticky="we")
        self.ent_plain.insert(0, "11010111")

        tk.Label(frm, text="密文 (8-bit 或 latin1 显示)：").grid(row=3, column=0, sticky="w")
        self.ent_cipher = tk.Entry(frm, width=60)
        self.ent_cipher.grid(row=3, column=1, columnspan=2, sticky="we")

        # Row 4: Buttons enc/dec
        tk.Button(frm, text="加密 →", command=self.on_encrypt).grid(row=4, column=1, sticky="e", pady=5)
        tk.Button(frm, text="解密 ←", command=self.on_decrypt).grid(row=4, column=2, sticky="w", pady=5)

        # Row 5-6: P,C pairs for brute force
        tk.Label(frm, text='暴力破解输入（每行 "P,C" 十进制；例：215,232）：').grid(row=5, column=0, columnspan=3, sticky="w", pady=(8,0))
        self.txt_pairs = scrolledtext.ScrolledText(frm, height=5, width=60)
        self.txt_pairs.grid(row=6, column=0, columnspan=3, sticky="we")
        self.txt_pairs.insert("end", "215,232\n")

        # Row 7: Buttons crack / multi-key
        tk.Button(frm, text="暴力破解密钥", command=self.on_crack).grid(row=7, column=0, sticky="w", pady=5)
        tk.Button(frm, text="封闭测试：列出所有满足密钥", command=self.on_multi_key).grid(row=7, column=1, sticky="w", pady=5)

        # Row 8: Save log
        tk.Button(frm, text="保存输出为文本...", command=self.on_save).grid(row=7, column=2, sticky="e")

        # Log area
        tk.Label(self, text="输出 / 日志：").pack(anchor="w", padx=10)
        self.log = scrolledtext.ScrolledText(self, height=16)
        self.log.pack(fill="both", expand=True, padx=10, pady=(0,10))

        # Hints
        self._hint()

    def _hint(self):
        self._log("提示：\n"
                  "- 基本加/解密：输入 10-bit 密钥与 8-bit 明文（或密文），点加密/解密\n"
                  "- ASCII 模式：勾选后对文本逐字节加解密，密文显示为 latin1（可能看起来是乱码）\n"
                  "- 暴力破解：每行一个 P,C（十进制 0..255），可设置线程数加速，输出全部候选密钥 + 耗时\n"
                  "- 封闭测试：给定单对/多对 P,C，列出所有满足的密钥，验证是否存在多个密钥\n")

    # ---------- helpers ----------
    def _get_key_bits(self) -> List[int]:
        K = self.ent_key.get().strip()
        if len(K) != 10 or any(c not in '01' for c in K):
            raise ValueError("密钥必须是 10 位比特串，例如 1010000010")
        return bits_str_to_list(K)

    def _log(self, s: str):
        self.log.insert("end", s + "\n")
        self.log.see("end")

    def _parse_pairs(self) -> List[Tuple[int, int]]:
        pairs = []
        raw = self.txt_pairs.get("1.0", "end").strip().splitlines()
        for line in raw:
            line = line.strip()
            if not line:
                continue
            try:
                p_str, c_str = [x.strip() for x in line.split(",")]
                p, c = int(p_str), int(c_str)
                assert 0 <= p <= 255 and 0 <= c <= 255
                pairs.append((p, c))
            except Exception:
                raise ValueError('暴力破解输入格式为每行 "P,C"，且 P,C 为 0..255 十进制整数')
        if not pairs:
            raise ValueError("请至少提供一行 P,C")
        return pairs

    # ---------- events ----------
    def on_encrypt(self):
        try:
            k10 = self._get_key_bits()
            if self.var_ascii.get():
                pt = self.ent_plain.get()
                out = encrypt_ascii(pt, bits_list_to_str(k10))
                self.ent_cipher.delete(0, "end")
                self.ent_cipher.insert(0, out.decode("latin1", errors="ignore"))
                self._log(f"[ENC ASCII] 输入长度 {len(pt)} -> 输出 {len(out)} 字节")
            else:
                P = self.ent_plain.get().strip()
                if len(P) != 8 or any(c not in '01' for c in P):
                    raise ValueError("明文必须是 8 位比特串")
                C = bits_list_to_str(sdes_encrypt_block(bits_str_to_list(P), k10))
                self.ent_cipher.delete(0, "end")
                self.ent_cipher.insert(0, C)
                self._log(f"[ENC] P={P} -> C={C}")
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_decrypt(self):
        try:
            k10 = self._get_key_bits()
            if self.var_ascii.get():
                ct = self.ent_cipher.get()
                out = decrypt_ascii(ct.encode("latin1", errors="ignore"), bits_list_to_str(k10))
                self.ent_plain.delete(0, "end")
                self.ent_plain.insert(0, out)
                self._log(f"[DEC ASCII] 输入 {len(ct)} 字符 -> 输出 {len(out)} 字符")
            else:
                C = self.ent_cipher.get().strip()
                if len(C) != 8 or any(c not in '01' for c in C):
                    raise ValueError("密文必须是 8 位比特串")
                P = bits_list_to_str(sdes_decrypt_block(bits_str_to_list(C), k10))
                self.ent_plain.delete(0, "end")
                self.ent_plain.insert(0, P)
                self._log(f"[DEC] C={C} -> P={P}")
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_crack(self):
        try:
            pairs = self._parse_pairs()
            threads = 0
            try:
                threads = int(self.ent_threads.get().strip())
            except:
                threads = 0
            t0 = time.time()
            # 用线程池避免卡顿；但 UI 更新要回到主线程
            def run_crack():
                keys = brute_force_keys(pairs, threads=threads)
                dt = time.time() - t0
                def update_ui():
                    if keys:
                        self._log(f"[CRACK] 候选密钥 {len(keys)} 个，用时 {dt:.4f}s")
                        for k in keys:
                            self._log("  " + k)
                    else:
                        self._log(f"[CRACK] 未找到密钥，用时 {dt:.4f}s")
                self.after(0, update_ui)
            # 交给后台线程
            executor = ThreadPoolExecutor(max_workers=1)
            executor.submit(run_crack)
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_multi_key(self):
        try:
            pairs = self._parse_pairs()
            threads = 0
            try:
                threads = int(self.ent_threads.get().strip())
            except:
                threads = 0
            t0 = time.time()
            def run_multi():
                keys = brute_force_keys(pairs, threads=threads)
                dt = time.time() - t0
                def update_ui():
                    if len(pairs) == 1:
                        self._log(f"[封闭测试] 单个 (P,C) 匹配 {len(keys)} 个密钥（{dt:.4f}s）：")
                    else:
                        self._log(f"[封闭测试] 多对 (P,C) 约束后剩余 {len(keys)} 个密钥（{dt:.4f}s）：")
                    for k in keys:
                        self._log("  " + k)
                self.after(0, update_ui)
            executor = ThreadPoolExecutor(max_workers=1)
            executor.submit(run_multi)
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_save(self):
        path = filedialog.asksaveasfilename(
            title="保存输出为文本",
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")]
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.log.get("1.0", "end"))
            self._log(f"[保存成功] {path}")


if __name__ == "__main__":
    app = SDESApp()
    app.mainloop()
