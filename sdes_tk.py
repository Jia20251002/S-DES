# -*- coding: utf-8 -*-
"""
S-DES Tkinter GUI（覆盖5个关卡）
依赖：仅标准库；需与 sdes_core.py 放一起
"""
import tkinter as tk
from tkinter import messagebox, scrolledtext, filedialog
import time
from concurrent.futures import ThreadPoolExecutor
from sdes_core import (
    bits_str_to_list, bits_list_to_str,
    sdes_encrypt_block, sdes_decrypt_block,
    encrypt_ascii, decrypt_ascii, brute_force_keys
)

class SDESApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("S-DES (Tkinter)")
        self.geometry("840x600")
        self._build_ui()

    def _build_ui(self):
        frm = tk.Frame(self); frm.pack(padx=10, pady=8, fill="x")

        tk.Label(frm, text="10-bit 密钥 K:").grid(row=0, column=0, sticky="w")
        self.ent_key = tk.Entry(frm, width=30); self.ent_key.grid(row=0, column=1, sticky="we")
        self.ent_key.insert(0, "1010000010")

        self.var_ascii = tk.IntVar()
        tk.Checkbutton(frm, text="ASCII 模式（逐字节）", variable=self.var_ascii).grid(row=1, column=0, sticky="w")
        tk.Label(frm, text="暴力破解线程数：").grid(row=1, column=1, sticky="e")
        self.ent_threads = tk.Entry(frm, width=6); self.ent_threads.insert(0, "0")
        self.ent_threads.grid(row=1, column=2, sticky="w")

        tk.Label(frm, text="明文 (8-bit 或字符串)：").grid(row=2, column=0, sticky="w")
        self.ent_plain = tk.Entry(frm, width=60); self.ent_plain.grid(row=2, column=1, columnspan=2, sticky="we")
        self.ent_plain.insert(0, "11010111")

        tk.Label(frm, text="密文 (8-bit 或 latin1 显示)：").grid(row=3, column=0, sticky="w")
        self.ent_cipher = tk.Entry(frm, width=60); self.ent_cipher.grid(row=3, column=1, columnspan=2, sticky="we")

        tk.Button(frm, text="加密 →", command=self.on_encrypt).grid(row=4, column=1, sticky="e", pady=6)
        tk.Button(frm, text="解密 ←", command=self.on_decrypt).grid(row=4, column=2, sticky="w", pady=6)

        tk.Label(frm, text='暴力破解输入（每行 "P,C" 十进制；例：215,232）：').grid(row=5, column=0, columnspan=3, sticky="w", pady=(8,0))
        self.txt_pairs = scrolledtext.ScrolledText(frm, height=5, width=60)
        self.txt_pairs.grid(row=6, column=0, columnspan=3, sticky="we")
        self.txt_pairs.insert("end", "215,232\n")

        tk.Button(frm, text="暴力破解密钥", command=self.on_crack).grid(row=7, column=0, sticky="w", pady=5)
        tk.Button(frm, text="封闭测试：列出所有满足密钥", command=self.on_multi_key).grid(row=7, column=1, sticky="w", pady=5)
        tk.Button(frm, text="保存输出为文本...", command=self.on_save).grid(row=7, column=2, sticky="e")

        tk.Label(self, text="输出 / 日志：").pack(anchor="w", padx=10)
        self.log = scrolledtext.ScrolledText(self, height=16); self.log.pack(fill="both", expand=True, padx=10, pady=(0,10))
        self._hint()

    def _hint(self):
        self._log("提示：基本加/解密、ASCII、暴力破解（多线程）、封闭测试（多密钥现象）。")

    def _get_key_bits(self):
        K = self.ent_key.get().strip()
        if len(K) != 10 or any(c not in '01' for c in K):
            raise ValueError("密钥必须是 10 位比特串")
        return bits_str_to_list(K)

    def _parse_pairs(self):
        pairs = []
        for line in self.txt_pairs.get("1.0", "end").strip().splitlines():
            line = line.strip()
            if not line: continue
            try:
                p, c = [int(x.strip()) for x in line.split(",")]
                if not (0 <= p <= 255 and 0 <= c <= 255): raise ValueError
                pairs.append((p,c))
            except:
                raise ValueError('格式应为每行 "P,C"（十进制 0..255）')
        if not pairs: raise ValueError("请至少提供一行 P,C")
        return pairs

    def _log(self, s: str):
        self.log.insert("end", s + "\n"); self.log.see("end")

    def on_encrypt(self):
        try:
            k10 = self._get_key_bits()
            if self.var_ascii.get():
                pt = self.ent_plain.get()
                out = encrypt_ascii(pt, self.ent_key.get().strip())
                self.ent_cipher.delete(0, "end")
                self.ent_cipher.insert(0, out.decode("latin1", errors="ignore"))
                self._log(f"[ENC ASCII] 输入 {len(pt)} -> 输出 {len(out)} 字节")
            else:
                P = self.ent_plain.get().strip()
                if len(P) != 8 or any(c not in '01' for c in P): raise ValueError("明文必须是 8 位比特串")
                C = bits_list_to_str(sdes_encrypt_block(bits_str_to_list(P), k10))
                self.ent_cipher.delete(0, "end"); self.ent_cipher.insert(0, C)
                self._log(f"[ENC] P={P} -> C={C}")
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_decrypt(self):
        try:
            k10 = self._get_key_bits()
            if self.var_ascii.get():
                ct = self.ent_cipher.get()
                out = decrypt_ascii(ct.encode("latin1", errors="ignore"), self.ent_key.get().strip())
                self.ent_plain.delete(0, "end"); self.ent_plain.insert(0, out)
                self._log(f"[DEC ASCII] 输入 {len(ct)} -> 输出 {len(out)}")
            else:
                C = self.ent_cipher.get().strip()
                if len(C) != 8 or any(c not in '01' for c in C): raise ValueError("密文必须是 8 位比特串")
                P = bits_list_to_str(sdes_decrypt_block(bits_str_to_list(C), k10))
                self.ent_plain.delete(0, "end"); self.ent_plain.insert(0, P)
                self._log(f"[DEC] C={C} -> P={P}")
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_crack(self):
        try:
            pairs = self._parse_pairs()
            threads = 0
            try: threads = int(self.ent_threads.get().strip())
            except: threads = 0
            t0 = time.time()
            def task():
                keys = brute_force_keys(pairs, threads=threads)
                dt = time.time() - t0
                self.after(0, lambda: [
                    self._log(f"[CRACK] 候选 {len(keys)} 个，用时 {dt:.4f}s"),
                    *[self._log("  "+k) for k in keys]
                ])
            ThreadPoolExecutor(max_workers=1).submit(task)
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_multi_key(self):
        try:
            pairs = self._parse_pairs()
            threads = 0
            try: threads = int(self.ent_threads.get().strip())
            except: threads = 0
            t0 = time.time()
            def task():
                keys = brute_force_keys(pairs, threads=threads)
                dt = time.time() - t0
                head = "单对 (P,C)" if len(pairs)==1 else "多对 (P,C)"
                self.after(0, lambda: [
                    self._log(f"[封闭测试] {head} 匹配 {len(keys)} 个密钥（{dt:.4f}s）"),
                    *[self._log("  "+k) for k in keys]
                ])
            ThreadPoolExecutor(max_workers=1).submit(task)
        except Exception as e:
            messagebox.showerror("错误", str(e))

    def on_save(self):
        path = filedialog.asksaveasfilename(
            title="保存输出为文本", defaultextension=".txt",
            filetypes=[("Text Files","*.txt"),("All Files","*.*")]
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.log.get("1.0", "end"))
            self._log(f"[保存成功] {path}")

if __name__ == "__main__":
    SDESApp().mainloop()
