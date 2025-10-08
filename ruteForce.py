import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
import itertools


class SDES:
    def __init__(self):
        # 定义各种置换盒
        self.P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
        self.P8 = [6, 3, 7, 4, 8, 5, 10, 9]
        self.IP = [2, 6, 3, 1, 4, 8, 5, 7]
        self.IP_inv = [4, 1, 3, 5, 7, 2, 8, 6]
        self.EP = [4, 1, 2, 3, 2, 3, 4, 1]
        self.P4 = [2, 4, 3, 1]

        # S盒
        self.S1 = [
            [1, 0, 3, 2],
            [3, 2, 1, 0],
            [0, 2, 1, 3],
            [3, 1, 0, 2]
        ]

        self.S2 = [
            [0, 1, 2, 3],
            [2, 3, 1, 0],
            [3, 0, 1, 2],
            [2, 1, 0, 3]
        ]

    def permute(self, bits, table):
        """执行置换操作"""
        return [bits[i - 1] for i in table]

    def left_shift(self, bits, n):
        """左移n位"""
        return bits[n:] + bits[:n]

    def generate_keys(self, key):
        """生成子密钥k1和k2"""
        # P10置换
        p10_key = self.permute(key, self.P10)

        # 分成左右两部分
        left = p10_key[:5]
        right = p10_key[5:]

        # 左移1位
        left_shift1 = self.left_shift(left, 1)
        right_shift1 = self.left_shift(right, 1)

        # 生成k1
        k1 = self.permute(left_shift1 + right_shift1, self.P8)

        # 左移2位
        left_shift2 = self.left_shift(left_shift1, 2)
        right_shift2 = self.left_shift(right_shift1, 2)

        # 生成k2
        k2 = self.permute(left_shift2 + right_shift2, self.P8)

        return k1, k2

    def xor(self, bits1, bits2):
        """执行异或操作"""
        return [b1 ^ b2 for b1, b2 in zip(bits1, bits2)]

    def s_box(self, bits, s_box):
        """S盒替换"""
        row = bits[0] * 2 + bits[3]
        col = bits[1] * 2 + bits[2]
        value = s_box[row][col]
        return [value // 2, value % 2]

    def f_function(self, right, key):
        """轮函数F"""
        # 扩展置换
        expanded = self.permute(right, self.EP)

        # 与子密钥异或
        xor_result = self.xor(expanded, key)

        # S盒替换
        left_s = self.s_box(xor_result[:4], self.S1)
        right_s = self.s_box(xor_result[4:], self.S2)

        # P4置换
        p4_result = self.permute(left_s + right_s, self.P4)

        return p4_result

    def encrypt(self, plaintext, key):
        """加密函数"""
        # 生成子密钥
        k1, k2 = self.generate_keys(key)

        # 初始置换
        ip_text = self.permute(plaintext, self.IP)

        # 第一轮
        left = ip_text[:4]
        right = ip_text[4:]
        f_result = self.f_function(right, k1)
        new_right = self.xor(left, f_result)

        # 交换
        swapped = right + new_right

        # 第二轮
        left = swapped[:4]
        right = swapped[4:]
        f_result = self.f_function(right, k2)
        new_right = self.xor(left, f_result)

        # 最终置换
        ciphertext = self.permute(new_right + right, self.IP_inv)

        return ciphertext

    def decrypt(self, ciphertext, key):
        """解密函数"""
        # 生成子密钥
        k1, k2 = self.generate_keys(key)

        # 初始置换
        ip_text = self.permute(ciphertext, self.IP)

        # 第一轮
        left = ip_text[:4]
        right = ip_text[4:]
        f_result = self.f_function(right, k2)
        new_right = self.xor(left, f_result)

        # 交换
        swapped = right + new_right

        # 第二轮
        left = swapped[:4]
        right = swapped[4:]
        f_result = self.f_function(right, k1)
        new_right = self.xor(left, f_result)

        # 最终置换
        plaintext = self.permute(new_right + right, self.IP_inv)

        return plaintext


class SDESBruteForce:
    def __init__(self):
        self.sdes = SDES()
        self.found_key = None
        self.start_time = None
        self.end_time = None
        self.is_running = False
        self.progress = 0
        self.total_keys = 2 ** 10  # 10位密钥，共1024种可能

    def brute_force_single_thread(self, plaintexts, ciphertexts):
        """单线程暴力破解"""
        self.start_time = time.time()
        self.is_running = True
        self.found_key = None

        # 生成所有可能的10位密钥
        for i in range(self.total_keys):
            if not self.is_running:
                break

            # 将整数转换为10位二进制列表
            key = [int(bit) for bit in format(i, '010b')]

            # 检查该密钥是否能将所有的明文加密为对应的密文
            match_all = True
            for plaintext, ciphertext in zip(plaintexts, ciphertexts):
                encrypted = self.sdes.encrypt(plaintext, key)
                if encrypted != ciphertext:
                    match_all = False
                    break

            if match_all:
                self.found_key = key
                break

            # 更新进度
            self.progress = i + 1

        self.end_time = time.time()
        self.is_running = False
        return self.found_key

    def brute_force_multi_thread(self, plaintexts, ciphertexts, num_threads=4):
        """多线程暴力破解"""
        self.start_time = time.time()
        self.is_running = True
        self.found_key = None
        self.progress = 0

        # 分割密钥空间
        keys_per_thread = self.total_keys // num_threads
        threads = []

        # 创建线程
        for i in range(num_threads):
            start = i * keys_per_thread
            end = (i + 1) * keys_per_thread if i < num_threads - 1 else self.total_keys

            thread = threading.Thread(
                target=self._brute_force_range,
                args=(plaintexts, ciphertexts, start, end)
            )
            threads.append(thread)
            thread.start()

        # 等待所有线程完成
        for thread in threads:
            thread.join()

        self.end_time = time.time()
        self.is_running = False
        return self.found_key

    def _brute_force_range(self, plaintexts, ciphertexts, start, end):
        """在指定范围内暴力破解"""
        for i in range(start, end):
            if not self.is_running or self.found_key is not None:
                break

            # 将整数转换为10位二进制列表
            key = [int(bit) for bit in format(i, '010b')]

            # 检查该密钥是否能将所有的明文加密为对应的密文
            match_all = True
            for plaintext, ciphertext in zip(plaintexts, ciphertexts):
                encrypted = self.sdes.encrypt(plaintext, key)
                if encrypted != ciphertext:
                    match_all = False
                    break

            if match_all:
                self.found_key = key
                break

            # 更新进度
            with threading.Lock():
                self.progress += 1

    def stop_brute_force(self):
        """停止暴力破解"""
        self.is_running = False

    def get_elapsed_time(self):
        """获取已用时间"""
        if self.start_time is None:
            return 0
        elif self.end_time is None:
            return time.time() - self.start_time
        else:
            return self.end_time - self.start_time

    def get_progress_percentage(self):
        """获取进度百分比"""
        return (self.progress / self.total_keys) * 100


class SDESBruteForceGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DES 暴力破解工具")
        self.root.geometry("600x500")

        self.sdes = SDES()
        self.brute_force = SDESBruteForce()

        # 存储已知的明密文对
        self.known_pairs = []

        self.create_widgets()
        self.update_known_pairs_display()

    def create_widgets(self):
        # 已知明密文对输入区域
        pair_frame = tk.LabelFrame(self.root, text="已知明密文对")
        pair_frame.pack(pady=10, padx=10, fill=tk.X)

        tk.Label(pair_frame, text="明文 (8位二进制):").grid(row=0, column=0, padx=5, pady=5)
        self.plaintext_entry = tk.Entry(pair_frame, width=15)
        self.plaintext_entry.grid(row=0, column=1, padx=5, pady=5)

        tk.Label(pair_frame, text="密文 (8位二进制):").grid(row=0, column=2, padx=5, pady=5)
        self.ciphertext_entry = tk.Entry(pair_frame, width=15)
        self.ciphertext_entry.grid(row=0, column=3, padx=5, pady=5)

        tk.Button(pair_frame, text="添加对", command=self.add_known_pair).grid(row=0, column=4, padx=5, pady=5)

        # 已知对显示区域
        self.pairs_display = tk.Text(pair_frame, height=4, width=60)
        self.pairs_display.grid(row=1, column=0, columnspan=5, padx=5, pady=5, sticky="ew")

        # 暴力破解设置
        settings_frame = tk.LabelFrame(self.root, text="暴力破解设置")
        settings_frame.pack(pady=10, padx=10, fill=tk.X)

        tk.Label(settings_frame, text="线程数:").grid(row=0, column=0, padx=5, pady=5)
        self.threads_var = tk.StringVar(value="4")
        threads_combo = ttk.Combobox(settings_frame, textvariable=self.threads_var, values=["1", "2", "4", "8"])
        threads_combo.grid(row=0, column=1, padx=5, pady=5)



        # 按钮区域
        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=10)

        tk.Button(button_frame, text="开始单线程破解", command=self.start_single_thread).pack(side=tk.LEFT, padx=5)
        tk.Button(button_frame, text="开始多线程破解", command=self.start_multi_thread).pack(side=tk.LEFT, padx=5)
        tk.Button(button_frame, text="停止破解", command=self.stop_brute_force).pack(side=tk.LEFT, padx=5)
        tk.Button(button_frame, text="清空", command=self.clear_all).pack(side=tk.LEFT, padx=5)

        # 结果显示
        result_frame = tk.LabelFrame(self.root, text="破解结果")
        result_frame.pack(pady=10, padx=10, fill=tk.BOTH, expand=True)

        self.result_text = tk.Text(result_frame, height=10)
        self.result_text.pack(pady=5, padx=10, fill=tk.BOTH, expand=True)



    def add_known_pair(self):
        """添加已知明密文对"""
        plaintext = self.plaintext_entry.get()
        ciphertext = self.ciphertext_entry.get()

        if not self.validate_binary(plaintext, 8):
            messagebox.showerror("错误", "明文必须是8位二进制数!")
            return

        if not self.validate_binary(ciphertext, 8):
            messagebox.showerror("错误", "密文必须是8位二进制数!")
            return

        # 转换为整数列表
        plaintext_bits = [int(bit) for bit in plaintext]
        ciphertext_bits = [int(bit) for bit in ciphertext]

        self.known_pairs.append((plaintext_bits, ciphertext_bits))

        self.plaintext_entry.delete(0, tk.END)
        self.ciphertext_entry.delete(0, tk.END)

        self.update_known_pairs_display()

    def validate_binary(self, value, length):
        """验证二进制输入"""
        if len(value) != length:
            return False
        return all(bit in '01' for bit in value)

    def update_known_pairs_display(self):
        """更新已知对显示"""
        self.pairs_display.delete(1.0, tk.END)
        for i, (plaintext, ciphertext) in enumerate(self.known_pairs):
            plain_str = ''.join(str(bit) for bit in plaintext)
            cipher_str = ''.join(str(bit) for bit in ciphertext)
            self.pairs_display.insert(tk.END, f"对 {i + 1}: 明文={plain_str}, 密文={cipher_str}\n")

    def start_single_thread(self):
        """开始单线程暴力破解"""
        if len(self.known_pairs) == 0:
            messagebox.showerror("错误", "请至少添加一对已知明密文!")
            return

        # 提取所有明文和密文
        plaintexts = [pair[0] for pair in self.known_pairs]
        ciphertexts = [pair[1] for pair in self.known_pairs]

        # 在新线程中运行暴力破解
        thread = threading.Thread(target=self.run_brute_force, args=(plaintexts, ciphertexts, 1))
        thread.daemon = True
        thread.start()

    def start_multi_thread(self):
        """开始多线程暴力破解"""
        if len(self.known_pairs) == 0:
            messagebox.showerror("错误", "请至少添加一对已知明密文!")
            return

        # 提取所有明文和密文
        plaintexts = [pair[0] for pair in self.known_pairs]
        ciphertexts = [pair[1] for pair in self.known_pairs]

        # 获取线程数
        num_threads = int(self.threads_var.get())

        # 在新线程中运行暴力破解
        thread = threading.Thread(target=self.run_brute_force, args=(plaintexts, ciphertexts, num_threads))
        thread.daemon = True
        thread.start()

    def run_brute_force(self, plaintexts, ciphertexts, num_threads):
        """运行暴力破解"""
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, f"已知明密文对: {len(plaintexts)} 对\n")
        self.result_text.insert(tk.END, f"线程数: {num_threads}\n\n")

        # 重置进度
        self.brute_force.progress = 0

        # 执行暴力破解
        if num_threads == 1:
            found_key = self.brute_force.brute_force_single_thread(plaintexts, ciphertexts)
        else:
            found_key = self.brute_force.brute_force_multi_thread(plaintexts, ciphertexts, num_threads)

        # 显示结果
        if found_key:
            key_str = ''.join(str(bit) for bit in found_key)
            elapsed_time = self.brute_force.get_elapsed_time()

            self.result_text.insert(tk.END, f"\n破解成功!\n")
            self.result_text.insert(tk.END, f"找到密钥: {key_str}\n")
            self.result_text.insert(tk.END, f"用时: {elapsed_time:.6f} 秒\n")

            # 验证密钥
            self.verify_key(found_key, plaintexts, ciphertexts)
        else:
            self.result_text.insert(tk.END, "\n破解失败! 未找到匹配的密钥。\n")

    def verify_key(self, key, plaintexts, ciphertexts):
        """验证找到的密钥"""
        self.result_text.insert(tk.END, "\n验证结果:\n")
        for i, (plaintext, ciphertext) in enumerate(zip(plaintexts, ciphertexts)):
            encrypted = self.sdes.encrypt(plaintext, key)
            plain_str = ''.join(str(bit) for bit in plaintext)
            cipher_str = ''.join(str(bit) for bit in ciphertext)
            encrypted_str = ''.join(str(bit) for bit in encrypted)

            self.result_text.insert(tk.END,
                                    f"对 {i + 1}: 明文={plain_str}, 已知密文={cipher_str}, 计算密文={encrypted_str}")

            if encrypted == ciphertext:
                self.result_text.insert(tk.END, " ✓\n")
            else:
                self.result_text.insert(tk.END, " ✗\n")

    def stop_brute_force(self):
        """停止暴力破解"""
        self.brute_force.stop_brute_force()
        self.result_text.insert(tk.END, "\n破解已停止\n")

    def clear_all(self):
        """清空所有"""
        self.known_pairs = []
        self.update_known_pairs_display()
        self.result_text.delete(1.0, tk.END)





if __name__ == "__main__":
    root = tk.Tk()
    app = SDESBruteForceGUI(root)
    root.mainloop()