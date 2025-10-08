import tkinter as tk
from tkinter import messagebox
import numpy as np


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


class SDESGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DES 加密/解密工具")
        self.root.geometry("500x400")

        self.sdes = SDES()

        self.create_widgets()

    def create_widgets(self):
        # 输入数据
        tk.Label(self.root, text="8位明文/密文 (二进制):").pack(pady=5)
        self.data_entry = tk.Entry(self.root, width=20)
        self.data_entry.pack(pady=5)

        # 输入密钥
        tk.Label(self.root, text="10位密钥 (二进制):").pack(pady=5)
        self.key_entry = tk.Entry(self.root, width=20)
        self.key_entry.pack(pady=5)

        # 按钮
        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=10)

        tk.Button(button_frame, text="加密", command=self.encrypt).pack(side=tk.LEFT, padx=5)
        tk.Button(button_frame, text="解密", command=self.decrypt).pack(side=tk.LEFT, padx=5)
        tk.Button(button_frame, text="清空", command=self.clear).pack(side=tk.LEFT, padx=5)

        # 结果显示
        tk.Label(self.root, text="结果:").pack(pady=5)
        self.result_text = tk.Text(self.root, height=10, width=60)
        self.result_text.pack(pady=5, padx=10, fill=tk.BOTH, expand=True)

    def validate_input(self, data, key):
        """验证输入数据"""
        if len(data) != 8 or not all(bit in '01' for bit in data):
            messagebox.showerror("错误", "请输入8位二进制数据!")
            return False

        if len(key) != 10 or not all(bit in '01' for bit in key):
            messagebox.showerror("错误", "请输入10位二进制密钥!")
            return False

        return True

    def encrypt(self):
        """加密操作"""
        data = self.data_entry.get()
        key = self.key_entry.get()

        if not self.validate_input(data, key):
            return

        # 转换为整数列表
        data_bits = [int(bit) for bit in data]
        key_bits = [int(bit) for bit in key]

        # 加密
        ciphertext = self.sdes.encrypt(data_bits, key_bits)

        # 显示结果
        result_str = "明文: " + data + "\n"
        result_str += "密钥: " + key + "\n"
        result_str += "密文: " + ''.join(str(bit) for bit in ciphertext) + "\n\n"

        self.result_text.insert(tk.END, result_str)
        self.result_text.see(tk.END)

    def decrypt(self):
        """解密操作"""
        data = self.data_entry.get()
        key = self.key_entry.get()

        if not self.validate_input(data, key):
            return

        # 转换为整数列表
        data_bits = [int(bit) for bit in data]
        key_bits = [int(bit) for bit in key]

        # 解密
        plaintext = self.sdes.decrypt(data_bits, key_bits)

        # 显示结果
        result_str = "密文: " + data + "\n"
        result_str += "密钥: " + key + "\n"
        result_str += "明文: " + ''.join(str(bit) for bit in plaintext) + "\n\n"

        self.result_text.insert(tk.END, result_str)
        self.result_text.see(tk.END)

    def clear(self):
        """清空输入和结果"""
        self.data_entry.delete(0, tk.END)
        self.key_entry.delete(0, tk.END)
        self.result_text.delete(1.0, tk.END)


if __name__ == "__main__":
    root = tk.Tk()
    app = SDESGUI(root)
    root.mainloop()