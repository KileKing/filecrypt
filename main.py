"""
文件加密工具 - GUI 主界面
拖入未加密文件 → 自动加密
拖入已加密文件 → 自动解密
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
import os
import sys

# 支持拖拽（需要 tkinterdnd2）
try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    HAS_DND = True
except ImportError:
    HAS_DND = False

from encrypt_core import encrypt_file, decrypt_file, is_encrypted_file


# ============================================================
# 颜色配置
# ============================================================
BG_DARK      = "#1a1a2e"
BG_CARD      = "#16213e"
BG_DROP      = "#0f3460"
ACCENT_BLUE  = "#4f9cf9"
ACCENT_GREEN = "#4ecca3"
ACCENT_RED   = "#e94560"
TEXT_MAIN    = "#eaeaea"
TEXT_MUTED   = "#888888"
BORDER_COLOR = "#2a2a4a"


class FileCryptApp:
    def __init__(self, root):
        self.root = root
        self.root.title("FileCrypt · 文件加密工具")
        self.root.geometry("520x420")
        self.root.resizable(False, False)
        self.root.configure(bg=BG_DARK)

        # 居中显示
        self.root.update_idletasks()
        w = self.root.winfo_width()
        h = self.root.winfo_height()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.root.geometry(f"+{(sw-w)//2}+{(sh-h)//2}")

        self._build_ui()

        if HAS_DND:
            self._setup_dnd()

    # ----------------------------------------------------------
    # UI 构建
    # ----------------------------------------------------------

    def _build_ui(self):
        # 标题栏
        title_frame = tk.Frame(self.root, bg=BG_DARK)
        title_frame.pack(fill='x', padx=24, pady=(20, 0))

        tk.Label(
            title_frame, text="🔒 FileCrypt",
            font=("Segoe UI", 18, "bold"),
            fg=ACCENT_BLUE, bg=BG_DARK
        ).pack(side='left')

        tk.Label(
            title_frame, text="文件加密工具",
            font=("Segoe UI", 11),
            fg=TEXT_MUTED, bg=BG_DARK
        ).pack(side='left', padx=(10, 0), pady=(4, 0))

        # 拖拽区域
        drop_outer = tk.Frame(self.root, bg=BORDER_COLOR)
        drop_outer.pack(fill='both', expand=True, padx=24, pady=16)

        self.drop_frame = tk.Frame(drop_outer, bg=BG_DROP, cursor="hand2")
        self.drop_frame.pack(fill='both', expand=True, padx=1, pady=1)

        self.icon_label = tk.Label(
            self.drop_frame, text="📂",
            font=("Segoe UI Emoji", 36),
            bg=BG_DROP, fg=TEXT_MAIN
        )
        self.icon_label.pack(pady=(30, 8))

        self.hint_label = tk.Label(
            self.drop_frame,
            text="将文件拖拽到此处" if HAS_DND else "点击选择文件",
            font=("Segoe UI", 13, "bold"),
            bg=BG_DROP, fg=TEXT_MAIN
        )
        self.hint_label.pack()

        self.sub_hint = tk.Label(
            self.drop_frame,
            text="自动识别：加密文件 → 解密 / 普通文件 → 加密",
            font=("Segoe UI", 9),
            bg=BG_DROP, fg=TEXT_MUTED
        )
        self.sub_hint.pack(pady=(4, 0))

        # 点击选择文件
        for w in [self.drop_frame, self.icon_label, self.hint_label, self.sub_hint]:
            w.bind("<Button-1>", self._on_click_select)

        # 进度条
        progress_frame = tk.Frame(self.root, bg=BG_DARK)
        progress_frame.pack(fill='x', padx=24, pady=(0, 6))

        self.progress_var = tk.DoubleVar()
        self.progress = ttk.Progressbar(
            progress_frame, variable=self.progress_var,
            maximum=100, length=472
        )
        style = ttk.Style()
        style.theme_use('clam')
        style.configure(
            "TProgressbar",
            troughcolor=BG_CARD,
            background=ACCENT_BLUE,
            bordercolor=BORDER_COLOR,
            lightcolor=ACCENT_BLUE,
            darkcolor=ACCENT_BLUE,
        )
        self.progress.pack(fill='x')

        # 状态栏
        status_frame = tk.Frame(self.root, bg=BG_DARK)
        status_frame.pack(fill='x', padx=24, pady=(0, 16))

        self.status_label = tk.Label(
            status_frame,
            text="就绪",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED, bg=BG_DARK,
            anchor='w'
        )
        self.status_label.pack(side='left', fill='x', expand=True)

        self.size_label = tk.Label(
            status_frame,
            text="",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED, bg=BG_DARK,
            anchor='e'
        )
        self.size_label.pack(side='right')

    def _setup_dnd(self):
        self.drop_frame.drop_target_register(DND_FILES)
        self.drop_frame.dnd_bind('<<Drop>>', self._on_drop)

    # ----------------------------------------------------------
    # 事件处理
    # ----------------------------------------------------------

    def _on_drop(self, event):
        path = event.data.strip()
        # Windows 拖拽路径可能带花括号
        if path.startswith('{') and path.endswith('}'):
            path = path[1:-1]
        self._process_file(path)

    def _on_click_select(self, event=None):
        from tkinter import filedialog
        path = filedialog.askopenfilename(title="选择文件")
        if path:
            self._process_file(path)

    def _process_file(self, input_path: str):
        if not os.path.isfile(input_path):
            messagebox.showerror("错误", "请选择一个有效的文件")
            return

        file_size = os.path.getsize(input_path)
        self.size_label.config(text=self._format_size(file_size))

        encrypted = is_encrypted_file(input_path)

        if encrypted:
            # 解密：去掉 .enc 后缀，或加 _dec
            base = input_path
            if base.endswith('.enc'):
                output_path = base[:-4]
            else:
                name, ext = os.path.splitext(base)
                output_path = name + '_dec' + ext
            action = "解密"
            func = decrypt_file
        else:
            # 加密：加 .enc 后缀
            output_path = input_path + '.enc'
            action = "加密"
            func = encrypt_file

        # 如果输出文件已存在，询问是否覆盖
        if os.path.exists(output_path):
            if not messagebox.askyesno("文件已存在", f"输出文件已存在：\n{output_path}\n\n是否覆盖？"):
                return

        self._set_busy(True, f"正在{action}...")
        threading.Thread(
            target=self._run_task,
            args=(func, input_path, output_path, action),
            daemon=True
        ).start()

    def _run_task(self, func, input_path, output_path, action):
        try:
            def progress_cb(done, total):
                if total > 0:
                    pct = min(done / total * 100, 100)
                    self.root.after(0, self.progress_var.set, pct)
                    self.root.after(0, self.status_label.config, {
                        'text': f"正在{action}... {self._format_size(done)} / {self._format_size(total)}"
                    })

            func(input_path, output_path, progress_callback=progress_cb)

            out_name = os.path.basename(output_path)
            self.root.after(0, self._on_success, action, out_name, output_path)

        except Exception as e:
            self.root.after(0, self._on_error, str(e))

    def _on_success(self, action, out_name, output_path):
        self._set_busy(False)
        self.progress_var.set(100)
        self.status_label.config(
            text=f"✓ {action}完成 → {out_name}",
            fg=ACCENT_GREEN
        )
        self.icon_label.config(text="✅")
        self.hint_label.config(text=f"{action}成功！", fg=ACCENT_GREEN)
        self.sub_hint.config(text=f"输出：{output_path}", fg=TEXT_MUTED)

        # 3秒后重置
        self.root.after(3000, self._reset_ui)

    def _on_error(self, msg):
        self._set_busy(False)
        self.progress_var.set(0)
        self.status_label.config(text=f"✗ 失败：{msg}", fg=ACCENT_RED)
        self.icon_label.config(text="❌")
        self.hint_label.config(text="操作失败", fg=ACCENT_RED)
        self.sub_hint.config(text=msg, fg=ACCENT_RED)
        messagebox.showerror("操作失败", msg)
        self.root.after(3000, self._reset_ui)

    def _reset_ui(self):
        self.progress_var.set(0)
        self.icon_label.config(text="📂", fg=TEXT_MAIN)
        self.hint_label.config(
            text="将文件拖拽到此处" if HAS_DND else "点击选择文件",
            fg=TEXT_MAIN
        )
        self.sub_hint.config(
            text="自动识别：加密文件 → 解密 / 普通文件 → 加密",
            fg=TEXT_MUTED
        )
        self.status_label.config(text="就绪", fg=TEXT_MUTED)
        self.size_label.config(text="")

    def _set_busy(self, busy: bool, text: str = ""):
        if busy:
            self.status_label.config(text=text, fg=ACCENT_BLUE)
            self.hint_label.config(fg=TEXT_MUTED)
        self.drop_frame.config(cursor="watch" if busy else "hand2")

    @staticmethod
    def _format_size(size: int) -> str:
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"


# ============================================================
# 入口
# ============================================================

def main():
    if HAS_DND:
        root = TkinterDnD.Tk()
    else:
        root = tk.Tk()

    app = FileCryptApp(root)
    root.mainloop()


if __name__ == '__main__':
    main()
