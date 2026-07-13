# 安装依赖
pip install tkinterdnd2 pyinstaller

# 打包成单个 exe（无需安装 Python）
pyinstaller --onefile --windowed --name FileCrypt --icon=icon.ico main.py

# 没有 icon.ico 的话去掉 --icon 参数：
# pyinstaller --onefile --windowed --name FileCrypt main.py

# 打包完成后 exe 在 dist/FileCrypt.exe
