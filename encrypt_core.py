"""
私有加密算法核心
三层加密：XOR Stream → S-box 置换 → 块间扰动
密钥硬编码在软件内部
"""

import os
import hashlib
import struct

# ============================================================
# 硬编码密钥材料（修改这里可以生成不同版本的软件）
# ============================================================
_MASTER_KEY = b'\xA3\x7F\x2C\x91\xE5\x44\xBB\x08\xD1\x6E\x33\xF0\x99\x5A\x27\xC4' \
              b'\x81\x0D\x76\xEA\x3B\xCC\x58\x14\x92\xE7\x4F\x2A\xD0\x6B\x38\xF5'

_MAGIC = b'PRIV'       # 文件头魔数
_VERSION = b'\x01'     # 版本号
_BLOCK_SIZE = 4096     # 块大小 4KB


# ============================================================
# 工具函数
# ============================================================

def _derive_components(master_key: bytes, iv: bytes):
    """从主密钥 + IV 派生各层所需材料"""
    seed = hashlib.sha256(master_key + iv).digest()

    # 第一层：XOR 流种子
    xor_seed = hashlib.sha256(seed + b'XOR').digest()

    # 第二层：S-box 种子（生成置换表）
    sbox_seed = hashlib.sha256(seed + b'SBOX').digest()

    # 第三层：块扰动初始值
    block_seed = hashlib.sha256(seed + b'BLOCK').digest()

    return xor_seed, sbox_seed, block_seed


def _build_sbox(sbox_seed: bytes) -> tuple:
    """用种子生成 S-box 和逆 S-box（256字节置换表）"""
    # 用种子做 Fisher-Yates shuffle 生成置换表
    table = list(range(256))
    seed_ext = hashlib.sha512(sbox_seed).digest()
    # 扩展种子到足够长度
    rng_state = seed_ext
    rng_bytes = bytearray()
    counter = 0
    while len(rng_bytes) < 512:
        rng_bytes += hashlib.sha256(rng_state + counter.to_bytes(4, 'little')).digest()
        counter += 1

    for i in range(255, 0, -1):
        j = int.from_bytes(rng_bytes[i*2:i*2+2], 'big') % (i + 1)
        table[i], table[j] = table[j], table[i]

    sbox = bytes(table)
    # 生成逆表
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    inv_sbox = bytes(inv)

    return sbox, inv_sbox


def _xor_stream(data: bytes, xor_seed: bytes, offset: int) -> bytes:
    """生成 XOR 密钥流并与数据异或"""
    result = bytearray(len(data))
    # 按 32 字节块生成密钥流
    keystream = bytearray()
    block_idx = offset // 32
    while len(keystream) < len(data) + 32:
        keystream += hashlib.sha256(
            xor_seed + block_idx.to_bytes(8, 'little')
        ).digest()
        block_idx += 1

    start = offset % 32
    for i in range(len(data)):
        result[i] = data[i] ^ keystream[start + i]

    return bytes(result)


def _apply_sbox(data: bytes, sbox: bytes) -> bytes:
    """S-box 置换"""
    return bytes(sbox[b] for b in data)


def _block_disturb(block: bytes, prev_checksum: int) -> tuple:
    """块间扰动：用前一块校验值扰动当前块，返回扰动后数据和新校验值"""
    disturbed = bytearray(block)
    cs = prev_checksum & 0xFF
    for i in range(len(disturbed)):
        disturbed[i] ^= (cs + i) & 0xFF
        cs = (cs * 31 + disturbed[i]) & 0xFF
    # 计算本块校验值供下一块使用
    new_checksum = 0
    for b in disturbed:
        new_checksum = (new_checksum * 31 + b) & 0xFFFF
    return bytes(disturbed), new_checksum


def _block_undisturb(block: bytes, prev_checksum: int) -> tuple:
    """块间扰动逆操作"""
    result = bytearray(block)
    cs = prev_checksum & 0xFF
    # 计算本块校验值（从加密后的 block 算，与 disturb 保持一致）
    new_checksum = 0
    for b in block:
        new_checksum = (new_checksum * 31 + b) & 0xFFFF

    for i in range(len(result)):
        encrypted_byte = result[i]          # 保存加密字节
        result[i] ^= (cs + i) & 0xFF        # 还原原始字节
        cs = (cs * 31 + encrypted_byte) & 0xFF  # cs 用加密字节更新（与 disturb 一致）

    return bytes(result), new_checksum


# ============================================================
# 主加密 / 解密函数
# ============================================================

def encrypt_file(input_path: str, output_path: str, progress_callback=None):
    """加密文件"""
    iv = os.urandom(16)
    xor_seed, sbox_seed, block_seed = _derive_components(_MASTER_KEY, iv)
    sbox, _ = _build_sbox(sbox_seed)

    file_size = os.path.getsize(input_path)

    with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
        # 写文件头
        fout.write(_MAGIC)
        fout.write(_VERSION)
        fout.write(iv)
        # 写原始文件大小（8字节，用于解密后截断padding）
        fout.write(struct.pack('>Q', file_size))

        prev_checksum = int.from_bytes(block_seed[:2], 'big')
        processed = 0
        block_idx = 0

        while True:
            chunk = fin.read(_BLOCK_SIZE)
            if not chunk:
                break

            # 第一层：XOR 流
            layer1 = _xor_stream(chunk, xor_seed, block_idx * _BLOCK_SIZE)
            # 第二层：S-box 置换
            layer2 = _apply_sbox(layer1, sbox)
            # 第三层：块间扰动
            layer3, prev_checksum = _block_disturb(layer2, prev_checksum)

            fout.write(layer3)
            processed += len(chunk)
            block_idx += 1

            if progress_callback:
                progress_callback(processed, file_size)


def decrypt_file(input_path: str, output_path: str, progress_callback=None):
    """解密文件"""
    with open(input_path, 'rb') as fin:
        # 读文件头
        magic = fin.read(4)
        if magic != _MAGIC:
            raise ValueError("不是有效的加密文件，或不是本软件加密的文件")

        version = fin.read(1)
        if version != _VERSION:
            raise ValueError(f"版本不匹配: {version}")

        iv = fin.read(16)
        original_size = struct.unpack('>Q', fin.read(8))[0]

        xor_seed, sbox_seed, block_seed = _derive_components(_MASTER_KEY, iv)
        _, inv_sbox = _build_sbox(sbox_seed)

        encrypted_size = os.path.getsize(input_path) - (4 + 1 + 16 + 8)

        with open(output_path, 'wb') as fout:
            prev_checksum = int.from_bytes(block_seed[:2], 'big')
            processed = 0
            block_idx = 0

            while True:
                chunk = fin.read(_BLOCK_SIZE)
                if not chunk:
                    break

                # 逆第三层：块间扰动逆操作
                layer2, prev_checksum = _block_undisturb(chunk, prev_checksum)
                # 逆第二层：逆 S-box
                layer1 = _apply_sbox(layer2, inv_sbox)
                # 逆第一层：XOR 流（XOR 自逆）
                plain = _xor_stream(layer1, xor_seed, block_idx * _BLOCK_SIZE)

                fout.write(plain)
                processed += len(chunk)
                block_idx += 1

                if progress_callback:
                    progress_callback(processed, encrypted_size)

        # 截断到原始大小
        with open(output_path, 'r+b') as f:
            f.truncate(original_size)


def is_encrypted_file(path: str) -> bool:
    """判断文件是否为本软件加密的文件"""
    try:
        with open(path, 'rb') as f:
            return f.read(4) == _MAGIC
    except Exception:
        return False
