"""
私有加密算法核心
三层加密：XOR Stream → S-box 置换 → 块间扰动
每层独立加盐，密钥硬编码在软件内部
"""

import os
import hashlib
import struct

# ============================================================
# 硬编码密钥材料（修改这里可以生成不同版本的软件）
# ============================================================
_MASTER_KEY = b'\xA3\x7F\x2C\x91\xE5\x44\xBB\x08\xD1\x6E\x33\xF0\x99\x5A\x27\xC4' \
              b'\x81\x0D\x76\xEA\x3B\xCC\x58\x14\x92\xE7\x4F\x2A\xD0\x6B\x38\xF5'

# 每层硬编码附加盐（修改这里可以进一步区分不同版本）
_SALT_XOR   = b'\x5D\xA2\x9F\x3C\x71\xE8\x04\xB6\xCF\x28\x8A\x47\xD3\x6C\x19\xF1'
_SALT_SBOX  = b'\x2B\xE4\x93\x7A\xF6\x51\xCC\x0E\x85\x3D\xA9\x64\x17\xBE\x72\x40'
_SALT_BLOCK = b'\x98\x1C\x6F\xD5\x43\xAA\x27\x8B\xE0\x5F\x34\xC7\x90\x2D\xB8\x61'

_MAGIC = b'PRV2'       # 文件头魔数（v2，与旧版区分）
_VERSION = b'\x02'     # 版本号
_BLOCK_SIZE = 4096     # 块大小 4KB

# 文件头布局：
# [MAGIC 4B][VERSION 1B][IV 16B][SALT_XOR 16B][SALT_SBOX 16B][SALT_BLOCK 16B][FILE_SIZE 8B]
# 总头部大小 = 4+1+16+16+16+16+8 = 77 字节
_HEADER_SIZE = 77


# ============================================================
# 工具函数
# ============================================================

def _derive_components(master_key: bytes, iv: bytes,
                        salt_xor: bytes, salt_sbox: bytes, salt_block: bytes):
    """从主密钥 + IV + 每层独立盐 派生各层所需材料"""
    base = hashlib.sha256(master_key + iv).digest()

    # 第一层：XOR 流种子（混入 XOR 层盐 + 硬编码盐）
    xor_seed = hashlib.sha256(base + b'XOR' + salt_xor + _SALT_XOR).digest()

    # 第二层：S-box 种子（混入 SBOX 层盐 + 硬编码盐）
    sbox_seed = hashlib.sha256(base + b'SBOX' + salt_sbox + _SALT_SBOX).digest()

    # 第三层：块扰动初始值（混入 BLOCK 层盐 + 硬编码盐）
    block_seed = hashlib.sha256(base + b'BLOCK' + salt_block + _SALT_BLOCK).digest()

    return xor_seed, sbox_seed, block_seed


def _build_sbox(sbox_seed: bytes) -> tuple:
    """用种子生成 S-box 和逆 S-box（256字节置换表）"""
    table = list(range(256))
    rng_bytes = bytearray()
    counter = 0
    while len(rng_bytes) < 512:
        rng_bytes += hashlib.sha256(sbox_seed + counter.to_bytes(4, 'little')).digest()
        counter += 1

    for i in range(255, 0, -1):
        j = int.from_bytes(rng_bytes[i*2:i*2+2], 'big') % (i + 1)
        table[i], table[j] = table[j], table[i]

    sbox = bytes(table)
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    inv_sbox = bytes(inv)

    return sbox, inv_sbox


def _xor_stream(data: bytes, xor_seed: bytes, offset: int) -> bytes:
    """生成 XOR 密钥流并与数据异或"""
    result = bytearray(len(data))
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
    """块间扰动：用前一块校验值扰动当前块"""
    disturbed = bytearray(block)
    cs = prev_checksum & 0xFF
    for i in range(len(disturbed)):
        disturbed[i] ^= (cs + i) & 0xFF
        cs = (cs * 31 + disturbed[i]) & 0xFF
    new_checksum = 0
    for b in disturbed:
        new_checksum = (new_checksum * 31 + b) & 0xFFFF
    return bytes(disturbed), new_checksum


def _block_undisturb(block: bytes, prev_checksum: int) -> tuple:
    """块间扰动逆操作"""
    result = bytearray(block)
    cs = prev_checksum & 0xFF
    new_checksum = 0
    for b in block:
        new_checksum = (new_checksum * 31 + b) & 0xFFFF

    for i in range(len(result)):
        encrypted_byte = result[i]
        result[i] ^= (cs + i) & 0xFF
        cs = (cs * 31 + encrypted_byte) & 0xFF

    return bytes(result), new_checksum


# ============================================================
# 主加密 / 解密函数
# ============================================================

def encrypt_file(input_path: str, output_path: str, progress_callback=None):
    """加密文件"""
    iv         = os.urandom(16)
    salt_xor   = os.urandom(16)   # 第一层随机盐
    salt_sbox  = os.urandom(16)   # 第二层随机盐
    salt_block = os.urandom(16)   # 第三层随机盐

    xor_seed, sbox_seed, block_seed = _derive_components(
        _MASTER_KEY, iv, salt_xor, salt_sbox, salt_block
    )
    sbox, _ = _build_sbox(sbox_seed)

    file_size = os.path.getsize(input_path)

    with open(input_path, 'rb') as fin, open(output_path, 'wb') as fout:
        # 写文件头
        fout.write(_MAGIC)
        fout.write(_VERSION)
        fout.write(iv)
        fout.write(salt_xor)
        fout.write(salt_sbox)
        fout.write(salt_block)
        fout.write(struct.pack('>Q', file_size))

        prev_checksum = int.from_bytes(block_seed[:2], 'big')
        processed = 0
        block_idx = 0

        while True:
            chunk = fin.read(_BLOCK_SIZE)
            if not chunk:
                break

            layer1 = _xor_stream(chunk, xor_seed, block_idx * _BLOCK_SIZE)
            layer2 = _apply_sbox(layer1, sbox)
            layer3, prev_checksum = _block_disturb(layer2, prev_checksum)

            fout.write(layer3)
            processed += len(chunk)
            block_idx += 1

            if progress_callback:
                progress_callback(processed, file_size)


def decrypt_file(input_path: str, output_path: str, progress_callback=None):
    """解密文件"""
    with open(input_path, 'rb') as fin:
        magic = fin.read(4)
        if magic != _MAGIC:
            raise ValueError("不是有效的加密文件，或不是本软件加密的文件")

        version = fin.read(1)
        if version != _VERSION:
            raise ValueError(f"版本不匹配: {version}")

        iv         = fin.read(16)
        salt_xor   = fin.read(16)
        salt_sbox  = fin.read(16)
        salt_block = fin.read(16)
        original_size = struct.unpack('>Q', fin.read(8))[0]

        xor_seed, sbox_seed, block_seed = _derive_components(
            _MASTER_KEY, iv, salt_xor, salt_sbox, salt_block
        )
        _, inv_sbox = _build_sbox(sbox_seed)

        encrypted_size = os.path.getsize(input_path) - _HEADER_SIZE

        with open(output_path, 'wb') as fout:
            prev_checksum = int.from_bytes(block_seed[:2], 'big')
            processed = 0
            block_idx = 0

            while True:
                chunk = fin.read(_BLOCK_SIZE)
                if not chunk:
                    break

                layer2, prev_checksum = _block_undisturb(chunk, prev_checksum)
                layer1 = _apply_sbox(layer2, inv_sbox)
                plain  = _xor_stream(layer1, xor_seed, block_idx * _BLOCK_SIZE)

                fout.write(plain)
                processed += len(chunk)
                block_idx += 1

                if progress_callback:
                    progress_callback(processed, encrypted_size)

        with open(output_path, 'r+b') as f:
            f.truncate(original_size)


def is_encrypted_file(path: str) -> bool:
    """判断文件是否为本软件加密的文件"""
    try:
        with open(path, 'rb') as f:
            return f.read(4) == _MAGIC
    except Exception:
        return False
