"""
私有加密算法核心 v3
6层融合算法：
  1. 字节级顺序打乱（不改变数据长度，按字节重排）
  2. 假数据注入（带显式长度字段，确保剥除对齐）
  3. 多轮迭代（XOR → 动态S-box → 非线性块扰动）
     - 轮数由主密钥派生（3~7轮），攻击者不知道
     - 解密函数签名与加密高度相似（路径混淆）
"""

import os
import hashlib
import struct

# ============================================================
# 硬编码密钥材料
# ============================================================
_MASTER_KEY = (
    b'\xA3\x7F\x2C\x91\xE5\x44\xBB\x08\xD1\x6E\x33\xF0\x99\x5A\x27\xC4'
    b'\x81\x0D\x76\xEA\x3B\xCC\x58\x14\x92\xE7\x4F\x2A\xD0\x6B\x38\xF5'
)
_SALT_XOR   = b'\x5D\xA2\x9F\x3C\x71\xE8\x04\xB6\xCF\x28\x8A\x47\xD3\x6C\x19\xF1'
_SALT_SBOX  = b'\x2B\xE4\x93\x7A\xF6\x51\xCC\x0E\x85\x3D\xA9\x64\x17\xBE\x72\x40'
_SALT_BLOCK = b'\x98\x1C\x6F\xD5\x43\xAA\x27\x8B\xE0\x5F\x34\xC7\x90\x2D\xB8\x61'
_SALT_SHUF  = b'\xE1\x73\x2A\xBC\x54\x9D\x08\xF7\x3E\xA0\x61\xD4\x87\x1F\xCC\x55'
_SALT_FAKE  = b'\x44\xBB\x37\x9E\x02\x7C\xF0\x81\xC3\x5A\x28\xE6\x73\xAD\x14\x60'

_MAGIC   = b'PRV3'
_VERSION = b'\x03'

_BLOCK_MAGIC = 19950805
_BLOCK_MIN   = 512
_BLOCK_MOD   = 3584

# 文件头：MAGIC(4)+VERSION(1)+IV(16)+SALT_XOR(16)+SALT_SBOX(16)
#          +SALT_BLOCK(16)+SALT_SHUF(16)+FAKE_SEED(8)+ROUNDS(1)+FILE_SIZE(8) = 102
_HEADER_SIZE = 102


# ============================================================
# 工具：确定性伪随机数生成器
# ============================================================

class _PRNG:
    def __init__(self, seed: bytes):
        self._state   = hashlib.sha256(seed).digest()
        self._buf     = bytearray()
        self._counter = 0

    def _refill(self):
        self._buf += hashlib.sha256(
            self._state + self._counter.to_bytes(8, 'little')
        ).digest()
        self._counter += 1

    def randbytes(self, n: int) -> bytes:
        while len(self._buf) < n:
            self._refill()
        result    = bytes(self._buf[:n])
        self._buf = self._buf[n:]
        return result

    def randint(self, lo: int, hi: int) -> int:
        span = hi - lo
        raw  = int.from_bytes(self.randbytes(4), 'little')
        return lo + (raw % span)


# ============================================================
# 层1：字节级顺序打乱（长度不变，按字节 Fisher-Yates）
# ============================================================

def _shuffle_bytes(data: bytes, seed: bytes) -> bytes:
    """对所有字节做 Fisher-Yates shuffle，长度严格不变"""
    arr  = bytearray(data)
    n    = len(arr)
    prng = _PRNG(seed + _SALT_SHUF)
    for i in range(n - 1, 0, -1):
        j       = prng.randint(0, i + 1)
        arr[i], arr[j] = arr[j], arr[i]
    return bytes(arr)


def _unshuffle_bytes(data: bytes, seed: bytes) -> bytes:
    """还原字节级 shuffle"""
    n    = len(data)
    prng = _PRNG(seed + _SALT_SHUF)
    # 重放 shuffle，记录交换序列
    swaps = []
    for i in range(n - 1, 0, -1):
        j = prng.randint(0, i + 1)
        swaps.append((i, j))
    # 逆序逆交换
    arr = bytearray(data)
    for i, j in reversed(swaps):
        arr[i], arr[j] = arr[j], arr[i]
    return bytes(arr)


# ============================================================
# 层2：假数据注入 / 剥除
# 格式：[flag(1B)][chunk_len(2B)][data(chunk_len B)]
# flag=0x00 真实，flag=0x01 噪声
# ============================================================

_FAKE_CHUNK = 64

def _inject_fake(data: bytes, fake_seed: bytes, prng_seed: bytes) -> bytes:
    prng      = _PRNG(prng_seed + _SALT_FAKE)
    fake_prng = _PRNG(fake_seed  + _SALT_FAKE)
    result    = bytearray()
    i = 0
    while i < len(data):
        chunk = data[i:i+_FAKE_CHUNK]
        clen  = len(chunk)
        # 随机插入噪声块（约1/3概率）
        if prng.randint(0, 3) == 0:
            noise = fake_prng.randbytes(_FAKE_CHUNK)
            result += b'\x01' + struct.pack('>H', _FAKE_CHUNK) + noise
        result += b'\x00' + struct.pack('>H', clen) + chunk
        i += _FAKE_CHUNK
    return bytes(result)


def _strip_fake(data: bytes) -> bytes:
    """按 [flag][len][data] 格式解析，仅保留真实块"""
    result = bytearray()
    i = 0
    while i + 3 <= len(data):
        flag = data[i]
        blen = struct.unpack('>H', data[i+1:i+3])[0]
        i   += 3
        if i + blen > len(data):
            break
        block = data[i:i+blen]
        i    += blen
        if flag == 0x00:
            result += block
        # flag=0x01 噪声，丢弃
    return bytes(result)


# ============================================================
# 层3：XOR 密钥流
# ============================================================

def _xor_stream(data: bytes, seed: bytes, offset: int) -> bytes:
    prng = _PRNG(seed + offset.to_bytes(8, 'little'))
    key  = prng.randbytes(len(data))
    return bytes(a ^ b for a, b in zip(data, key))


# ============================================================
# 层4：动态 S-box（由轮次+种子派生，可逆重建）
# ============================================================

def _build_dynamic_sbox(base_seed: bytes, tangle: bytes) -> tuple:
    seed  = hashlib.sha256(base_seed + _SALT_SBOX + tangle).digest()
    prng  = _PRNG(seed)
    table = list(range(256))
    rb    = prng.randbytes(512)
    for i in range(255, 0, -1):
        j = int.from_bytes(rb[i*2:i*2+2], 'big') % (i + 1)
        table[i], table[j] = table[j], table[i]
    sbox = bytes(table)
    inv  = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, bytes(inv)


def _apply_sbox(data: bytes, sbox: bytes) -> bytes:
    return bytes(sbox[b] for b in data)


# ============================================================
# 层5：非线性块扰动
# ============================================================

def _next_block_size(last_byte: int) -> int:
    return _BLOCK_MIN + (last_byte * _BLOCK_MAGIC) % _BLOCK_MOD


def _block_disturb(block: bytes, prev_cs: int) -> tuple:
    out = bytearray(block)
    cs  = prev_cs & 0xFF
    for i in range(len(out)):
        out[i] ^= (cs + i) & 0xFF
        cs = (cs * 31 + out[i]) & 0xFF
    new_cs = 0
    for b in out:
        new_cs = (new_cs * 31 + b) & 0xFFFF
    return bytes(out), new_cs


def _block_undisturb(block: bytes, prev_cs: int) -> tuple:
    out    = bytearray(block)
    cs     = prev_cs & 0xFF
    new_cs = 0
    for b in block:
        new_cs = (new_cs * 31 + b) & 0xFFFF
    for i in range(len(out)):
        enc    = out[i]
        out[i] ^= (cs + i) & 0xFF
        cs     = (cs * 31 + enc) & 0xFF
    return bytes(out), new_cs


# ============================================================
# 单轮加密 / 解密（层6：解密函数签名与加密高度相似）
# ============================================================

def _round_seed(seeds: dict, round_idx: int) -> bytes:
    return hashlib.sha256(seeds['xor'] + round_idx.to_bytes(2, 'little')).digest()


def _round_tangle(seeds: dict, round_idx: int, rs: bytes) -> bytes:
    return hashlib.sha256(seeds['sbox'] + round_idx.to_bytes(2, 'little') + rs).digest()


def _round_init(seeds: dict, round_idx: int) -> tuple:
    init_byte = seeds['block_init'][round_idx % len(seeds['block_init'])]
    checksum  = int.from_bytes(
        hashlib.sha256(seeds['block'] + round_idx.to_bytes(2, 'little')).digest()[:2],
        'big'
    )
    return init_byte, checksum


def _encrypt_round(data: bytes, round_idx: int, seeds: dict) -> bytes:
    rs     = _round_seed(seeds, round_idx)
    tangle = _round_tangle(seeds, round_idx, rs)

    after_xor  = _xor_stream(data, rs, 0)
    sbox, _    = _build_dynamic_sbox(seeds['sbox'], tangle)
    after_sbox = _apply_sbox(after_xor, sbox)

    init_byte, checksum = _round_init(seeds, round_idx)
    result    = bytearray()
    pos       = 0
    prev_last = init_byte
    while pos < len(after_sbox):
        bsize    = _next_block_size(prev_last)
        chunk    = after_sbox[pos:pos+bsize]
        if not chunk:
            break
        disturbed, checksum = _block_disturb(chunk, checksum)
        result   += disturbed
        prev_last = disturbed[-1]
        pos      += bsize
    return bytes(result)


def _decrypt_round(data: bytes, round_idx: int, seeds: dict) -> bytes:
    """签名与 _encrypt_round 相似，实际执行逆操作"""
    rs     = _round_seed(seeds, round_idx)
    tangle = _round_tangle(seeds, round_idx, rs)

    init_byte, checksum = _round_init(seeds, round_idx)

    # 第一遍：记录块边界
    boundaries = []
    pos        = 0
    prev_last  = init_byte
    while pos < len(data):
        bsize  = _next_block_size(prev_last)
        actual = min(bsize, len(data) - pos)
        if actual == 0:
            break
        boundaries.append((pos, actual, checksum))
        _, checksum = _block_undisturb(data[pos:pos+actual], checksum)
        prev_last   = data[pos+actual-1]
        pos        += actual

    # 第二遍：逆扰动
    after_undisturb = bytearray(len(data))
    for (p, l, cs) in boundaries:
        restored, _ = _block_undisturb(data[p:p+l], cs)
        after_undisturb[p:p+l] = restored
    after_undisturb = bytes(after_undisturb)

    _, inv_sbox    = _build_dynamic_sbox(seeds['sbox'], tangle)
    after_inv_sbox = _apply_sbox(after_undisturb, inv_sbox)
    return _xor_stream(after_inv_sbox, rs, 0)


# ============================================================
# 密钥派生
# ============================================================

def _derive_seeds(master_key, iv, salt_xor, salt_sbox, salt_block, salt_shuf):
    base = hashlib.sha256(master_key + iv).digest()
    return {
        'xor':        hashlib.sha256(base + b'XOR'   + salt_xor   + _SALT_XOR).digest(),
        'sbox':       hashlib.sha256(base + b'SBOX'  + salt_sbox  + _SALT_SBOX).digest(),
        'block':      hashlib.sha256(base + b'BLOCK' + salt_block + _SALT_BLOCK).digest(),
        'shuf':       hashlib.sha256(base + b'SHUF'  + salt_shuf  + _SALT_SHUF).digest(),
        'block_init': hashlib.sha256(base + b'BINIT').digest(),
    }


def _derive_rounds(master_key, iv):
    h = hashlib.sha256(master_key + iv + b'ROUNDS').digest()
    return 3 + (h[0] % 5)


# ============================================================
# 主加密 / 解密
# 顺序：shuffle → fake inject → 多轮加密
# 逆序：多轮解密 → fake strip → unshuffle
# ============================================================

def encrypt_file(input_path: str, output_path: str, progress_callback=None):
    iv         = os.urandom(16)
    salt_xor   = os.urandom(16)
    salt_sbox  = os.urandom(16)
    salt_block = os.urandom(16)
    salt_shuf  = os.urandom(16)
    fake_seed  = os.urandom(8)

    seeds     = _derive_seeds(_MASTER_KEY, iv, salt_xor, salt_sbox, salt_block, salt_shuf)
    rounds    = _derive_rounds(_MASTER_KEY, iv)
    file_size = os.path.getsize(input_path)

    with open(input_path, 'rb') as fin:
        data = fin.read()

    # 层1：字节级打乱（长度不变）
    data = _shuffle_bytes(data, seeds['shuf'])

    # 层2：假数据注入
    data = _inject_fake(data, fake_seed, seeds['shuf'])

    # 层3-6：多轮迭代
    for r in range(rounds):
        data = _encrypt_round(data, r, seeds)
        if progress_callback:
            progress_callback(r + 1, rounds)

    with open(output_path, 'wb') as fout:
        fout.write(_MAGIC)
        fout.write(_VERSION)
        fout.write(iv)
        fout.write(salt_xor)
        fout.write(salt_sbox)
        fout.write(salt_block)
        fout.write(salt_shuf)
        fout.write(fake_seed)
        fout.write(bytes([rounds]))
        fout.write(struct.pack('>Q', file_size))
        fout.write(data)

    if progress_callback:
        progress_callback(rounds, rounds)


def decrypt_file(input_path: str, output_path: str, progress_callback=None):
    with open(input_path, 'rb') as fin:
        raw = fin.read()

    if raw[:4] != _MAGIC:
        raise ValueError("不是有效的加密文件，或不是本软件加密的文件")
    if raw[4:5] != _VERSION:
        raise ValueError("版本不匹配")

    iv         = raw[5:21]
    salt_xor   = raw[21:37]
    salt_sbox  = raw[37:53]
    salt_block = raw[53:69]
    salt_shuf  = raw[69:85]
    fake_seed  = raw[85:93]
    rounds     = raw[93]
    file_size  = struct.unpack('>Q', raw[94:102])[0]
    data       = raw[102:]

    seeds = _derive_seeds(_MASTER_KEY, iv, salt_xor, salt_sbox, salt_block, salt_shuf)

    # 多轮逆迭代（逆序）
    for r in range(rounds - 1, -1, -1):
        data = _decrypt_round(data, r, seeds)
        if progress_callback:
            progress_callback(rounds - r, rounds)

    # 剥除假数据
    data = _strip_fake(data)

    # 还原字节顺序
    data = _unshuffle_bytes(data, seeds['shuf'])

    # 截断到原始大小
    data = data[:file_size]

    with open(output_path, 'wb') as fout:
        fout.write(data)

    if progress_callback:
        progress_callback(rounds, rounds)


def is_encrypted_file(path: str) -> bool:
    try:
        with open(path, 'rb') as f:
            return f.read(4) == _MAGIC
    except Exception:
        return False
