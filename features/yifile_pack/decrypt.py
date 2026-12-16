from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# YiFile v0 legacy 加密（与 /down.html 内联 JS 一致）：
# key      = sha256("PWD|" + pass)          -> AES-256 密钥
# base_ctr = sha256("CTR|" + pass)[:16]     -> 16 字节计数器初值
# 每 50MB 为一个块；块 i 的计数器 = base_ctr，且字节 12..15 置为块号 i（大端 uint32）
# 逐块 AES-256-CTR 解密（CTR 无需填充，块尾不补齐）
CHUNK = 50 * 1024 * 1024

MAGIC_7Z = bytes.fromhex("377abcaf271c")
MAGIC_ZIP = bytes.fromhex("504b0304")
MAGIC_RAR = bytes.fromhex("526172211a07")


def makeKey(password: str) -> tuple[bytes, bytes]:
    key = hashlib.sha256(b"PWD|" + password.encode("utf-8")).digest()
    base = hashlib.sha256(b"CTR|" + password.encode("utf-8")).digest()[:16]
    return key, base


def newDecryptor(key: bytes, base: bytes, chunkIndex: int):
    counter = bytearray(base)
    counter[12:16] = chunkIndex.to_bytes(4, "big")
    return Cipher(algorithms.AES(key), modes.CTR(bytes(counter))).decryptor()


def magicHint(head: bytes) -> str:
    """读文件头判类型；未知返回 ""。用于解密后提示密码是否大概率正确（算法本身无完整性校验）。"""
    for name, magic in (("7z", MAGIC_7Z), ("zip", MAGIC_ZIP), ("rar", MAGIC_RAR)):
        if head.startswith(magic):
            return name
    if head[:4] in {b"PK\x05\x06", b"PK\x07\x08"}:
        return "zip"
    if head[:4] == b"Rar!":
        return "rar5"
    return ""
