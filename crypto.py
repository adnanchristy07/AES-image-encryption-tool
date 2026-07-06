
from __future__ import annotations

import os
import struct
import pathlib
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# ----- Constants -----
MAGIC = b"IMGCRYPT"            # 8 bytes
VERSION = 1                    # 1 byte
NONCE_SIZE = 12                # AES-GCM standard 96-bit nonce
DEFAULT_SALT_SIZE = 16         # scrypt salt size
KEY_SIZE = 32                  # 256-bit AES key

# scrypt params: tweak to taste (stronger = slower)
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1

# Image file extensions for directory mode (lowercase)
IMAGE_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".tif",
    ".webp", ".heic", ".heif", ".ico", ".jfif", ".pnm", ".ppm",
    ".pgm", ".pbm", ".svg"
}


class CryptoError(Exception):
    """Raised on encryption/decryption errors."""


def _derive_key(password: bytes, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password)


def _pack_header(salt: bytes, nonce: bytes, ext: str) -> bytes:
    """
    Build header:
    MAGIC[7] | VERSION[1] | SALT_LEN[1] | EXT_LEN[1] | SALT | NONCE[12] | EXT
    """
    if len(MAGIC) != 8:
        raise AssertionError("Bad MAGIC length")
    if not (0 <= len(salt) <= 255):
        raise CryptoError("Salt too long")
    ext_bytes = ext.encode("utf-8")
    if not (0 <= len(ext_bytes) <= 255):
        raise CryptoError("Extension too long")
    header = bytearray()
    header += MAGIC
    header += struct.pack("B", VERSION)
    header += struct.pack("B", len(salt))
    header += struct.pack("B", len(ext_bytes))
    header += salt
    if len(nonce) != NONCE_SIZE:
        raise CryptoError("Bad nonce length")
    header += nonce
    header += ext_bytes
    return bytes(header)


def _unpack_header(data: bytes):
    """
    Parse header and return (aad, version, salt, nonce, ext, header_len).
    'aad' is the header data bound into GCM as associated data.
    """
    if len(data) < 8 + 1 + 1 + 1 + NONCE_SIZE:
        raise CryptoError("File too short / missing header")
    if data[:8] != MAGIC:
        raise CryptoError("Bad magic header; not an IMGCRYPT file")
    pos = 8
    version = data[pos]
    pos += 1
    salt_len = data[pos]
    pos += 1
    ext_len = data[pos]
    pos += 1

    need = 8 + 1 + 1 + 1 + salt_len + NONCE_SIZE + ext_len
    if len(data) < need:
        raise CryptoError("Truncated header")

    salt = data[pos:pos + salt_len]
    pos += salt_len
    nonce = data[pos:pos + NONCE_SIZE]
    pos += NONCE_SIZE
    ext_bytes = data[pos:pos + ext_len]
    pos += ext_len

    ext = ext_bytes.decode("utf-8", errors="strict")

    aad = data[: 8 + 1 + 1 + 1 + salt_len + NONCE_SIZE + ext_len]  # everything we parsed
    return aad, version, salt, nonce, ext, pos


def encrypt_bytes(plaintext: bytes, password: str, original_ext: str = "") -> bytes:
    salt = os.urandom(DEFAULT_SALT_SIZE)
    key = _derive_key(password.encode("utf-8"), salt)
    nonce = os.urandom(NONCE_SIZE)
    header = _pack_header(salt, nonce, original_ext)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, header)  # header used as AAD
    return header + ciphertext


def decrypt_bytes(data: bytes, password: str):
    aad, version, salt, nonce, ext, header_len = _unpack_header(data)
    if version != VERSION:
        raise CryptoError(f"Unsupported version: {version}")
    key = _derive_key(password.encode("utf-8"), salt)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, data[header_len:], aad)
    except Exception as e:
        raise CryptoError("Decryption failed (wrong password or tampered file)") from e
    return plaintext, ext


def encrypt_file(in_path: pathlib.Path, out_path: Optional[pathlib.Path], password: str) -> pathlib.Path:
    in_path = pathlib.Path(in_path)
    if not in_path.is_file():
        raise CryptoError(f"Input is not a file: {in_path}")
    data = in_path.read_bytes()
    ext = in_path.suffix  # includes dot
    blob = encrypt_bytes(data, password, ext)
    if out_path is None:
        out_path = in_path.with_suffix(in_path.suffix + ".imgenc")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return out_path


def decrypt_file(in_path: pathlib.Path, out_path: Optional[pathlib.Path], password: str) -> pathlib.Path:
    in_path = pathlib.Path(in_path)
    if not in_path.is_file():
        raise CryptoError(f"Input is not a file: {in_path}")
    data = in_path.read_bytes()
    plaintext, ext = decrypt_bytes(data, password)
    if out_path is None:
        # If the input has .imgenc, strip it; else append .dec before extension
        if in_path.suffix == ".imgenc":
            stem = in_path.with_suffix("")  # drop .imgenc
            out_path = stem if ext == "" else stem.with_suffix(ext)
        else:
            # generic
            stem = in_path.with_suffix("")
            out_path = stem.with_suffix(".dec" + ext)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(plaintext)
    return out_path


def iter_image_files(root: pathlib.Path, all_files: bool = False):
    root = pathlib.Path(root)
    if root.is_file():
        yield root
        return
    for p in root.rglob("*"):
        if p.is_file():
            if all_files:
                yield p
            else:
                if p.suffix.lower() in IMAGE_EXTS:
                    yield p
