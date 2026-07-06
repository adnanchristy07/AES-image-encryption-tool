# AES-image-encryption-tool
Built an AES-based Image Encryption Tool to protect image files, focusing on key management, data confidentiality, and data integrity.

# Image Encryption (AES-256-GCM, password-based)

A simple, secure command-line tool to encrypt and decrypt image files using AES-256-GCM with a password.
It uses scrypt (memory-hard KDF) to derive a 256-bit key from your password and AES-GCM for
authenticated encryption (confidentiality + tamper detection).

## Features
- Encrypt/decrypt single images or an entire folder (recursively).
- AES-256-GCM (12-byte nonce) with scrypt key derivation.
- Authenticated encryption: detects tampering by verifying the GCM tag.
- Preserves the original file extension inside the encrypted file so decryption restores the correct type.
- Clean, minimal binary format with a magic header and versioning.
- Cross-platform (Windows, macOS, Linux).

## File format
Binary layout of *.imgenc files:
MAGIC[7]='IMGCRYPT' | VERSION[1]=0x01 | SALT_LEN[1] | EXT_LEN[1] |
SALT[SALT_LEN] | NONCE[12] | EXT[EXT_LEN as UTF-8] | CIPHERTEXT[... includes GCM tag]
Associated data (AAD) bound into GCM for tamper detection: MAGIC | VERSION | SALT | NONCE | EXT

## Requirements
- Python 3.9+
- cryptography package

Install:
    python -m pip install -r requirements.txt

## Quick start
Encrypt one image:
    python -m imgcrypt encrypt path/to/photo.png

Decrypt:
    python -m imgcrypt decrypt path/to/photo.png.imgenc

Encrypt a whole folder (recursively):
    python -m imgcrypt encrypt ./my_images --all

Specify output path:
    python -m imgcrypt encrypt input.jpg -o encrypted.imgenc
    python -m imgcrypt decrypt encrypted.imgenc -o output.jpg

## Usage
    python -m imgcrypt -h

    python -m imgcrypt encrypt <file_or_dir> [-o OUT] [--all]
    python -m imgcrypt decrypt <file> [-o OUT]

## incase of overlapping enc or dec

 Remove-Item "AC7Images\*.imgenc" -Recurse
 Get-ChildItem "AC7Images"

 ## Virtual Enviornment

  python -m venv .venv                                                                                       
  .\.venv\Scripts\Activate.ps1
   

Flags:
- --all : when encrypting a directory, process all files (not just common image extensions).
- -o, --out : specify output path for a single-file operation.

## Security notes
- Use a strong, unique password. If you forget it, the data cannot be recovered.
- AES-GCM provides integrity; any tampering will cause decryption to fail with an error.
- scrypt parameters (N=2^14, r=8, p=1) are chosen to be reasonably strong on typical machines; adjust if needed.

## Project layout
ImageEncryption/
  imgcrypt/
    __init__.py
    crypto.py
    __main__.py
  requirements.txt
  README.md

## License
MIT
