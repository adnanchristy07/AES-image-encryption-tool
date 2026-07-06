
import argparse
import getpass
import sys
from pathlib import Path

from .crypto import encrypt_file, decrypt_file, iter_image_files, CryptoError

def _ask_password(confirm=False):
    pwd = getpass.getpass("Password: ")
    if confirm:
        pwd2 = getpass.getpass("Confirm password: ")
        if pwd != pwd2:
            print("Passwords do not match.", file=sys.stderr)
            sys.exit(2)
    if not pwd:
        print("Empty password not allowed.", file=sys.stderr)
        sys.exit(2)
    return pwd

def cmd_encrypt(args):
    password = _ask_password(confirm=True)
    src = Path(args.input)
    if src.is_dir():
        count = 0
        for p in iter_image_files(src, all_files=args.all):
            try:
                out = None
                if args.out and src.is_file():
                    out = Path(args.out)
                enc_path = encrypt_file(p, out, password)
                print(f"Encrypted: {p} -> {enc_path}")
                count += 1
            except CryptoError as e:
                print(f"[WARN] Skipped {p}: {e}", file=sys.stderr)
        if count == 0:
            print("No files processed. Use --all to encrypt all file types.", file=sys.stderr)
    else:
        try:
            out = Path(args.out) if args.out else None
            enc_path = encrypt_file(src, out, password)
            print(f"Encrypted: {src} -> {enc_path}")
        except CryptoError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

def cmd_decrypt(args):
    password = _ask_password(confirm=False)
    src = Path(args.input)
    try:
        out = Path(args.out) if args.out else None
        dec_path = decrypt_file(src, out, password)
        print(f"Decrypted to: {dec_path}")
    except CryptoError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

def main(argv=None):
    parser = argparse.ArgumentParser(prog="imgcrypt", description="Encrypt/decrypt images with AES-256-GCM.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enc = sub.add_parser("encrypt", help="Encrypt a file or directory")
    p_enc.add_argument("input", help="Path to file or directory")
    p_enc.add_argument("-o", "--out", help="Output file (single-file only)")
    p_enc.add_argument("--all", action="store_true", help="When input is a directory, process all files, not just common image extensions")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Decrypt a file")
    p_dec.add_argument("input", help="Path to encrypted .imgenc file")
    p_dec.add_argument("-o", "--out", help="Output file path")
    p_dec.set_defaults(func=cmd_decrypt)

    args = parser.parse_args(argv)
    args.func(args)

if __name__ == "__main__":
    main()
