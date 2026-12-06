"""Command line interface:  python cli.py encrypt|decrypt <file>"""
import argparse
import getpass
import sys

from cryptovault import DecryptionError, decrypt_file, encrypt_file


def main() -> int:
    p = argparse.ArgumentParser(description="CryptoVault - file encryption/decryption")
    p.add_argument("action", choices=["encrypt", "decrypt"])
    p.add_argument("file")
    p.add_argument("-o", "--output", help="output path")
    a = p.parse_args()

    pw = getpass.getpass("Password: ")
    if a.action == "encrypt":
        if pw != getpass.getpass("Confirm password: "):
            print("Passwords do not match.", file=sys.stderr)
            return 1
        print("Encrypted ->", encrypt_file(a.file, pw, a.output))
    else:
        try:
            print("Decrypted ->", decrypt_file(a.file, pw, a.output))
        except DecryptionError as e:
            print("Error:", e, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
