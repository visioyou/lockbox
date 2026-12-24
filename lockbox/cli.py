"""Command line interface for Lockbox."""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from .core import SUFFIX, LockboxError, decrypt_file, encrypt_file


def _password(confirm: bool) -> str:
    env = os.environ.get("LOCKBOX_PASSWORD")
    if env:
        return env
    password = getpass.getpass("Password: ")
    if confirm and password != getpass.getpass("Confirm password: "):
        raise LockboxError("Passwords do not match.")
    return password


def _default_output(path: str, encrypting: bool) -> str:
    if encrypting:
        return path + SUFFIX
    if path.endswith(SUFFIX):
        return path[: -len(SUFFIX)]
    return path + ".decrypted"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lockbox",
        description="Encrypt and decrypt files with a password (AES-256-GCM).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in [
        ("encrypt", "Encrypt a file"),
        ("decrypt", "Decrypt a .lockbox file"),
    ]:
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("file", help="Input file")
        cmd.add_argument("-o", "--output", help="Output file (default: derived name)")
        cmd.add_argument(
            "-f", "--force", action="store_true", help="Overwrite the output file"
        )

    args = parser.parse_args(argv)
    encrypting = args.command == "encrypt"
    output = args.output or _default_output(args.file, encrypting)

    try:
        if not os.path.isfile(args.file):
            raise LockboxError(f"Input file not found: {args.file}")
        if os.path.exists(output) and not args.force:
            raise LockboxError(f"Output already exists: {output} (use --force)")
        password = _password(confirm=encrypting)
        if encrypting:
            size = encrypt_file(args.file, output, password)
            print(f"Encrypted {args.file} -> {output} ({size} bytes)")
        else:
            size = decrypt_file(args.file, output, password)
            print(f"Decrypted {args.file} -> {output} ({size} bytes)")
    except LockboxError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
