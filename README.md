# Lockbox

A small command line tool that encrypts a file with a password and decrypts it
back, built as a cybersecurity coursework project. It uses AES-256-GCM for
authenticated encryption and PBKDF2-HMAC-SHA256 to turn your password into a
key, so a wrong password or a single flipped byte makes decryption fail
loudly instead of producing corrupted output.

![Lockbox terminal demo](docs/screenshots/terminal.png)

## Example

```console
$ lockbox encrypt meeting-notes.txt
Password:
Confirm password:
Encrypted meeting-notes.txt -> meeting-notes.txt.lockbox (419 bytes)

$ lockbox decrypt meeting-notes.txt.lockbox
Password:
Error: Decryption failed: wrong password or the file was tampered with.

$ lockbox decrypt meeting-notes.txt.lockbox -o recovered.txt
Password:
Decrypted meeting-notes.txt.lockbox -> recovered.txt (371 bytes)
```

The sample file lives in [`examples/meeting-notes.txt`](examples/meeting-notes.txt).
Encrypt it, then open the `.lockbox` result in a text editor: all you should
see is random bytes.

## Install

Requires Python 3.10 or newer.

```bash
git clone https://github.com/visioyou/lockbox.git
cd lockbox
pip install -r requirements.txt
```

## Usage

```bash
# Encrypt (asks for a password, then asks again to confirm)
python -m lockbox encrypt report.pdf
# -> report.pdf.lockbox

# Decrypt (the .lockbox suffix is stripped by default)
python -m lockbox decrypt report.pdf.lockbox
# -> report.pdf

# Choose the output name, overwrite with --force
python -m lockbox encrypt report.pdf -o sealed.bin
python -m lockbox decrypt sealed.bin -o report.pdf --force
```

For scripts and CI, the password can come from the `LOCKBOX_PASSWORD`
environment variable instead of the prompt. Prefer the prompt for real use:
environment variables are visible to other processes on the machine.

## How it works

| Piece | Choice | Why |
| --- | --- | --- |
| Cipher | AES-256-GCM | Confidentiality plus integrity in one primitive |
| Key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations | Slows down password guessing (OWASP recommendation) |
| Salt | 16 random bytes per file | Same password, different key every time |
| Nonce | 12 random bytes per file | GCM must never reuse a nonce with the same key |
| Integrity | GCM tag, header as authenticated data | Tampering with any byte is detected |

File format, in order: a 4-byte magic header (`LBX1`), the salt, the nonce,
then the ciphertext with the 16-byte authentication tag appended. The header
is fed into GCM as additional authenticated data, so it cannot be modified
without detection either.

## Tests

```bash
python -m unittest discover -s tests -v
```

Ten tests cover round trips (text, binary, empty files), wrong passwords,
tampered ciphertext and header bytes, and the guarantee that encrypting the
same file twice produces different output.

## Security notes and limitations

- The password is the only protection. A weak password can still be guessed
  offline; the KDF only makes each guess expensive.
- There is no password recovery. Lose the password, lose the file.
- The whole file is loaded into memory, so this suits documents, not
  multi-gigabyte archives.
- Filenames are not encrypted. `report.pdf.lockbox` still says it was a PDF.
- This is a learning project. For real secrets, use an audited tool such as
  age or GnuPG.
