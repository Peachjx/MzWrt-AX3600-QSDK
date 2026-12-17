#!/usr/bin/env python3
# /usr/libexec/campus-auth/rsa_encrypt.py
# Encrypt a campus password the SAME way the ePortal web page does, so the
# router can log in with passwordEncrypt=true without a browser.
#
# ePortal (Ruijie) login flow - see the portal's own AuthInterFace.js:
#   1. passwordEncode = encodeURIComponent(encodeURIComponent(password))
#      -- the password is URL-encoded TWICE --
#   2. passwordEncode.split("").reverse().join("")
#      -- then the resulting STRING is reversed character by character --
#   3. RSAUtils.setMaxDigits(200) and RSAUtils.getKeyPair(exponent, "", modulus)
#      -- jsbn (Tom Wu) big integers, exponent and modulus are HEX strings --
#   4. RSAUtils.encryptedString(key, passwordEncode)
#      -- the message bytes are zero-padded to chunkSize = 2*(digits-1) bytes
#         (126 for a 1024 bit modulus), each chunk is read as a LITTLE ENDIAN
#         integer and encrypted with RAW RSA (no PKCS#1 padding at all!), the
#         ciphertext is printed as lowercase hex, 4 hex chars per 16 bit digit
#         from the most significant digit down.
#
# The plaintext is never stored by the caller: this script only outputs the
# ciphertext.
#
# Read the password from stdin with --stdin so it never passes through a shell.

import os
import sys

# Campus RSA public modulus, fetched live from the ePortal pageInfo API
# (InterFace.do?method=pageInfo) - see get_live_key.sh. The captured value
# reproduces the browser's ciphertext byte for byte, so it is the key the
# campus server currently decrypts with. Override with a second argv
# argument or the RSA_MODULUS environment variable if the campus rotates it.
DEFAULT_MODULUS = (
    "94dd2a8675fb779e6b9f7103698634cd400f27a154afa67af6166a43fc264172"
    "22a79506d34cacc7641946abda1785b7acf9910ad6a0978c91ec84d40b71d289"
    "1379af19ffb333e7517e390bd26ac312fe940c340466b4a5d4af1d65c3b59440"
    "78f96a1a51a5a53e4bc302818b7c9f63c4a1b07bd7d874cef1c3d4b2f5eb7871"
)

DEFAULT_EXPONENT = "10001"  # hex, as the page supplies it


def js_encode_uri_component(text):
    """Replicate JavaScript's encodeURIComponent (UTF-8, uppercase %XX)."""
    safe = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
               "0123456789-_.!~*'()")
    out = []
    for byte in text.encode("utf-8"):
        ch = chr(byte)
        if ch in safe:
            out.append(ch)
        else:
            out.append("%%%02X" % byte)
    return "".join(out)


def bi_digits(value):
    """Split an integer into jsbn style 16 bit digits (least significant first)."""
    digits = []
    tmp = value
    while tmp:
        digits.append(tmp & 0xFFFF)
        tmp >>= 16
    return digits


def bi_high_index(value):
    """jsbn BigInt.biHighIndex: index of the most significant non-zero digit."""
    digits = bi_digits(value)
    if not digits:
        return 0
    idx = len(digits) - 1
    while idx > 0 and digits[idx] == 0:
        idx -= 1
    return idx


def bi_to_hex(value):
    """jsbn RSAUtils.biToHex: 4 lowercase hex chars per 16 bit digit, MSB first."""
    digits = bi_digits(value)
    if not digits:
        return "0000"
    idx = bi_high_index(value)
    return "".join("%04x" % digits[i] for i in range(idx, -1, -1))


def encrypt_password(password, modulus_hex=DEFAULT_MODULUS,
                     exponent_hex=DEFAULT_EXPONENT):
    n = int(modulus_hex, 16)
    e = int(exponent_hex, 16)
    # chunkSize = 2 * biHighIndex(modulus)  (bytes per RSA block)
    chunk = 2 * bi_high_index(n)
    if chunk <= 0:
        raise ValueError("modulus too small")

    message = js_encode_uri_component(js_encode_uri_component(password))[::-1]
    data = message.encode("latin-1")
    if len(data) % chunk:
        data += b"\x00" * (chunk - len(data) % chunk)

    out = []
    for i in range(0, len(data), chunk):
        block = int.from_bytes(data[i:i + chunk], "little")
        out.append(bi_to_hex(pow(block, e, n)))
    # jsbn joins the per-block hex strings with a single space
    # (result += text + " "; the trailing space is stripped afterwards).
    return " ".join(out)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--stdin":
        password = sys.stdin.read().rstrip("\r\n")
        modulus_hex = (sys.argv[2] if len(sys.argv) > 2 else None) \
            or os.environ.get("RSA_MODULUS") or DEFAULT_MODULUS
    else:
        if len(sys.argv) < 2:
            sys.stderr.write("usage: rsa_encrypt.py <password> [modulus_hex]\n")
            sys.stderr.write("       rsa_encrypt.py --stdin [modulus_hex]\n")
            sys.exit(2)
        password = sys.argv[1]
        modulus_hex = (sys.argv[2] if len(sys.argv) > 2 else None) \
            or os.environ.get("RSA_MODULUS") or DEFAULT_MODULUS
    try:
        sys.stdout.write(encrypt_password(password, modulus_hex))
    except Exception as exc:  # noqa: BLE001 - report and fail loudly
        sys.stderr.write("encrypt error: %s\n" % exc)
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
