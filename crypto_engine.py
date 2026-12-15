import os
import math
import hashlib
import base64
import struct
import zlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Custom ExamVault signature and institutional secret layer
# Prevents any third-party tool from decrypting exam files even with the right key (k)
CUSTOM_MAGIC_HEADER = b"EXAMVAULT_RSA_V2::"
APP_SECRET_PEPPER = b"UNIV_EXAM_CONTROLLER_2026_SEC"
KEYSTORE_FILE = "examvault_rsa_keystore.bin"


def transform_user_key(user_key: str) -> bytes:
    """Transforms the exam secret key (k) using an institutional pepper and byte reversal."""
    raw_bytes = user_key.encode("utf-8") + APP_SECRET_PEPPER
    reversed_bytes = raw_bytes[::-1]
    return hashlib.sha256(reversed_bytes).digest()


def _get_or_create_rsa_keypair():
    """Loads or generates a 2048-bit RSA key pair protected by the system master key."""
    master_wrap_key = hashlib.sha256(APP_SECRET_PEPPER + CUSTOM_MAGIC_HEADER).digest()
    aesgcm = AESGCM(master_wrap_key)

    if os.path.exists(KEYSTORE_FILE):
        with open(KEYSTORE_FILE, "rb") as f:
            blob = f.read()
        nonce, encrypted_pem = blob[:12], blob[12:]
        pem_bytes = aesgcm.decrypt(nonce, encrypted_pem, CUSTOM_MAGIC_HEADER)
        private_key = serialization.load_pem_private_key(pem_bytes, password=None)
        return private_key, private_key.public_key()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    nonce = os.urandom(12)
    encrypted_pem = aesgcm.encrypt(nonce, pem_bytes, CUSTOM_MAGIC_HEADER)
    with open(KEYSTORE_FILE, "wb") as f:
        f.write(nonce + encrypted_pem)

    return private_key, private_key.public_key()


def _build_decoy_png() -> bytes:
    """Generates a valid minimal PNG carrier to disguise sealed exam files."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    ihdr = struct.pack(">I", 13) + b"IHDR" + ihdr_data + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data))
    raw_scanline = b"\x00\x0f\x17\x2a"
    compressed = zlib.compress(raw_scanline)
    idat = struct.pack(">I", len(compressed)) + b"IDAT" + compressed + struct.pack(">I", zlib.crc32(b"IDAT" + compressed))
    iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND"))
    return signature + ihdr + idat + iend


def encrypt_bytes(raw_data: bytes, user_key: str, original_ext: str = ".txt", disguise_as_png: bool = False) -> bytes:
    """Encrypts exam payload using Hybrid RSA-2048 + AES-GCM + Custom Header."""
    if not user_key:
        raise ValueError("Exam secret key (k) cannot be empty.")

    _, public_key = _get_or_create_rsa_keypair()

    # Step 1: Mask random 256-bit session key with user's transformed key (k)
    raw_session_key = os.urandom(32)
    transformed_user_key = transform_user_key(user_key)
    key_mask = bytes(a ^ b for a, b in zip(raw_session_key, transformed_user_key))

    # Step 2: Encrypt question paper/document payload with AES-256-GCM
    nonce = os.urandom(12)
    aesgcm = AESGCM(raw_session_key)
    ciphertext = aesgcm.encrypt(nonce, raw_data, CUSTOM_MAGIC_HEADER)

    # Step 3: Encrypt masked session key using 2048-bit RSA Public Key
    rsa_encrypted_key = public_key.encrypt(
        key_mask,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    ext_bytes = original_ext.encode("utf-8")
    ext_len = len(ext_bytes).to_bytes(1, "big")

    packet = (
        CUSTOM_MAGIC_HEADER
        + ext_len
        + ext_bytes
        + rsa_encrypted_key
        + nonce
        + ciphertext
    )

    if disguise_as_png:
        return _build_decoy_png() + packet
    return packet


def decrypt_bytes(packet: bytes, user_key: str) -> tuple[bytes, str]:
    """Validates ExamVault signature and decrypts payload using RSA Private Key + key (k)."""
    if not user_key:
        raise ValueError("Exam secret key (k) cannot be empty.")

    header_pos = packet.find(CUSTOM_MAGIC_HEADER)
    if header_pos == -1:
        raise ValueError("Access Denied! Not a valid ExamVault protected file.")

    payload = packet[header_pos:]
    idx = len(CUSTOM_MAGIC_HEADER)

    ext_len = payload[idx]
    idx += 1

    original_ext = payload[idx : idx + ext_len].decode("utf-8")
    idx += ext_len

    rsa_encrypted_key = payload[idx : idx + 256]
    idx += 256

    nonce = payload[idx : idx + 12]
    idx += 12

    ciphertext = payload[idx:]

    private_key, _ = _get_or_create_rsa_keypair()

    try:
        key_mask = private_key.decrypt(
            rsa_encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        transformed_user_key = transform_user_key(user_key)
        raw_session_key = bytes(a ^ b for a, b in zip(key_mask, transformed_user_key))

        aesgcm = AESGCM(raw_session_key)
        raw_data = aesgcm.decrypt(nonce, ciphertext, CUSTOM_MAGIC_HEADER)
        return raw_data, original_ext
    except Exception:
        raise ValueError("Decryption Failed! Invalid Exam Key (k) or file tampered.")


def encrypt_text(plain_text: str, user_key: str) -> str:
    encrypted_packet = encrypt_bytes(plain_text.encode("utf-8"), user_key, ".txt", False)
    return base64.b64encode(encrypted_packet).decode("utf-8")


def decrypt_text(cipher_b64: str, user_key: str) -> str:
    try:
        packet = base64.b64decode(cipher_b64.strip())
    except Exception:
        raise ValueError("Invalid encrypted question/text format.")
    raw_data, _ = decrypt_bytes(packet, user_key)
    return raw_data.decode("utf-8")


def generate_text_hash(text: str, algorithm: str = "SHA-512") -> str:
    data = text.encode("utf-8")
    return hashlib.sha512(data).hexdigest() if algorithm == "SHA-512" else hashlib.sha256(data).hexdigest()


def generate_bytes_hash(data: bytes, algorithm: str = "SHA-512") -> str:
    return hashlib.sha512(data).hexdigest() if algorithm == "SHA-512" else hashlib.sha256(data).hexdigest()


def rsa_syllabus_math_demo(sample_text: str, p: int = 61, q: int = 53) -> dict:
    """
    Demonstrates textbook RSA math (n = p*q, z = (p-1)*(q-1), c = m^e mod n, m = c^d mod n)
    directly aligned with Class 10 lecture slides.
    """
    n = p * q
    z = (p - 1) * (q - 1)
    e = 17
    while math.gcd(e, z) != 1:
        e += 2
    d = pow(e, -1, z)

    clean = (sample_text or "EXAM")[:8]
    ascii_vals = [ord(ch) for ch in clean]
    cipher_vals = [pow(m, e, n) for m in ascii_vals]
    decrypted_vals = [pow(c, d, n) for c in cipher_vals]
    restored_text = "".join(chr(m) for m in decrypted_vals)

    return {
        "p": p,
        "q": q,
        "n": n,
        "z": z,
        "e": e,
        "d": d,
        "public_key": f"({n}, {e})",
        "private_key": f"({n}, {d})",
        "plaintext": clean,
        "ascii_m": ascii_vals,
        "ciphertext_c": cipher_vals,
        "decrypted_m": decrypted_vals,
        "restored": restored_text,
    }