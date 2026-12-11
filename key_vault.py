"""Password-based authenticated encryption for archived private keys."""

import hashlib
import json
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _derive(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1,
                          dklen=32, maxmem=128 * 1024 * 1024)


def seal_private_key(key, password, user_id, key_id):
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    aad = f"rsa-studio:key:{user_id}:{key_id}:v1".encode("utf-8")
    plaintext = json.dumps({name: int(value) for name, value in key.items()},
                           separators=(",", ":")).encode("utf-8")
    return AESGCM(_derive(password, salt)).encrypt(nonce, plaintext, aad), salt + nonce


def open_private_key(blob, salt_nonce, password, user_id, key_id):
    salt, nonce = salt_nonce[:16], salt_nonce[16:]
    aad = f"rsa-studio:key:{user_id}:{key_id}:v1".encode("utf-8")
    plaintext = AESGCM(_derive(password, salt)).decrypt(nonce, blob, aad)
    return {name: int(value) for name, value in json.loads(plaintext).items()}
