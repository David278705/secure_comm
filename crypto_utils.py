# crypto_utils.py
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from dataclasses import dataclass
import json
import base64
from typing import Tuple

# ====== RSA helpers ======
def generate_rsa_keypair(bits: int = 2048) -> Tuple[bytes, bytes]:
    key = RSA.generate(bits)
    private_pem = key.export_key(format='PEM')
    public_pem = key.publickey().export_key(format='PEM')
    return private_pem, public_pem

def rsa_encrypt(public_pem: bytes, data: bytes) -> bytes:
    pub = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(pub, hashAlgo=SHA256)
    return cipher.encrypt(data)

def rsa_decrypt(private_pem: bytes, data: bytes) -> bytes:
    prv = RSA.import_key(private_pem)
    cipher = PKCS1_OAEP.new(prv, hashAlgo=SHA256)
    return cipher.decrypt(data)

# ====== AES-GCM helpers ======
@dataclass
class AESKey:
    key: bytes  # 16/24/32 bytes
    # Para GCM usamos nonce por mensaje; aquí no fijamos uno global

def generate_aes_key(key_bytes: int = 32) -> AESKey:
    return AESKey(key=get_random_bytes(key_bytes))

def aes_gcm_encrypt(key: AESKey, plaintext: bytes, aad: bytes = b"") -> dict:
    """
    Genera nonce aleatorio por mensaje para evitar reutilización.
    Retorna dict serializable con nonce, ciphertext y tag en base64.
    """
    nonce = get_random_bytes(12)  # tamaño estándar GCM
    cipher = AES.new(key.key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode(),
    }

def aes_gcm_decrypt(key: AESKey, bundle: dict, aad: bytes = b"") -> bytes:
    nonce = base64.b64decode(bundle["nonce"])
    ciphertext = base64.b64decode(bundle["ciphertext"])
    tag = base64.b64decode(bundle["tag"])
    cipher = AES.new(key.key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)

# ====== Mensajes (marco simple JSON línea por línea) ======
def pack(obj: dict) -> bytes:
    return (json.dumps(obj) + "\n").encode("utf-8")

def unpack(line: bytes) -> dict:
    return json.loads(line.decode("utf-8").strip())

# ====== Util ======
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())