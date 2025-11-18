# server.py
import socket
import threading
from typing import Tuple
from otp_store import OTPStore
from crypto_utils import (
    generate_rsa_keypair, rsa_decrypt, rsa_encrypt,
    AESKey, aes_gcm_decrypt, aes_gcm_encrypt, pack, unpack, b64e, b64d
)
from Crypto.Random import get_random_bytes

HOST = "127.0.0.1"
PORT = 5000

# Claves RSA del servidor (se generan al iniciar el servidor)
SERVER_PRIV_PEM, SERVER_PUB_PEM = generate_rsa_keypair(2048)

otp_store = OTPStore(ttl_seconds=180)

def recvline(sock: socket.socket) -> bytes:
    data = b""
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("Conexión cerrada")
        data += chunk
        if chunk == b"\n":
            return data

def handle_client(conn: socket.socket, addr: Tuple[str, int]):
    peer = f"{addr[0]}:{addr[1]}"
    print(f"[+] Conectado {peer}")

    try:
        # ==== Fase 1: Intercambio de claves RSA ====
        # 1. Enviamos la clave pública del servidor
        conn.sendall(pack({"type": "server_pubkey", "pem": SERVER_PUB_PEM.decode()}))

        # 2. Recibimos la clave pública del cliente
        msg = unpack(recvline(conn))
        assert msg["type"] == "client_pubkey"
        client_pub_pem = msg["pem"].encode()

        # ==== Fase 2: Autenticación OTP ====
        # Generamos OTP de 6 dígitos
        otp = f"{int.from_bytes(get_random_bytes(3), 'big') % 1000000:06d}"
        otp_store.put(peer, otp)
        # Enviamos OTP cifrado con la pública del cliente
        enc = rsa_encrypt(client_pub_pem, otp.encode())
        conn.sendall(pack({"type": "otp_challenge", "otp_enc": b64e(enc)}))

        # Recibimos confirmación (OTP cifrado con pública del server)
        msg = unpack(recvline(conn))
        assert msg["type"] == "otp_response"
        resp_clear = rsa_decrypt(SERVER_PRIV_PEM, b64d(msg["otp_enc"]))
        ok = otp_store.verify(peer, resp_clear.decode())
        if not ok:
            conn.sendall(pack({"type": "auth", "status": "fail"}))
            print(f"[-] {peer} AUTH FAIL")
            conn.close()
            return
        conn.sendall(pack({"type": "auth", "status": "success"}))
        print(f"[+] {peer} AUTH OK")

        # ==== Fase 3: Establecimiento AES ====
        # Recibimos clave AES cifrada con RSA del servidor (generada por el cliente)
        msg = unpack(recvline(conn))
        assert msg["type"] == "aes_key"
        aes_key_bytes = rsa_decrypt(SERVER_PRIV_PEM, b64d(msg["key_enc"]))
        aes_key = AESKey(key=aes_key_bytes)
        conn.sendall(pack({"type": "aes_ack"}))
        print(f"[+] {peer} AES listo (longitud {len(aes_key.key)*8} bits)")

        # ==== Fase 4: Comunicación segura ====
        while True:
            msg = unpack(recvline(conn))
            if msg["type"] == "secure":
                # Mostrar el mensaje cifrado recibido
                print(f"[{peer}] CIFRADO RECIBIDO:")
                print(f"  - Nonce: {msg['bundle']['nonce']}")
                print(f"  - Ciphertext: {msg['bundle']['ciphertext']}")
                print(f"  - Tag: {msg['bundle']['tag']}")
                
                try:
                    plaintext = aes_gcm_decrypt(aes_key, msg["bundle"])
                except Exception as e:
                    print(f"[-] {peer} Error de autenticidad/descifrado: {e}")
                    break
                text = plaintext.decode()
                print(f"[{peer}] DESCIFRADO: {text}")
                
                if text == "/bye":
                    print(f"[=] {peer} desconexión solicitada")
                    break

                # Responder (a modo de demo, ponemos en mayúsculas)
                reply = f"servidor recibió: {text.upper()}".encode()
                bundle = aes_gcm_encrypt(aes_key, reply)
                
                # Mostrar el mensaje cifrado que se va a enviar
                print(f"[{peer}] CIFRADO ENVIADO:")
                print(f"  - Nonce: {bundle['nonce']}")
                print(f"  - Ciphertext: {bundle['ciphertext']}")
                print(f"  - Tag: {bundle['tag']}")
                print(f"[{peer}] RESPUESTA: {reply.decode()}")
                
                conn.sendall(pack({"type": "secure", "bundle": bundle}))
            else:
                # Mensaje inesperado
                break
    except Exception as e:
        print(f"[-] {peer} error: {e}")
    finally:
        conn.close()
        print(f"[x] {peer} desconectado")

def main():
    print("[*] Iniciando servidor seguro...")
    print("[*] Clave pública RSA del servidor lista.")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print(f"[*] Escuchando en {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()