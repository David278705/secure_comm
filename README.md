# Sistema de Comunicación Segura (RSA + OTP + AES-GCM)

Este ejemplo implementa un cliente y un servidor que:

1. Intercambian **claves públicas RSA**.
2. Autentican la sesión con **OTP** (servidor genera un token de 6 dígitos, el cliente lo devuelve cifrado).
3. Establecen una **clave de sesión AES-256** (generada por el **cliente**, enviada cifrada con RSA al servidor).
4. Se comunican cifrando con **AES-GCM**, que proporciona **confidencialidad e integridad**.

> Diseño alineado al diagrama de secuencia provisto.

## Requisitos

- Python 3.9+
- Instalar dependencias:

```bash
python -m venv .venv
source .venv/bin/activate  # en Windows: .venv\Scripts\activate
pip install -r requirements.txt
```
# secure_comm
