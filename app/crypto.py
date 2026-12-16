"""Chiffrement des champs sensibles en AES-256-GCM (adresse de livraison, secret TOTP).

Format stocké en base :  <id de clé>:<nonce base64>:<chiffré base64>
  - le nonce (12 octets) est tiré au hasard pour CHAQUE valeur : deux adresses
    identiques donnent deux chiffrés différents ;
  - GCM authentifie : une valeur modifiée en base est détectée au déchiffrement ;
  - l'id de clé permet la rotation : on ajoute v2, on passe DATA_KEY_CURRENT=v2,
    les anciennes valeurs se lisent encore avec v1, puis on les re-chiffre
    (python -m app.rotate_keys) et on retire v1.
La clé n'est jamais dans le code ni dans la base : variable d'environnement DATA_KEYS.
"""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app import config


def encrypt(plaintext: str) -> str:
    key_id = config.current_key_id()
    key = config.data_keys()[key_id]
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), key_id.encode())
    return f"{key_id}:{base64.b64encode(nonce).decode()}:{base64.b64encode(ct).decode()}"


def decrypt(stored: str) -> str:
    key_id, nonce_b64, ct_b64 = stored.split(":")
    key = config.data_keys()[key_id]
    return AESGCM(key).decrypt(
        base64.b64decode(nonce_b64), base64.b64decode(ct_b64), key_id.encode()
    ).decode()


def needs_rotation(stored: str) -> bool:
    return stored.split(":", 1)[0] != config.current_key_id()
