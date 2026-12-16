"""Configuration, lue dans les variables d'environnement (jamais de secret dans le code)."""
import base64
import os

APP_ENV = os.environ.get("APP_ENV", "production")
DEBUG = APP_ENV == "development"

# Cookie Secure : activé par défaut (l'app est servie en HTTPS par Caddy).
# On ne le coupe que pour un test en HTTP pur (ex. le scan ZAP de la CI).
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").lower() != "false"

SESSION_COOKIE = "chiens_session"
SESSION_MINUTES = 120

PASSWORD_MIN_LENGTH = 12

# Limitation des tentatives de connexion (fenêtre de 15 minutes)
MAX_FAILURES_PER_ACCOUNT = 5
MAX_FAILURES_PER_IP = 20
FAILURE_WINDOW_MINUTES = 15
ALERT_FAILURES_PER_MINUTE = 10


def data_keys() -> dict[str, bytes]:
    """Clés AES-256 : DATA_KEYS="v1:<base64>,v2:<base64>". Chaque clé fait 32 octets."""
    keys = {}
    for item in os.environ.get("DATA_KEYS", "").split(","):
        if ":" not in item:
            continue
        key_id, b64 = item.strip().split(":", 1)
        key = base64.b64decode(b64)
        if len(key) != 32:
            raise ValueError(f"La clé {key_id} doit faire 32 octets (AES-256)")
        keys[key_id] = key
    return keys


def current_key_id() -> str:
    return os.environ.get("DATA_KEY_CURRENT", "v1")
