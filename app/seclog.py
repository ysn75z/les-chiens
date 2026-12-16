"""Journal de sécurité : qui, quand, quoi. Jamais de mot de passe, de jeton ni de donnée inutile.

Les e-mails sont masqués (j***@exemple.fr). Les événements sortent sur la
sortie standard du conteneur : `docker compose logs app | grep SECURITE`.
"""
import logging
import time
from collections import deque

log = logging.getLogger("securite")

# Fenêtre glissante des échecs de connexion de la dernière minute (toute l'app).
_recent_failures: deque[float] = deque()


def mask_email(email: str) -> str:
    local, _, domain = (email or "").partition("@")
    return (local[:1] + "***@" + domain) if domain else "***"


def event(kind: str, request=None, **fields):
    ip = request.client.host if request is not None and request.client else "-"
    details = " ".join(f"{k}={v}" for k, v in fields.items())
    log.info("SECURITE %s ip=%s %s", kind, ip, details)


def login_failed(request, email: str, reason: str):
    from app import config

    event("connexion_echouee", request, email=mask_email(email), raison=reason)
    now = time.monotonic()
    _recent_failures.append(now)
    while _recent_failures and now - _recent_failures[0] > 60:
        _recent_failures.popleft()
    if len(_recent_failures) >= config.ALERT_FAILURES_PER_MINUTE:
        log.warning(
            "SECURITE ALERTE %d connexions echouees en moins d'une minute (derniere ip=%s)",
            len(_recent_failures),
            request.client.host if request.client else "-",
        )
