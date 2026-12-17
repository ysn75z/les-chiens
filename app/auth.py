"""Comptes, mots de passe, sessions, limitation des tentatives, double authentification."""
import hashlib
import secrets
from dataclasses import dataclass

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app import config, crypto, db

# Argon2id : hachage LENT et SALÉ (sel aléatoire inclus dans le hash).
# Lent = une attaque par force brute sur une base volée coûte très cher.
# Salé = deux mots de passe identiques donnent deux hash différents (pas de tables précalculées).
_hasher = PasswordHasher()  # paramètres par défaut = Argon2id recommandés par OWASP
# Hash factice pour vérifier "dans le vide" quand l'e-mail n'existe pas :
# la réponse prend le même temps, l'attaquant ne peut pas deviner les comptes au chrono.
_DUMMY_HASH = _hasher.hash("mot-de-passe-factice-pour-egaliser-le-temps")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# ---------- Utilisateurs ----------
def create_user(email: str, display_name: str, password: str, role: str = "user"):
    with db.connect() as conn:
        return conn.execute(
            "INSERT INTO users (email, display_name, password_hash, role) "
            "VALUES (%s, %s, %s, %s) ON CONFLICT (email) DO NOTHING RETURNING id",
            (email.lower(), display_name, hash_password(password), role),
        ).fetchone()


def get_user_by_email(email: str):
    with db.connect() as conn:
        return conn.execute(
            "SELECT id, email, display_name, password_hash, role, totp_secret_enc "
            "FROM users WHERE email = %s",
            (email.lower(),),
        ).fetchone()


def get_user(user_id: int):
    with db.connect() as conn:
        return conn.execute(
            "SELECT id, email, display_name, password_hash, role, totp_secret_enc, totp_pending_enc "
            "FROM users WHERE id = %s",
            (user_id,),
        ).fetchone()


def check_credentials(email: str, password: str):
    """Renvoie l'utilisateur si e-mail ET mot de passe sont bons, sinon None. Même coût dans les deux cas."""
    user = get_user_by_email(email)
    if user is None:
        verify_password(_DUMMY_HASH, password)
        return None
    return user if verify_password(user["password_hash"], password) else None


def delete_account(user_id: int):
    """Droit à l'effacement : on supprime les données personnelles, pas juste un drapeau."""
    with db.connect() as conn:
        # Commandes : gardées pour la comptabilité (obligation légale), mais anonymisées.
        conn.execute(
            "UPDATE orders SET user_id = NULL, address_enc = NULL WHERE user_id = %s",
            (user_id,),
        )
        # Avis, sessions, codes de secours : supprimés en cascade avec le compte.
        conn.execute("DELETE FROM users WHERE id = %s", (user_id,))


# ---------- Limitation des tentatives ----------
def too_many_failures(email: str, ip: str) -> bool:
    with db.connect() as conn:
        # Le compteur "par compte" est lié au couple (compte, IP) : un attaquant
        # qui rate 5 fois ne bloque que SA propre IP, pas le vrai propriétaire
        # (sinon n'importe qui peut verrouiller l'admin à l'infini, constat C2).
        # La limite globale par IP freine toujours le brute force.
        row = conn.execute(
            "SELECT "
            " count(*) FILTER (WHERE email_hash = %s AND ip = %s) AS par_compte,"
            " count(*) FILTER (WHERE ip = %s)                     AS par_ip "
            "FROM login_failures WHERE at > now() - make_interval(mins => %s)",
            (sha256(email.lower()), ip, ip, config.FAILURE_WINDOW_MINUTES),
        ).fetchone()
    return (
        row["par_compte"] >= config.MAX_FAILURES_PER_ACCOUNT
        or row["par_ip"] >= config.MAX_FAILURES_PER_IP
    )


def record_failure(email: str, ip: str):
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO login_failures (email_hash, ip) VALUES (%s, %s)",
            (sha256(email.lower()), ip),
        )
        conn.execute("DELETE FROM login_failures WHERE at < now() - interval '1 day'")


def clear_failures(email: str):
    with db.connect() as conn:
        conn.execute("DELETE FROM login_failures WHERE email_hash = %s", (sha256(email.lower()),))


# ---------- Sessions (côté serveur) ----------
@dataclass
class Session:
    token: str
    user_id: int | None
    mfa_user_id: int | None
    csrf_token: str
    role: str | None = None
    display_name: str | None = None
    is_new: bool = False


def new_session(user_id: int | None = None, mfa_user_id: int | None = None) -> Session:
    """Crée une session avec un identifiant ET un jeton CSRF neufs."""
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at < now()")
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, mfa_user_id, csrf_token, expires_at) "
            "VALUES (%s, %s, %s, %s, now() + make_interval(mins => %s))",
            (sha256(token), user_id, mfa_user_id, csrf, config.SESSION_MINUTES),
        )
    return Session(token, user_id, mfa_user_id, csrf, is_new=True)


def load_session(token: str | None) -> Session | None:
    if not token:
        return None
    with db.connect() as conn:
        row = conn.execute(
            "SELECT s.user_id, s.mfa_user_id, s.csrf_token, u.role, u.display_name "
            "FROM sessions s LEFT JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = %s AND s.expires_at > now()",
            (sha256(token),),
        ).fetchone()
    if row is None:
        return None
    return Session(token, row["user_id"], row["mfa_user_id"], row["csrf_token"],
                   row["role"], row["display_name"])


def destroy_session(token: str):
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = %s", (sha256(token),))


# ---------- Double authentification (TOTP) ----------
def start_totp_setup(user_id: int) -> str:
    secret = pyotp.random_base32()
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_pending_enc = %s WHERE id = %s",
            (crypto.encrypt(secret), user_id),
        )
    return secret


def pending_totp_secret(user_id: int) -> str | None:
    user = get_user(user_id)
    return crypto.decrypt(user["totp_pending_enc"]) if user and user["totp_pending_enc"] else None


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="Les Chiens")


def verify_totp(secret: str, code: str) -> bool:
    # valid_window=1 : on accepte le code précédent et le suivant (±30 s de décalage d'horloge).
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def confirm_totp_setup(user_id: int, code: str) -> list[str] | None:
    """Active la 2FA si le premier code est bon. Renvoie les codes de secours (affichés une seule fois)."""
    secret = pending_totp_secret(user_id)
    if secret is None or not verify_totp(secret, code):
        return None
    codes = [secrets.token_hex(5) for _ in range(8)]
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL WHERE id = %s",
            (user_id,),
        )
        conn.execute("DELETE FROM backup_codes WHERE user_id = %s", (user_id,))
        for c in codes:
            conn.execute(
                "INSERT INTO backup_codes (user_id, code_hash) VALUES (%s, %s)",
                (user_id, hash_password(c)),
            )
    return codes


def check_second_factor(user_id: int, code: str) -> bool:
    user = get_user(user_id)
    if user is None or not user["totp_secret_enc"]:
        return False
    if verify_totp(crypto.decrypt(user["totp_secret_enc"]), code):
        return True
    # Sinon : un code de secours non utilisé (chacun ne sert qu'une fois).
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, code_hash FROM backup_codes WHERE user_id = %s AND used_at IS NULL",
            (user_id,),
        ).fetchall()
        for row in rows:
            if verify_password(row["code_hash"], code.strip()):
                conn.execute("UPDATE backup_codes SET used_at = now() WHERE id = %s", (row["id"],))
                return True
    return False
