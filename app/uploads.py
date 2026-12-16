"""Upload verrouillé : on n'accepte que des images PNG ou JPEG, vérifiées sur leur CONTENU.

Pourquoi le contenu et pas l'extension ? Parce que le nom du fichier est choisi
par l'attaquant : un script renommé en photo.jpg a bien l'extension .jpg, mais
ses premiers octets ne sont pas ceux d'un JPEG. On lit ces premiers octets
(la « signature » du format) et on refuse tout ce qui ne correspond pas.
"""
import os
import re
import uuid

MAX_BYTES = 2 * 1024 * 1024  # 2 Mo

# Liste BLANCHE : ce qui n'est pas ici est refusé (donc .php, .svg, .html…).
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg"}
SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": ".png",
    b"\xff\xd8\xff": ".jpg",
}

# Nom produit par save() : 32 caractères hexadécimaux + extension. Sert à
# refuser tout nom bizarre à la lecture (ex. ../../etc/passwd).
STORED_NAME = re.compile(r"^[0-9a-f]{32}\.(png|jpg)$")


class UploadRefused(Exception):
    """Fichier refusé. Le message est neutre : il est montré à l'utilisateur."""


def upload_dir() -> str:
    # Hors du dossier public : app/static est servi tel quel, PAS ce dossier.
    return os.environ.get("UPLOAD_DIR", "/data/uploads")


def detect_type(data: bytes):
    for signature, ext in SIGNATURES.items():
        if data.startswith(signature):
            return ext
    return None


def check_and_save(original_name: str, data: bytes) -> str:
    """Vérifie le fichier ; s'il est sain, l'enregistre sous un nom neuf et le renvoie."""
    if len(data) == 0:
        raise UploadRefused("Fichier vide.")
    if len(data) > MAX_BYTES:
        raise UploadRefused("Fichier trop volumineux (2 Mo maximum).")

    ext = os.path.splitext(original_name or "")[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadRefused("Seules les images PNG ou JPEG sont acceptées.")

    real_type = detect_type(data)
    if real_type is None:
        # Extension correcte mais contenu qui n'est pas une image : refusé.
        raise UploadRefused("Seules les images PNG ou JPEG sont acceptées.")

    # Renommage : on ne garde RIEN du nom d'origine. L'extension vient du
    # contenu réel, pas de ce qu'a écrit l'utilisateur.
    new_name = uuid.uuid4().hex + real_type
    os.makedirs(upload_dir(), exist_ok=True)
    with open(os.path.join(upload_dir(), new_name), "wb") as f:
        f.write(data)
    return new_name


def stored_path(name: str):
    """Chemin d'un fichier stocké, ou None si le nom n'a pas la forme attendue."""
    if not STORED_NAME.match(name):
        return None
    path = os.path.join(upload_dir(), name)
    return path if os.path.isfile(path) else None
