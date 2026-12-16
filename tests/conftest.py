import base64
import os
import re
import uuid

# Clé de test (jamais utilisée ailleurs). En vrai, DATA_KEYS vient du .env.
os.environ.setdefault("DATA_KEYS", "v1:" + base64.b64encode(b"cle-de-test-32-octets-exactement"[:32]).decode())
os.environ.setdefault("DATA_KEY_CURRENT", "v1")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "une phrase de passe assez longue"


def new_client(**kw) -> TestClient:
    # https : le cookie de session est Secure, il ne circule qu'en HTTPS.
    return TestClient(app, base_url="https://testserver", **kw)


def csrf_of(client: TestClient, path: str = "/") -> str:
    page = client.get(path).text
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def make_user(role: str = "user", password: str = PASSWORD) -> str:
    email = f"{uuid.uuid4().hex[:10]}@test.local"
    auth.create_user(email, "Testeur", password, role)
    return email


def login(client: TestClient, email: str, password: str = PASSWORD):
    token = csrf_of(client, "/connexion")
    return client.post("/connexion", data={"email": email, "password": password, "csrf_token": token},
                       follow_redirects=False)


def logged_client(role: str = "user"):
    client = new_client()
    email = make_user(role)
    assert login(client, email).status_code == 303
    return client, email


@pytest.fixture(autouse=True)
def compteurs_remis_a_zero(tmp_path, monkeypatch):
    # Chaque test part d'un compteur de tentatives vide et d'un dossier d'upload vide.
    with db.connect() as conn:
        conn.execute("DELETE FROM login_failures")
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path))


@pytest.fixture
def user():
    return logged_client("user")


@pytest.fixture
def admin():
    return logged_client("admin")
