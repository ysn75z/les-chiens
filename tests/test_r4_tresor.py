"""Rempart 4 « La Salle du Trésor » : les données protégées en transit, au repos et dans le dépôt."""
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from app import auth, crypto, db
from tests.conftest import csrf_of, logged_client, new_client

ROOT = Path(__file__).resolve().parent.parent


# ---------- En-têtes de sécurité ----------
def test_en_tetes_de_securite():
    h = new_client().get("/").headers
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert "script-src 'self'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "same-origin"
    assert "camera=()" in h["permissions-policy"]
    assert h["strict-transport-security"].startswith("max-age=")
    assert h["cross-origin-opener-policy"] == "same-origin"
    assert h["cross-origin-resource-policy"] == "same-origin"
    assert h["cross-origin-embedder-policy"] == "require-corp"
    assert h["cache-control"] == "no-store"


# ---------- CORS ----------
def test_pas_de_cors_pour_une_autre_origine():
    c = new_client()
    r = c.get("/", headers={"Origin": "https://pirate.example"})
    assert "access-control-allow-origin" not in r.headers
    pre = c.options("/commander", headers={"Origin": "https://pirate.example",
                                           "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in pre.headers
    assert "access-control-allow-credentials" not in pre.headers


# ---------- Secrets hors du dépôt ----------
def test_env_et_certificats_ignores_par_git():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert ".env" in ignored
    assert "certs/" in ignored


def test_env_example_sans_valeur_reelle():
    for line in (ROOT / ".env.example").read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            if "PASSWORD" in key or "KEY" in key:
                assert "a-changer" in value or value in ("", "v1"), key


# ---------- Chiffrement AES-256-GCM ----------
def test_adresse_chiffree_en_base_avec_un_nonce_unique():
    client, _ = logged_client()
    adresse = "7 impasse du Secret, 75000 Paris"
    ids = []
    for _ in range(2):
        r = client.post("/commander", data={"product_id": 2, "quantity": 1, "address": adresse,
                                            "csrf_token": csrf_of(client, "/produit/2")}, follow_redirects=False)
        ids.append(int(r.headers["location"].rsplit("/", 1)[1]))
    with db.connect() as conn:
        stored = [conn.execute("SELECT address_enc FROM orders WHERE id = %s", (i,)).fetchone()["address_enc"]
                  for i in ids]
    assert all(adresse not in s for s in stored)          # illisible en base
    assert stored[0] != stored[1]                          # même adresse, chiffrés différents
    assert all(s.startswith("v1:") for s in stored)        # id de clé pour la rotation
    assert crypto.decrypt(stored[0]) == adresse
    assert adresse in client.get(f"/commandes/{ids[0]}").text


def test_une_valeur_chiffree_modifiee_est_detectee():
    stored = crypto.encrypt("adresse")
    key_id, nonce, ct = stored.split(":")
    abime = ct[:-4] + ("AAAA" if not ct.endswith("AAAA") else "BBBB")
    with pytest.raises(InvalidTag):
        crypto.decrypt(f"{key_id}:{nonce}:{abime}")


def test_rotation_de_cle(monkeypatch):
    import base64
    ancien = crypto.encrypt("adresse avant rotation")
    v2 = base64.b64encode(b"une-autre-cle-de-test-de-32-oct!"[:32]).decode()
    import os
    monkeypatch.setenv("DATA_KEYS", os.environ["DATA_KEYS"] + ",v2:" + v2)
    monkeypatch.setenv("DATA_KEY_CURRENT", "v2")
    assert crypto.decrypt(ancien) == "adresse avant rotation"  # l'ancienne clé lit encore
    assert crypto.needs_rotation(ancien)
    assert crypto.encrypt("x").startswith("v2:")


# ---------- Suppression de compte ----------
def test_suppression_de_compte_efface_les_donnees_personnelles():
    client, email = logged_client()
    user_id = auth.get_user_by_email(email)["id"]
    client.post("/produit/4/avis", data={"content": "Avis à effacer", "csrf_token": csrf_of(client, "/produit/4")})
    r = client.post("/commander", data={"product_id": 4, "quantity": 1, "address": "Adresse à effacer",
                                        "csrf_token": csrf_of(client, "/produit/4")}, follow_redirects=False)
    order_id = int(r.headers["location"].rsplit("/", 1)[1])
    token = client.cookies.get("chiens_session")

    r = client.post("/compte/supprimer", data={"password": "une phrase de passe assez longue",
                                               "csrf_token": csrf_of(client, "/compte")})
    assert "Compte supprimé" in r.text

    with db.connect() as conn:
        assert conn.execute("SELECT 1 FROM users WHERE id = %s", (user_id,)).fetchone() is None
        assert conn.execute("SELECT 1 FROM reviews WHERE user_id = %s", (user_id,)).fetchone() is None
        assert conn.execute("SELECT 1 FROM sessions WHERE user_id = %s", (user_id,)).fetchone() is None
        order = conn.execute("SELECT user_id, address_enc, total_cents FROM orders WHERE id = %s",
                             (order_id,)).fetchone()
    # La commande reste (comptabilité) mais n'est plus rattachée à personne, sans adresse.
    assert order["user_id"] is None and order["address_enc"] is None and order["total_cents"] == 890
    assert auth.load_session(token) is None


def test_suppression_refusee_sans_le_bon_mot_de_passe():
    client, email = logged_client()
    r = client.post("/compte/supprimer", data={"password": "pas le bon", "csrf_token": csrf_of(client, "/compte")})
    assert r.status_code == 400
    assert auth.get_user_by_email(email) is not None


def test_page_de_confidentialite():
    r = new_client().get("/confidentialite")
    for mot in ("Finalités", "Bases légales", "Durées de conservation", "Vos droits", "Responsable"):
        assert mot.lower() in r.text.lower()
