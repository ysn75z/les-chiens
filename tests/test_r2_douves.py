"""Rempart 2 « Les Douves » : qu'aucune donnée saisie ne devienne du code.

Chaque test vérifie que l'attaque ÉCHOUE, pas seulement que l'app ne plante pas :
on regarde ce que la page renvoie vraiment (contenu, en-têtes, fichiers écrits).
"""
import logging

import psycopg
import pytest

from app import db
from tests.conftest import csrf_of, new_client

PNG_1PX = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c6360000002000154a24f0c0000000049454e44ae426082"
)


# ---------- Injection SQL ----------
def test_injection_sql_dans_la_recherche_ne_renvoie_rien():
    r = new_client().get("/recherche", params={"q": "' OR '1'='1"})
    assert r.status_code == 200
    # Si l'injection marchait, la condition serait toujours vraie : TOUS les produits s'afficheraient.
    assert "Aucun produit trouvé" in r.text
    for p in db.list_products():
        assert p["name"] not in r.text


def test_la_recherche_normale_fonctionne_toujours():
    r = new_client().get("/recherche", params={"q": "collier"})
    assert "Collier en cuir" in r.text
    assert "Gamelle inox" not in r.text


def test_injection_sql_dans_un_avis_est_stockee_comme_du_texte(user):
    client, _ = user
    charge = "x'); DROP TABLE reviews; --"
    r = client.post("/produit/1/avis", data={"content": charge, "csrf_token": csrf_of(client, "/produit/1")})
    assert r.status_code == 200  # après la redirection 303
    assert any(a["content"] == charge for a in db.list_reviews(1))


def test_compte_applicatif_au_moindre_privilege():
    # Même si une injection passait, le compte de l'app ne peut pas tout casser.
    for sql in ("DROP TABLE reviews", "UPDATE products SET price_cents = 1",
                "DELETE FROM orders", "CREATE TABLE pirate (x int)"):
        with db.connect() as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql)


# ---------- XSS ----------
def test_xss_dans_un_avis_ressort_echappee(user):
    client, _ = user
    charge = "<img src=x onerror=alert(1)>"
    client.post("/produit/2/avis", data={"content": charge, "csrf_token": csrf_of(client, "/produit/2")})
    r = new_client().get("/produit/2")
    assert charge not in r.text
    assert "&lt;img src=x onerror=alert(1)&gt;" in r.text


def test_xss_reflechie_dans_la_recherche_ressort_echappee():
    charge = "<script>alert(1)</script>"
    r = new_client().get("/recherche", params={"q": charge})
    assert charge not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text


def test_xss_dans_le_prenom_ressort_echappee():
    from app import auth
    from tests.conftest import login

    client = new_client()
    auth.create_user("xss-prenom@test.local", "<b>Pirate</b>", "une phrase de passe assez longue")
    login(client, "xss-prenom@test.local")
    r = client.get("/")
    assert "<b>Pirate</b>" not in r.text
    assert "&lt;b&gt;Pirate&lt;/b&gt;" in r.text


# ---------- Upload ----------
@pytest.mark.parametrize(
    "nom, contenu, type_annonce",
    [
        ("shell.php", b"<?php system($_GET['c']); ?>", "application/x-php"),
        ("logo.svg", b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>", "image/svg+xml"),
        ("photo.jpg", b"<?php system($_GET['c']); ?>", "image/jpeg"),  # script renommé en .jpg
        ("page.png", b"<html><script>alert(1)</script></html>", "image/png"),
    ],
)
def test_upload_interdit_est_refuse(admin, nom, contenu, type_annonce, tmp_path):
    client, _ = admin
    r = client.post("/produit/3/image", files={"image": (nom, contenu, type_annonce)},
                    data={"csrf_token": csrf_of(client, "/admin")})
    assert r.status_code == 400
    assert "Seules les images PNG ou JPEG" in r.text
    assert list(tmp_path.iterdir()) == []  # rien n'a été écrit sur le disque


def test_upload_trop_gros_est_refuse(admin, tmp_path):
    client, _ = admin
    gros = PNG_1PX + b"0" * (2 * 1024 * 1024)
    r = client.post("/produit/3/image", files={"image": ("gros.png", gros, "image/png")},
                    data={"csrf_token": csrf_of(client, "/admin")})
    assert r.status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_upload_png_valide_est_renomme_et_servi_sans_danger(admin, tmp_path):
    client, _ = admin
    r = client.post("/produit/3/image", files={"image": ("../../mon chien.png", PNG_1PX, "image/png")},
                    data={"csrf_token": csrf_of(client, "/admin")}, follow_redirects=False)
    assert r.status_code == 303
    fichiers = list(tmp_path.iterdir())
    assert len(fichiers) == 1
    nom = fichiers[0].name
    assert "chien" not in nom and nom.endswith(".png") and len(nom) == 36

    img = new_client().get(f"/images/{nom}")
    assert img.status_code == 200
    assert img.headers["content-type"] == "image/png"
    assert img.headers["content-disposition"].startswith("attachment")
    assert img.headers["x-content-type-options"] == "nosniff"


def test_on_ne_peut_pas_sortir_du_dossier_des_uploads():
    c = new_client()
    assert c.get("/images/..%2F..%2Fetc%2Fpasswd").status_code == 404
    assert c.get("/images/main.py").status_code == 404


# ---------- Erreurs génériques ----------
def test_une_erreur_ne_montre_aucun_detail_technique(monkeypatch, caplog):
    def panne():
        raise RuntimeError("mot_de_passe_db=secret ; SELECT * FROM users")

    monkeypatch.setattr(db, "list_products", panne)
    c = new_client(raise_server_exceptions=False)
    with caplog.at_level(logging.ERROR, logger="les-chiens"):
        r = c.get("/")
    assert r.status_code == 500
    assert "Une erreur est survenue" in r.text
    for fuite in ("Traceback", "RuntimeError", "secret", "SELECT"):
        assert fuite not in r.text
    assert "mot_de_passe_db=secret" in caplog.text  # le détail est bien dans le journal


def test_page_404_generique():
    r = new_client().get("/produit/999999")
    assert r.status_code == 404
    assert "Page introuvable" in r.text


def test_parametre_invalide_sans_detail_de_validation():
    r = new_client().get("/produit/abc")
    assert r.status_code == 400
    assert "Requête invalide" in r.text
    assert "int_parsing" not in r.text


def test_documentation_api_coupee_en_production():
    c = new_client()
    assert c.get("/docs").status_code == 404
    assert c.get("/openapi.json").status_code == 404
