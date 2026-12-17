"""Fonctionnalités demandées par le cahier des charges : CRUD sur sa ressource, API JSON.

On vérifie aussi que le contrôle du propriétaire (anti-IDOR) protège la modification
et la suppression, pas seulement la lecture.
"""
import uuid

from app import db
from tests.conftest import csrf_of, logged_client, new_client


def _poster_avis(client, product_id=1):
    texte = f"Mon avis {uuid.uuid4()}"
    client.post(f"/produit/{product_id}/avis",
                data={"content": texte, "csrf_token": csrf_of(client, f"/produit/{product_id}")})
    avis = [r for r in db.list_reviews(product_id) if r["content"] == texte][0]
    return avis["id"], texte


# ---------- API JSON (deux routes) ----------
def test_api_produits_renvoie_du_json():
    r = new_client().get("/api/produits")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    data = r.json()
    assert len(data["produits"]) == len(db.list_products())
    p = data["produits"][0]
    assert set(p) == {"id", "nom", "prix_cents"}  # pas de champ interne (image)


def test_api_produit_unitaire_et_404():
    ok = new_client().get("/api/produits/1")
    assert ok.status_code == 200
    assert ok.json()["nom"] and "description" in ok.json()
    absent = new_client().get("/api/produits/999999")
    assert absent.status_code == 404
    assert "erreur" in absent.json()


# ---------- CRUD sur son propre avis ----------
def test_creer_lire_modifier_supprimer_son_avis():
    client, _ = logged_client()
    avis_id, _ = _poster_avis(client)

    # Modifier
    r = client.post(f"/avis/{avis_id}/modifier",
                    data={"content": "Avis corrigé", "csrf_token": csrf_of(client, f"/avis/{avis_id}/modifier")},
                    follow_redirects=False)
    assert r.status_code == 303
    assert [x for x in db.list_reviews(1) if x["id"] == avis_id][0]["content"] == "Avis corrigé"

    # Supprimer
    r = client.post(f"/avis/{avis_id}/supprimer",
                    data={"csrf_token": csrf_of(client, "/")}, follow_redirects=False)
    assert r.status_code == 303
    assert not any(x["id"] == avis_id for x in db.list_reviews(1))


def test_on_ne_peut_ni_modifier_ni_supprimer_l_avis_d_un_autre():
    alice, _ = logged_client()
    bob, _ = logged_client()
    avis_id, texte = _poster_avis(alice)

    assert bob.get(f"/avis/{avis_id}/modifier").status_code == 404
    assert bob.post(f"/avis/{avis_id}/modifier",
                    data={"content": "piraté", "csrf_token": csrf_of(bob, "/")}).status_code == 404
    assert bob.post(f"/avis/{avis_id}/supprimer",
                    data={"csrf_token": csrf_of(bob, "/")}).status_code == 404

    # L'avis d'Alice est intact.
    survivant = [x for x in db.list_reviews(1) if x["id"] == avis_id][0]
    assert survivant["content"] == texte


def test_modifier_un_avis_exige_le_jeton_csrf():
    client, _ = logged_client()
    avis_id, texte = _poster_avis(client)
    r = client.post(f"/avis/{avis_id}/modifier", data={"content": "sans jeton"})
    assert r.status_code == 403
    assert [x for x in db.list_reviews(1) if x["id"] == avis_id][0]["content"] == texte
