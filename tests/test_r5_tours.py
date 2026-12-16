"""Rempart 5 « Les Tours de Guet » : toute attaque laisse une trace, et la panne ferme la porte."""
import logging

from app import auth, seclog
from tests.conftest import PASSWORD, csrf_of, login, logged_client, make_user, new_client


# ---------- Journal de sécurité ----------
def test_connexion_echouee_journalisee_sans_mot_de_passe(caplog):
    email = make_user()
    with caplog.at_level(logging.INFO, logger="securite"):
        login(new_client(), email, "mauvais-mot-de-passe-tres-secret")
    assert "SECURITE connexion_echouee" in caplog.text
    assert seclog.mask_email(email) in caplog.text
    assert email not in caplog.text                       # e-mail masqué
    assert "mauvais-mot-de-passe-tres-secret" not in caplog.text
    assert PASSWORD not in caplog.text


def test_refus_d_acces_journalise(caplog):
    client, _ = logged_client("user")
    with caplog.at_level(logging.INFO, logger="securite"):
        client.get("/admin")
    assert "SECURITE acces_refuse" in caplog.text and "role_insuffisant" in caplog.text


def test_action_admin_journalisee(caplog):
    from tests.test_r2_douves import PNG_1PX

    client, _ = logged_client("admin")
    with caplog.at_level(logging.INFO, logger="securite"):
        client.post("/produit/5/image", files={"image": ("a.png", PNG_1PX, "image/png")},
                    data={"csrf_token": csrf_of(client, "/admin")})
    assert "SECURITE action_admin" in caplog.text


def test_jeton_de_session_jamais_dans_les_journaux(caplog):
    with caplog.at_level(logging.DEBUG):
        client, _ = logged_client()
        client.get("/compte")
    assert client.cookies.get("chiens_session") not in caplog.text


def test_alerte_apres_dix_echecs_en_une_minute(caplog):
    seclog._recent_failures.clear()
    c = new_client()
    with caplog.at_level(logging.WARNING, logger="securite"):
        for i in range(10):
            login(c, f"inconnu{i}@test.local", "mauvais")
    assert "SECURITE ALERTE" in caplog.text


# ---------- Fermé en cas de panne ----------
def test_base_coupee_la_route_reste_fermee(monkeypatch):
    def base_coupee(*_):
        raise ConnectionError("base injoignable")

    client, _ = logged_client()
    monkeypatch.setattr(auth, "load_session", base_coupee)
    r = client.get("/compte")
    assert r.status_code == 503
    assert "indisponible" in r.text and "Mon compte" not in r.text
    assert "base injoignable" not in r.text


def test_controle_d_acces_qui_plante_refuse(monkeypatch, caplog):
    class SessionCassee:
        """La vérification plante au premier accès (ensuite, la page d'erreur s'affiche normalement)."""
        csrf_token = "x"
        role = "admin"
        display_name = "x"
        is_new = False
        mfa_user_id = None
        _deja = False

        @property
        def user_id(self):
            if not SessionCassee._deja:
                SessionCassee._deja = True
                raise RuntimeError("panne dans la vérification")
            return None

    real_load = auth.load_session
    monkeypatch.setattr(auth, "load_session", lambda token: SessionCassee() if token else real_load(token))
    c = new_client()
    c.cookies.set("chiens_session", "nimporte-quoi")
    with caplog.at_level(logging.INFO):
        r = c.get("/admin")
    assert r.status_code == 403
    assert "Administration" not in r.text and "panne" not in r.text
    assert "erreur_controle" in caplog.text
