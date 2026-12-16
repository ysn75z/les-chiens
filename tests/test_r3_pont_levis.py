"""Rempart 3 « Le Pont-levis » : chaque requête sait qui la fait, et chacun n'accède qu'à ce qui lui revient."""
import re
import uuid

import pyotp

from app import auth, crypto, db
from app.main import app
from tests.conftest import PASSWORD, csrf_of, login, make_user, new_client


# ---------- Mots de passe hachés ----------
def test_le_mot_de_passe_est_hache_en_argon2id():
    email = make_user()
    user = auth.get_user_by_email(email)
    assert user["password_hash"].startswith("$argon2id$")
    assert PASSWORD not in user["password_hash"]


def test_deux_memes_mots_de_passe_donnent_deux_hash_differents():
    a = auth.get_user_by_email(make_user())["password_hash"]
    b = auth.get_user_by_email(make_user())["password_hash"]
    assert a != b  # le sel est aléatoire


def test_inscription_connexion_deconnexion():
    c = new_client()
    email = "nouveau-" + make_user()[:6] + "@test.local"
    c.post("/inscription", data={"email": email, "display_name": "Rex", "password": PASSWORD,
                                 "password_confirm": PASSWORD, "csrf_token": csrf_of(c, "/inscription")})
    r = c.post("/connexion", data={"email": email, "password": PASSWORD,
                                   "csrf_token": csrf_of(c, "/connexion")})
    assert "Déconnexion" in r.text
    r = c.post("/deconnexion", data={"csrf_token": csrf_of(c, "/")})
    assert "Connexion" in r.text and "Déconnexion" not in r.text


def test_aucun_mot_de_passe_dans_les_journaux(caplog):
    c = new_client()
    login(c, make_user(), "mauvais mot de passe secret 123")
    assert "mauvais mot de passe secret 123" not in caplog.text
    assert PASSWORD not in caplog.text


def test_inscription_ne_revele_pas_si_l_adresse_existe():
    existante = make_user()
    libre = "libre-" + make_user()[:8] + "@test.local"
    reponses = []
    for email in (existante, libre):
        c = new_client()
        r = c.post("/inscription", data={"email": email, "display_name": "X", "password": PASSWORD,
                                         "password_confirm": PASSWORD, "csrf_token": csrf_of(c, "/inscription")})
        reponses.append((r.status_code, "pas déjà de compte, il est créé" in r.text))
    assert reponses[0] == reponses[1] == (200, True)


# ---------- Connexion discrète et freinée ----------
def test_meme_message_pour_email_inconnu_et_mauvais_mot_de_passe():
    c = new_client()
    inconnu = login(c, "personne@nulle.part", PASSWORD)
    mauvais = login(c, make_user(), "pas le bon mot de passe")
    assert inconnu.status_code == mauvais.status_code == 401
    assert "E-mail ou mot de passe incorrect." in inconnu.text
    assert "E-mail ou mot de passe incorrect." in mauvais.text


def test_les_tentatives_sont_limitees_par_compte():
    email = make_user()
    c = new_client()
    for _ in range(5):
        login(c, email, "mauvais mot de passe")
    # 6e tentative, même avec le BON mot de passe : bloquée.
    r = login(c, email, PASSWORD)
    assert r.status_code == 429
    assert "Trop de tentatives" in r.text


def test_mot_de_passe_trop_court_refuse_sans_regle_de_complexite():
    c = new_client()
    court = c.post("/inscription", data={"email": "court@test.local", "display_name": "A",
                                         "password": "Ab1!", "password_confirm": "Ab1!",
                                         "csrf_token": csrf_of(c, "/inscription")})
    assert court.status_code == 400 and "12 caractères" in court.text
    # Une longue phrase en minuscules, sans chiffre ni symbole, est acceptée.
    email = make_user()[:8] + "-long@test.local"
    c.post("/inscription", data={"email": email, "display_name": "B",
                                 "password": "le chien dort au soleil", "password_confirm": "le chien dort au soleil",
                                 "csrf_token": csrf_of(c, "/inscription")})
    assert auth.get_user_by_email(email) is not None


# ---------- Cookie durci ----------
def test_attributs_du_cookie_de_session():
    c = new_client()
    r = c.get("/")
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie
    assert "max-age=7200" in cookie


def test_session_regeneree_a_la_connexion_et_detruite_au_logout():
    c = new_client()
    c.get("/")
    avant = c.cookies.get("chiens_session")
    login(c, make_user())
    apres = c.cookies.get("chiens_session")
    assert apres != avant  # nouvel identifiant : la fixation de session est impossible
    assert auth.load_session(avant) is None

    c.post("/deconnexion", data={"csrf_token": csrf_of(c, "/")})
    assert auth.load_session(apres) is None  # détruite en base, pas seulement côté navigateur
    # Rejouer l'ancien cookie ne reconnecte pas.
    pirate = new_client()
    pirate.cookies.set("chiens_session", apres)
    assert pirate.get("/compte").status_code == 401


# ---------- Rôles vérifiés côté serveur ----------
def test_admin_refuse_a_un_simple_utilisateur(user):
    client, _ = user
    assert client.get("/admin").status_code == 403
    r = client.post("/produit/1/image", files={"image": ("a.png", b"x", "image/png")},
                    data={"csrf_token": csrf_of(client, "/")})
    assert r.status_code == 403


def test_admin_refuse_a_un_visiteur_anonyme():
    assert new_client().get("/admin").status_code == 401


def test_admin_accessible_a_un_admin(admin):
    client, _ = admin
    assert client.get("/admin").status_code == 200


def test_refus_par_defaut_d_une_route_non_declaree():
    # Une route ajoutée SANS @access est fermée à tout le monde, admin compris.
    @app.get("/route-oubliee")
    def route_oubliee():
        return {"secret": 42}

    try:
        assert new_client().get("/route-oubliee").status_code == 403
    finally:
        app.router.routes = [r for r in app.router.routes if getattr(r, "path", "") != "/route-oubliee"]


def test_toutes_les_routes_declarent_un_niveau_d_acces():
    for route in app.routes:
        endpoint = getattr(route, "endpoint", None)
        if endpoint is None or route.path.startswith(("/static", "/docs", "/openapi", "/redoc")):
            continue
        assert getattr(endpoint, "__access__", None) in ("public", "user", "admin"), route.path


# ---------- Chacun chez soi (IDOR) ----------
def commander(client, address="12 rue des Lilas, Paris"):
    r = client.post("/commander", data={"product_id": 1, "quantity": 2, "address": address,
                                        "csrf_token": csrf_of(client, "/produit/1")}, follow_redirects=False)
    return int(r.headers["location"].rsplit("/", 1)[1])


def test_la_commande_d_un_autre_renvoie_404():
    alice, _ = _client()
    bob, _ = _client()
    commande_alice = commander(alice, "Adresse privée d'Alice")
    assert alice.get(f"/commandes/{commande_alice}").status_code == 200
    r = bob.get(f"/commandes/{commande_alice}")
    assert r.status_code == 404
    assert "Alice" not in r.text


def test_pas_de_mass_assignment_sur_le_prix_ni_le_proprietaire():
    alice, _ = _client()
    bob, _ = _client()
    r = alice.post("/commander", data={"product_id": 1, "quantity": 1, "address": "1 rue du Test",
                                       "price_cents": 1, "total_cents": 1, "user_id": 999999,
                                       "csrf_token": csrf_of(alice, "/produit/1")}, follow_redirects=False)
    order_id = int(r.headers["location"].rsplit("/", 1)[1])
    page = alice.get(f"/commandes/{order_id}").text
    assert "19,90 €" in page  # le prix de la base, pas 0,01 €
    assert bob.get(f"/commandes/{order_id}").status_code == 404


def _client():
    from tests.conftest import logged_client
    return logged_client("user")


# ---------- Anti-CSRF ----------
def test_une_action_sans_jeton_csrf_est_refusee(user):
    client, _ = user
    texte = f"posté depuis un site pirate {uuid.uuid4()}"
    r = client.post("/produit/1/avis", data={"content": texte})
    assert r.status_code == 403
    assert not any(a["content"] == texte for a in db.list_reviews(1))


def test_un_jeton_csrf_d_une_autre_session_est_refuse(user):
    client, _ = user
    autre = new_client()
    jeton_autre = csrf_of(autre, "/connexion")
    r = client.post("/produit/1/avis", data={"content": "jeton volé", "csrf_token": jeton_autre})
    assert r.status_code == 403


def test_la_connexion_aussi_exige_le_jeton():
    c = new_client()
    r = c.post("/connexion", data={"email": make_user(), "password": PASSWORD})
    assert r.status_code == 403


def test_la_page_2fa_en_get_ne_modifie_rien():
    client, email = _client()
    client.get("/compte/2fa")
    assert auth.get_user(auth.get_user_by_email(email)["id"])["totp_pending_enc"] is None


def test_aucune_modification_par_get(user):
    client, _ = user
    for path in ("/deconnexion", "/commander", "/compte/supprimer", "/produit/1/avis"):
        assert client.get(path).status_code in (404, 405)
    assert client.get("/compte").status_code == 200  # toujours connecté


# ---------- Double clé (TOTP) ----------
def activer_2fa(client):
    page = client.post("/compte/2fa/nouveau", data={"csrf_token": csrf_of(client, "/compte")}).text
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
    assert client.get("/compte/2fa/qr.png").headers["content-type"] == "image/png"
    r = client.post("/compte/2fa", data={"code": pyotp.TOTP(secret).now(),
                                         "csrf_token": csrf_of(client, "/compte")})
    codes = re.findall(r"<li><code>([0-9a-f]+)</code></li>", r.text)
    return secret, codes


def test_double_authentification_complete():
    client, email = _client()
    secret, codes = activer_2fa(client)
    assert len(codes) == 8

    # Le secret est chiffré en base (pas en clair) et les codes de secours sont hachés.
    user = auth.get_user_by_email(email)
    assert secret not in user["totp_secret_enc"]
    assert crypto.decrypt(user["totp_secret_enc"]) == secret
    with db.connect() as conn:
        hashes = [r["code_hash"] for r in conn.execute(
            "SELECT code_hash FROM backup_codes WHERE user_id = %s", (user["id"],)).fetchall()]
    assert all(h.startswith("$argon2id$") for h in hashes)

    # Connexion : le mot de passe seul ne suffit plus.
    c = new_client()
    r = login(c, email)
    assert r.headers["location"] == "/connexion/code"
    assert c.get("/compte").status_code == 401
    mauvais = c.post("/connexion/code", data={"code": "000000", "csrf_token": csrf_of(c, "/connexion/code")})
    assert mauvais.status_code == 401
    bon = c.post("/connexion/code", data={"code": pyotp.TOTP(secret).now(),
                                          "csrf_token": csrf_of(c, "/connexion/code")})
    assert bon.status_code == 200 and c.get("/compte").status_code == 200

    # Un code de secours marche une fois, pas deux.
    c2 = new_client()
    login(c2, email)
    ok = c2.post("/connexion/code", data={"code": codes[0], "csrf_token": csrf_of(c2, "/connexion/code")})
    assert c2.get("/compte").status_code == 200, ok.text
    c3 = new_client()
    login(c3, email)
    c3.post("/connexion/code", data={"code": codes[0], "csrf_token": csrf_of(c3, "/connexion/code")})
    assert c3.get("/compte").status_code == 401


def test_activation_refusee_avec_un_mauvais_premier_code():
    client, email = _client()
    client.post("/compte/2fa/nouveau", data={"csrf_token": csrf_of(client, "/compte")})
    r = client.post("/compte/2fa", data={"code": "123456", "csrf_token": csrf_of(client, "/compte")})
    assert r.status_code == 400
    assert auth.get_user_by_email(email)["totp_secret_enc"] is None
