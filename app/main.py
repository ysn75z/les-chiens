"""Les Chiens – Boutique.

Remparts couverts : 2 (injections, XSS, upload, erreurs), 3 (comptes, sessions, rôles,
CSRF, double authentification), 4 (en-têtes, chiffrement, effacement), 5 (journal, fermé en cas de panne).
"""
import io
import logging
import secrets
import uuid
from pathlib import Path

import segno
from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import auth, config, crypto, db, seclog, uploads

BASE = Path(__file__).parent

# ---------- Journal : le détail technique reste côté serveur ----------
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("les-chiens")


# ---------- Contrôle d'accès : REFUS PAR DÉFAUT ----------
# Chaque route DOIT déclarer son niveau avec @access(...). Une route oubliée
# n'a pas de niveau : le contrôle global la refuse (403) pour tout le monde.
PUBLIC, USER, ADMIN = "public", "user", "admin"


def access(level: str):
    def mark(endpoint):
        endpoint.__access__ = level
        return endpoint
    return mark


def deny(request: Request, status: int, reason: str):
    sess = getattr(request.state, "session", None)
    seclog.event("acces_refuse", request, route=request.url.path, raison=reason,
                 user=getattr(sess, "user_id", None))
    raise StarletteHTTPException(status_code=status)


async def access_control(request: Request):
    """Dépendance globale : exécutée AVANT chaque route de l'app."""
    try:
        route = request.scope.get("route")
        level = getattr(getattr(route, "endpoint", None), "__access__", None)
        sess = getattr(request.state, "session", None)

        if level not in (PUBLIC, USER, ADMIN):
            deny(request, 403, "route_non_declaree")

        # Anti-CSRF : toute requête qui modifie (POST) doit porter le jeton de la session.
        # Un site tiers peut faire envoyer un formulaire par le navigateur de la victime,
        # mais il ne connaît pas ce jeton : la requête est refusée.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            form = await request.form()
            sent = form.get("csrf_token")
            if sess is None or not isinstance(sent, str) or not secrets.compare_digest(sent, sess.csrf_token):
                deny(request, 403, "csrf")

        if level == PUBLIC:
            return
        if sess is None or sess.user_id is None:
            deny(request, 401, "non_connecte")
        if level == ADMIN and sess.role != "admin":
            deny(request, 403, "role_insuffisant")
    except StarletteHTTPException:
        raise
    except Exception:
        # FERMÉ EN CAS DE PANNE : si la vérification elle-même plante, on refuse.
        log.exception("Erreur dans le contrôle d'accès sur %s", request.url.path)
        seclog.event("acces_refuse", request, route=request.url.path, raison="erreur_controle")
        raise StarletteHTTPException(status_code=403)


app = FastAPI(
    debug=config.DEBUG,
    docs_url="/docs" if config.DEBUG else None,
    redoc_url=None,
    openapi_url="/openapi.json" if config.DEBUG else None,
    dependencies=[Depends(access_control)],
)

# Seul app/static est public. Les uploads sont ailleurs (UPLOAD_DIR).
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

# Auto-échappement Jinja2 activé pour les .html. Règle d'équipe : jamais de |safe.
templates = Jinja2Templates(directory=BASE / "templates")
templates.env.filters["euros"] = lambda cents: f"{cents / 100:.2f} €".replace(".", ",")

MAX_AUTHOR = 50
MAX_REVIEW = 1000


def render(request: Request, name: str, ctx: dict | None = None, status: int = 200):
    sess = getattr(request.state, "session", None)
    base = {"session": sess, "csrf_token": sess.csrf_token if sess else "", "q": None}
    return templates.TemplateResponse(request, name, base | (ctx or {}), status_code=status)


def current_session(request: Request) -> auth.Session:
    return request.state.session


# ---------- En-têtes de sécurité ----------
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@app.middleware("http")
async def sessions_middleware(request: Request, call_next):
    """Charge la session (ou en crée une anonyme) puis pose le cookie si elle est neuve."""
    if request.url.path.startswith(("/static/", "/images/", "/health")):
        return await call_next(request)
    try:
        token = request.cookies.get(config.SESSION_COOKIE)
        sess = await run_in_threadpool(auth.load_session, token)
        if sess is None:
            sess = await run_in_threadpool(auth.new_session)
    except Exception:
        incident = uuid.uuid4().hex[:8]
        log.exception("Incident %s : sessions indisponibles", incident)
        request.state.session = None
        return render(request, "error.html",
                      {"message": "Service momentanément indisponible.", "incident": incident}, 503)
    request.state.session = sess

    response = await call_next(request)

    sess = request.state.session  # a pu être remplacée (connexion, déconnexion)
    if sess is not None and sess.is_new:
        response.set_cookie(
            config.SESSION_COOKIE,
            sess.token,
            max_age=config.SESSION_MINUTES * 60,
            httponly=True,                 # illisible par JavaScript : une XSS ne peut pas le voler
            secure=config.COOKIE_SECURE,   # envoyé seulement en HTTPS
            samesite="lax",                # pas envoyé sur les POST venant d'un autre site
            path="/",
        )
    return response


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    # Isolation cross-origin (alertes ZAP « basses » du premier scan, corrigées) :
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"      # pas de lien avec une fenêtre d'un autre site
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"    # nos réponses ne s'intègrent pas ailleurs
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"   # on n'intègre que des ressources autorisées
    # Pages dynamiques (commandes, compte…) : jamais gardées dans un cache.
    if response.headers.get("content-type", "").startswith("text/html"):
        response.headers["Cache-Control"] = "no-store"
    # Pas d'Access-Control-Allow-Origin : l'app n'est appelée que par elle-même.
    return response


# ---------- Erreurs génériques ----------
@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    incident = uuid.uuid4().hex[:8]
    log.exception("Incident %s sur %s %s", incident, request.method, request.url.path)
    return render(request, "error.html",
                  {"message": "Une erreur est survenue. Réessayez plus tard.", "incident": incident}, 500)


MESSAGES = {
    400: "Requête invalide.",
    401: "Vous devez être connecté pour accéder à cette page.",
    403: "Accès refusé.",
    404: "Page introuvable.",
    429: "Trop de tentatives. Réessayez dans quelques minutes.",
}


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    return render(request, "error.html",
                  {"message": MESSAGES.get(exc.status_code, "Requête impossible."),
                   "login_link": exc.status_code == 401}, exc.status_code)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    log.info("Requête invalide sur %s : %s", request.url.path, exc.errors())
    return render(request, "error.html", {"message": "Requête invalide."}, 400)


# ======================================================================
# Pages publiques
# ======================================================================
@app.get("/", response_class=HTMLResponse)
@access(PUBLIC)
def accueil(request: Request):
    return render(request, "index.html", {"products": db.list_products()})


@app.get("/recherche", response_class=HTMLResponse)
@access(PUBLIC)
def recherche(request: Request, q: str = ""):
    q = q[:100]
    products = db.search_products(q) if q else db.list_products()
    return render(request, "index.html", {"products": products, "q": q})


@app.get("/produit/{product_id}", response_class=HTMLResponse)
@access(PUBLIC)
def produit(request: Request, product_id: int):
    product = db.get_product(product_id)
    if product is None:
        raise StarletteHTTPException(status_code=404)
    return render(request, "product.html",
                  {"product": product, "reviews": db.list_reviews(product_id)})


@app.get("/images/{name}")
@access(PUBLIC)
def image(name: str):
    path = uploads.stored_path(name)
    if path is None:
        raise StarletteHTTPException(status_code=404)
    media = "image/png" if name.endswith(".png") else "image/jpeg"
    return FileResponse(path, media_type=media,
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/confidentialite", response_class=HTMLResponse)
@access(PUBLIC)
def confidentialite(request: Request):
    return render(request, "privacy.html")


@app.get("/health")
@access(PUBLIC)
def health():
    try:
        db.ping()
        return {"status": "ok", "database": "ok"}
    except Exception:
        log.exception("Healthcheck : base injoignable")
        return JSONResponse(status_code=503, content={"status": "error", "database": "injoignable"})


# ======================================================================
# API JSON (lecture seule, publique) — deux routes
# ======================================================================
def _produit_json(p) -> dict:
    # On expose seulement des champs publics (pas le nom de fichier image interne).
    return {"id": p["id"], "nom": p["name"], "prix_cents": p["price_cents"]}


@app.get("/api/produits")
@access(PUBLIC)
def api_produits():
    return {"produits": [_produit_json(p) for p in db.list_products()]}


@app.get("/api/produits/{product_id}")
@access(PUBLIC)
def api_produit(product_id: int):
    product = db.get_product(product_id)
    if product is None:
        return JSONResponse(status_code=404, content={"erreur": "Produit introuvable."})
    data = _produit_json(product)
    data["description"] = product["description"]
    return data


# ======================================================================
# Comptes : inscription, connexion, double authentification, déconnexion
# ======================================================================
LOGIN_ERROR = "E-mail ou mot de passe incorrect."  # le MÊME message dans les deux cas
INSCRIPTION_OK = "Si cette adresse n'avait pas déjà de compte, il est créé. Connectez-vous."


def open_session(request: Request, user_id: int | None = None, mfa_user_id: int | None = None):
    """Régénère la session : l'ancien identifiant est détruit, un nouveau (et un nouveau jeton CSRF) est créé."""
    old = request.state.session
    if old is not None:
        auth.destroy_session(old.token)
    request.state.session = auth.new_session(user_id=user_id, mfa_user_id=mfa_user_id)


@app.get("/inscription", response_class=HTMLResponse)
@access(PUBLIC)
def inscription_page(request: Request):
    return render(request, "register.html")


@app.post("/inscription", response_class=HTMLResponse)
@access(PUBLIC)
def inscription(request: Request, email: str = Form(...), display_name: str = Form(...),
                password: str = Form(...), password_confirm: str = Form(...)):
    email, display_name = email.strip().lower(), display_name.strip()
    erreur = None
    if "@" not in email or len(email) > 254:
        erreur = "Adresse e-mail invalide."
    elif not 1 <= len(display_name) <= MAX_AUTHOR:
        erreur = "Prénom invalide."
    # Longueur minimale plutôt que règles de complexité (recommandation OWASP / NIST).
    elif len(password) < config.PASSWORD_MIN_LENGTH:
        erreur = f"Le mot de passe doit faire au moins {config.PASSWORD_MIN_LENGTH} caractères."
    elif len(password) > 128:
        erreur = "Mot de passe trop long (128 caractères maximum)."
    elif password != password_confirm:
        erreur = "Les deux mots de passe ne correspondent pas."
    if erreur:
        return render(request, "register.html", {"erreur": erreur, "email": email,
                                                 "display_name": display_name}, 400)
    # Réponse IDENTIQUE que l'adresse soit libre ou déjà prise : impossible de savoir
    # par l'inscription qui a un compte (énumération). Le hachage Argon2 a lieu dans
    # les deux cas, donc le temps de réponse est le même aussi.
    created = auth.create_user(email, display_name, password)
    if created is not None:
        seclog.event("inscription", request, user=created["id"])
    else:
        seclog.event("inscription_adresse_existante", request, email=seclog.mask_email(email))
    return render(request, "login.html", {"info": INSCRIPTION_OK, "email": email})


@app.get("/connexion", response_class=HTMLResponse)
@access(PUBLIC)
def connexion_page(request: Request):
    return render(request, "login.html")


@app.post("/connexion", response_class=HTMLResponse)
@access(PUBLIC)
def connexion(request: Request, email: str = Form(...), password: str = Form(...)):
    email = email.strip().lower()[:254]
    ip = request.client.host if request.client else "-"
    if auth.too_many_failures(email, ip):
        seclog.event("connexion_bloquee", request, email=seclog.mask_email(email))
        return render(request, "login.html", {"erreur": MESSAGES[429], "email": email}, 429)

    user = auth.check_credentials(email, password)
    if user is None:
        auth.record_failure(email, ip)
        seclog.login_failed(request, email, "identifiants")
        return render(request, "login.html", {"erreur": LOGIN_ERROR, "email": email}, 401)

    if user["totp_secret_enc"]:
        # Mot de passe bon, mais il manque le second facteur : session « à moitié » connectée.
        open_session(request, mfa_user_id=user["id"])
        return RedirectResponse("/connexion/code", status_code=303)

    auth.clear_failures(email)
    open_session(request, user_id=user["id"])
    seclog.event("connexion_reussie", request, user=user["id"])
    return RedirectResponse("/", status_code=303)


@app.get("/connexion/code", response_class=HTMLResponse)
@access(PUBLIC)
def code_page(request: Request):
    if current_session(request).mfa_user_id is None:
        return RedirectResponse("/connexion", status_code=303)
    return render(request, "mfa.html")


@app.post("/connexion/code", response_class=HTMLResponse)
@access(PUBLIC)
def code(request: Request, code: str = Form(...)):
    sess = current_session(request)
    if sess.mfa_user_id is None:
        return RedirectResponse("/connexion", status_code=303)
    user = auth.get_user(sess.mfa_user_id)
    ip = request.client.host if request.client else "-"
    if auth.too_many_failures(user["email"], ip):
        return render(request, "mfa.html", {"erreur": MESSAGES[429]}, 429)
    if not auth.check_second_factor(user["id"], code[:32]):
        auth.record_failure(user["email"], ip)
        seclog.login_failed(request, user["email"], "code_2fa")
        return render(request, "mfa.html", {"erreur": "Code incorrect."}, 401)
    auth.clear_failures(user["email"])
    open_session(request, user_id=user["id"])
    seclog.event("connexion_reussie", request, user=user["id"], mfa="oui")
    return RedirectResponse("/", status_code=303)


@app.post("/deconnexion")
@access(USER)
def deconnexion(request: Request):
    # Session détruite CÔTÉ SERVEUR (la ligne est supprimée), pas seulement le cookie.
    seclog.event("deconnexion", request, user=current_session(request).user_id)
    open_session(request)
    return RedirectResponse("/", status_code=303)


# ======================================================================
# Espace client
# ======================================================================
@app.get("/compte", response_class=HTMLResponse)
@access(USER)
def compte(request: Request):
    user = auth.get_user(current_session(request).user_id)
    return render(request, "account.html", {"user": user})


@app.post("/compte/supprimer", response_class=HTMLResponse)
@access(USER)
def supprimer_compte(request: Request, password: str = Form(...)):
    user = auth.get_user(current_session(request).user_id)
    if not auth.verify_password(user["password_hash"], password):
        return render(request, "account.html", {"user": user, "erreur": "Mot de passe incorrect."}, 400)
    auth.delete_account(user["id"])          # supprime aussi ses sessions (cascade)
    seclog.event("compte_supprime", request, user=user["id"])
    request.state.session = auth.new_session()
    return render(request, "deleted.html")


@app.get("/compte/2fa", response_class=HTMLResponse)
@access(USER)
def deux_fa_page(request: Request):
    # GET ne modifie rien : il affiche l'état, ou le secret déjà généré par le POST ci-dessous.
    user = auth.get_user(current_session(request).user_id)
    if user["totp_secret_enc"]:
        return render(request, "totp_setup.html", {"active": True})
    return render(request, "totp_setup.html",
                  {"active": False, "secret": auth.pending_totp_secret(user["id"])})


@app.post("/compte/2fa/nouveau", response_class=HTMLResponse)
@access(USER)
def deux_fa_nouveau(request: Request):
    # Générer un secret écrit en base : c'est une modification, donc un POST avec jeton CSRF.
    user = auth.get_user(current_session(request).user_id)
    if user["totp_secret_enc"]:
        return render(request, "totp_setup.html", {"active": True})
    secret = auth.start_totp_setup(user["id"])
    return render(request, "totp_setup.html", {"active": False, "secret": secret})


@app.get("/compte/2fa/qr.png")
@access(USER)
def deux_fa_qr(request: Request):
    user = auth.get_user(current_session(request).user_id)
    secret = auth.pending_totp_secret(user["id"])
    if secret is None:
        raise StarletteHTTPException(status_code=404)
    buf = io.BytesIO()
    segno.make(auth.totp_uri(secret, user["email"]), error="m").save(buf, kind="png", scale=5)
    return Response(buf.getvalue(), media_type="image/png", headers={"Cache-Control": "no-store"})


@app.post("/compte/2fa", response_class=HTMLResponse)
@access(USER)
def deux_fa_activer(request: Request, code: str = Form(...)):
    user_id = current_session(request).user_id
    codes = auth.confirm_totp_setup(user_id, code[:10])
    if codes is None:
        secret = auth.pending_totp_secret(user_id)
        return render(request, "totp_setup.html",
                      {"active": False, "secret": secret, "erreur": "Code incorrect, réessayez."}, 400)
    seclog.event("2fa_activee", request, user=user_id)
    return render(request, "backup_codes.html", {"codes": codes})


# ---------- Avis ----------
@app.post("/produit/{product_id}/avis")
@access(USER)
def ajouter_avis(request: Request, product_id: int, content: str = Form(...)):
    sess = current_session(request)
    if db.get_product(product_id) is None:
        raise StarletteHTTPException(status_code=404)
    content = content.strip()
    if not content or len(content) > MAX_REVIEW:
        raise StarletteHTTPException(status_code=400)
    # Stocké tel quel, échappé à l'affichage. L'auteur vient de la session, pas du formulaire.
    db.add_review(product_id, sess.user_id, sess.display_name, content)
    return RedirectResponse(f"/produit/{product_id}", status_code=303)


@app.get("/avis/{review_id}/modifier", response_class=HTMLResponse)
@access(USER)
def modifier_avis_page(request: Request, review_id: int):
    review = db.get_review_for_owner(review_id, current_session(request).user_id)
    if review is None:
        # Avis inexistant OU appartenant à quelqu'un d'autre : même réponse (anti-IDOR).
        raise StarletteHTTPException(status_code=404)
    return render(request, "review_edit.html", {"review": review})


@app.post("/avis/{review_id}/modifier")
@access(USER)
def modifier_avis(request: Request, review_id: int, content: str = Form(...)):
    review = db.get_review_for_owner(review_id, current_session(request).user_id)
    if review is None:
        raise StarletteHTTPException(status_code=404)
    content = content.strip()
    if not content or len(content) > MAX_REVIEW:
        return render(request, "review_edit.html",
                      {"review": review, "erreur": "Avis vide ou trop long."}, 400)
    # La requête re-vérifie le propriétaire : enlever ce contrôle casserait un test.
    db.update_review(review_id, current_session(request).user_id, content)
    return RedirectResponse(f"/produit/{review['product_id']}", status_code=303)


@app.post("/avis/{review_id}/supprimer")
@access(USER)
def supprimer_avis(request: Request, review_id: int):
    review = db.get_review_for_owner(review_id, current_session(request).user_id)
    if review is None:
        raise StarletteHTTPException(status_code=404)
    db.delete_review(review_id, current_session(request).user_id)
    return RedirectResponse(f"/produit/{review['product_id']}", status_code=303)


# ---------- Commandes ----------
@app.post("/commander")
@access(USER)
def commander(request: Request, product_id: int = Form(...), quantity: int = Form(...),
              address: str = Form(...)):
    # Pas de mass assignment : seuls ces trois champs sont lus. Un champ price_cents
    # ou user_id ajouté au formulaire est simplement ignoré.
    address = address.strip()
    if not 1 <= quantity <= 10 or not 5 <= len(address) <= 300:
        raise StarletteHTTPException(status_code=400)
    order = db.create_order(current_session(request).user_id, product_id, quantity,
                            crypto.encrypt(address))
    if order is None:
        raise StarletteHTTPException(status_code=404)
    return RedirectResponse(f"/commandes/{order['id']}", status_code=303)


@app.get("/commandes", response_class=HTMLResponse)
@access(USER)
def commandes(request: Request):
    return render(request, "orders.html", {"orders": db.list_orders(current_session(request).user_id)})


@app.get("/commandes/{order_id}", response_class=HTMLResponse)
@access(USER)
def commande(request: Request, order_id: int):
    order = db.get_order_for_owner(order_id, current_session(request).user_id)
    if order is None:
        # Même réponse si la commande n'existe pas ou si elle est à quelqu'un d'autre.
        seclog.event("acces_refuse", request, route=request.url.path, raison="pas_proprietaire",
                     user=current_session(request).user_id)
        raise StarletteHTTPException(status_code=404)
    address = crypto.decrypt(order["address_enc"]) if order["address_enc"] else ""
    return render(request, "order.html", {"order": order, "address": address})


# ======================================================================
# Administration
# ======================================================================
@app.get("/admin", response_class=HTMLResponse)
@access(ADMIN)
def admin(request: Request):
    return render(request, "admin.html", {"products": db.list_all_products_admin()})


@app.post("/produit/{product_id}/image", response_class=HTMLResponse)
@access(ADMIN)
async def envoyer_image(request: Request, product_id: int, image: UploadFile = File(...)):
    if await run_in_threadpool(db.get_product, product_id) is None:
        raise StarletteHTTPException(status_code=404)
    data = await image.read(uploads.MAX_BYTES + 1)
    try:
        filename = await run_in_threadpool(uploads.check_and_save, image.filename, data)
    except uploads.UploadRefused as refus:
        log.info("Upload refusé (produit %s, fichier %r) : %s", product_id, image.filename, refus)
        products = await run_in_threadpool(db.list_all_products_admin)
        return render(request, "admin.html", {"products": products, "erreur": str(refus)}, 400)
    await run_in_threadpool(db.set_product_image, product_id, filename)
    seclog.event("action_admin", request, action="image_produit", produit=product_id,
                 user=current_session(request).user_id)
    return RedirectResponse("/admin", status_code=303)
