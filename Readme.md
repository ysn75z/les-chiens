# Les Chiens – Boutique e-commerce
## 🔒 Sécurité

### 1. Schéma des flux et frontières de confiance

```mermaid
flowchart LR
    subgraph Internet["🌍 Zone non fiable (Internet)"]
        C[👤 Client - navigateur]
        A[🛠️ Admin - navigateur]
    end
    subgraph Serveur["🔒 Zone de confiance (notre serveur)"]
        F[Site web / Front]
        API[API / Back-end]
        DB[(Base de données<br/>clients, commandes, produits)]
        S[Stockage images produits]
    end
    subgraph Tiers["🏦 Services externes"]
        P[Paiement - Stripe]
        M[Envoi d'emails]
    end

    C -- "login, panier, commande" --> F
    A -- "ajout/modif produits" --> F
    F -- "requêtes HTTPS + cookie de session" --> API
    API -- "requêtes SQL" --> DB
    API -- "upload images" --> S
    API -- "paiement" --> P
    P -- "confirmation (webhook)" --> API
    API -- "email de confirmation" --> M
```

**Frontières de confiance :**
- Entre le navigateur et le serveur : tout ce qui vient du client peut être modifié par un attaquant.
- Entre l'API et la base de données : seule l'API a le droit de parler à la base.
- Entre notre serveur et les services externes (paiement, emails).

### 2. Surfaces d'entrée

| Surface | Exemples dans la boutique |
|---|---|
| Formulaires | Inscription, connexion, adresse de livraison, avis produits, recherche |
| URL | `/produit/12`, `/commande/345`, `/recherche?q=...` |
| Cookies | Cookie de session (utilisateur connecté), panier |
| Fichiers | Upload des images produits (espace admin) |
| API | `/api/panier`, `/api/commande`, `/api/paiement`, webhook de paiement |
| Dépendances | Librairies npm / pip utilisées par le projet |

### 3. Top 5 des menaces (de la plus grave à la moins grave)

| # | Menace | Par où elle entre | Conséquence | Première parade |
|---|---|---|---|---|
| 1 | **Injection SQL** | Barre de recherche, formulaire de connexion | Vol de toute la base : clients, adresses, mots de passe | Requêtes préparées (ORM), jamais de SQL construit avec du texte utilisateur |
| 2 | **Accès aux commandes d'un autre client (IDOR)** | URL `/commande/345` : on change le numéro | Lecture des noms, adresses et achats des autres clients | Vérifier côté serveur que la commande appartient bien à l'utilisateur connecté |
| 3 | **Modification du prix** | Requête `/api/panier` ou `/api/commande` modifiée | Acheter un produit à 0,01 € | Le prix est toujours recalculé par le serveur depuis la base, jamais pris du client |
| 4 | **Vol de session / de compte** | Cookie de session, formulaire de connexion (force brute) | L'attaquant se connecte à la place du client ou de l'admin | Mots de passe hachés (bcrypt), cookie `HttpOnly` + `Secure`, limite de tentatives de connexion |
| 5 | **XSS (code JavaScript injecté)** | Avis produits, nom, adresse | Le script s'exécute chez les autres visiteurs et vole leur session | Échapper tout ce qui est affiché, filtrer les entrées, en-tête CSP |

### 4. Menace la plus grave

**L'injection SQL**, qui entre par la **barre de recherche** et le **formulaire de connexion**.
Si un attaquant tape du code SQL au lieu d'un mot normal, il peut lire ou supprimer toute la base de données (clients, commandes, mots de passe). La parade : utiliser des requêtes préparées pour que le texte tapé ne soit jamais exécuté comme du code.

---

## 🚀 Lancer le projet

Prérequis : Docker Desktop et [mkcert](https://github.com/FiloSottile/mkcert) (`brew install mkcert`).

```bash
cp .env.example .env                       # puis remplacer chaque valeur « a-changer… »
python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"   # → DATA_KEYS=v1:<résultat>
mkcert -install && mkdir -p certs
mkcert -cert-file certs/local.pem -key-file certs/local-key.pem localhost 127.0.0.1
docker compose down -v                     # première fois seulement : recrée la base
docker compose up --build
docker compose exec app python -m app.seed # crée les deux comptes de test
```

- Boutique : https://127.0.0.1 (http:// redirige vers https://)
- Tests de sécurité : `docker compose run --rm app pytest -v`
- Journal de sécurité : `docker compose logs app | grep SECURITE`

## 👥 Comptes de test

| Rôle | E-mail | Mot de passe |
|---|---|---|
| Utilisateur | `client@chiens.test` | valeur de `TEST_USER_PASSWORD` dans `.env` |
| Admin | `admin@chiens.test` | valeur de `TEST_ADMIN_PASSWORD` dans `.env` |

Les mots de passe ne sont pas dans le dépôt : chacun les choisit dans son `.env`, puis lance `python -m app.seed`.

## 🗂️ Structure

```
app/main.py        routes, contrôle d'accès (refus par défaut), CSRF, en-têtes, erreurs
app/auth.py        Argon2id, sessions serveur, limitation des tentatives, TOTP
app/db.py          toutes les requêtes SQL (paramétrées)
app/crypto.py      chiffrement AES-256-GCM des champs sensibles
app/seclog.py      journal de sécurité et alerte
app/uploads.py     vérification et stockage des images
app/templates/     pages HTML (Jinja2, auto-échappement)
db/init.sh         tables, données de démo, compte au moindre privilège
tests/             57 tests automatisés des attaques (un fichier par rempart)
Caddyfile          HTTPS (mkcert) + HSTS
.github/workflows/ pipeline : tests, pip-audit, Semgrep, gitleaks, ZAP
SECURITE.md        fiche de défense : où est chaque parade, comment la prouver
```

## ✅ Checklist d'auto-audit

| # | Point | État | Où |
|---|---|---|---|
| 1 | Toutes les requêtes SQL sont paramétrées | ✅ | `app/db.py`, règle Semgrep maison |
| 2 | La base est utilisée avec un compte au moindre privilège | ✅ | `db/init.sh` |
| 3 | Toute sortie est échappée et une CSP est posée | ✅ | templates, `security_headers` |
| 4 | Upload : liste blanche, contenu vérifié, renommé, hors du dossier public | ✅ | `app/uploads.py` |
| 5 | Erreurs génériques, détail dans les logs, pas de debug | ✅ | `app/main.py` |
| 6 | Mots de passe hachés en Argon2id | ✅ | `app/auth.py` |
| 7 | Message de connexion identique et tentatives limitées | ✅ | `connexion`, `too_many_failures` |
| 8 | Cookie HttpOnly, Secure, SameSite, régénéré, détruit au logout | ✅ | `sessions_middleware`, `open_session` |
| 9 | Rôles vérifiés côté serveur, refus par défaut | ✅ | `access_control`, `@access` |
| 10 | Contrôle de propriété (pas d'IDOR) et pas de mass assignment | ✅ | `get_order_for_owner`, `/commander` |
| 11 | Jeton CSRF sur tout POST, aucune modification par GET | ✅ | `access_control` |
| 12 | Double authentification TOTP et codes de secours hachés | ✅ | `/compte/2fa` |
| 13 | HTTPS, redirection HTTP→HTTPS et HSTS | ✅ | `Caddyfile` |
| 14 | En-têtes nosniff, Referrer-Policy, Permissions-Policy, frame-ancestors | ✅ | `security_headers` |
| 15 | Pas de CORS ouvert | ✅ | aucun middleware CORS |
| 16 | Aucun secret dans le dépôt (gitleaks), `.env.example` sans valeur réelle | ✅ | CI `secrets` |
| 17 | Suppression de compte réelle | ✅ | `delete_account` |
| 18 | Champ sensible chiffré (AES-256-GCM) et clé hors du code | ✅ | `app/crypto.py` |
| 19 | Dépendances épinglées avec empreintes et auditées | ✅ | `requirements.txt`, CI |
| 20 | Journal de sécurité sans donnée sensible, avec alerte | ✅ | `app/seclog.py` |
| 21 | Fermé en cas de panne | ✅ | `access_control`, `sessions_middleware` |
| 22 | Image Docker sans root, ports liés à 127.0.0.1 | ✅ | `Dockerfile`, `docker-compose.yml` |

**Constats corrigés pendant l'audit :**
1. *Upload ouvert à tout visiteur* : réservé aux admins (`@access(ADMIN)`).
2. *L'auteur d'un avis venait du formulaire* : il vient désormais de la session, et le champ est ignoré.

## 🤖 Utilisation de l'IA

**Modèle :** Claude (Anthropic).

- **Rempart 1 :** rédaction du threat model et génération du squelette du projet (Docker Compose, FastAPI, `/health`).
- **Remparts 2 à 5 :** prompt « avance sur le projet », avec le lien du dépôt et de la Forteresse. Claude a lu les quêtes et écrit la boutique (produits, recherche, avis, commandes, comptes, admin), les protections, les 57 tests, la CI et `SECURITE.md`. Il a vérifié chaque test en réintroduisant la faille correspondante.
- **Ce que l'équipe a changé ou vérifié :** _à compléter par l'équipe_.

Tout le code a été relu, lancé et testé par l'équipe, et chaque membre sait l'expliquer (voir `SECURITE.md`).
