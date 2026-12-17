# 🛡️ Fiche de défense : où est chaque parade, comment la prouver, quoi répondre

Pour chaque quête « Rempart » : le fichier à montrer, la preuve à capturer et la réponse à la question du prof.
Tout le monde doit savoir répondre, puisque le défenseur est tiré au sort.

Lancer les tests : `docker compose run --rm app pytest -v` (64 tests, ils doivent tous être verts).

> Fonctionnalités du cahier des charges (en plus de la sécurité) : comptes, deux rôles,
> **CRUD complet sur son avis** (créer / lire / modifier / supprimer, avec contrôle du
> propriétaire), texte partagé (avis), recherche, upload, **API JSON** (`/api/produits`
> et `/api/produits/{id}`), et champ sensible chiffré (adresse). Voir `tests/test_fonctionnalites.py`.

---

# 🌊 Rempart 2 · Les Douves

### 🧮 Requêtes paramétrées
- **Code :** `app/db.py`. Toutes les requêtes utilisent `%s`, avec les valeurs passées à part dans un tuple.
- **Moindre privilège :** `db/init.sh`. Le compte `boutique_app` ne peut ni modifier un prix, ni supprimer une commande, ni faire `DROP` ou `CREATE`. L'app ne reçoit jamais le mot de passe du super-utilisateur (`docker-compose.yml`).
- **Preuve :** tapez `' OR '1'='1` dans la recherche. La page répond « Aucun produit trouvé ».
- **Question : « Où la donnée est-elle séparée de la requête ? »** Le texte SQL ne contient que `%s`. La valeur part dans le tuple, en second argument : psycopg envoie les deux séparément, et Postgres compile la requête avant d'y insérer la valeur comme une simple donnée.

### 🛡️ Sortie échappée
- **Code :** `app/templates/*.html`. Jinja2 échappe automatiquement le texte, et aucun `|safe` n'est utilisé (une règle Semgrep maison le vérifie). La CSP est posée dans `app/main.py` (`security_headers`).
- **Preuve :** connecté, postez l'avis `<img src=x onerror=alert(1)>`. Il s'affiche en toutes lettres. Dans le code source (Ctrl+U), on lit `&lt;img…`.
- **Question : « Montre qu'elle sort en texte, pas en HTML. »** Dans le code source, la charge est en entités HTML : le navigateur l'affiche sans créer de balise. Même si une balise passait, la CSP `script-src 'self'` bloque les scripts inline.

### 🔒 Upload verrouillé
- **Code :** `app/uploads.py`. Liste blanche PNG et JPEG, contenu vérifié par les premiers octets, nom aléatoire, 2 Mo maximum. Les fichiers sont stockés dans `/data/uploads`, hors du dossier public, et servis en `attachment` avec `nosniff`. L'upload est réservé aux admins.
- **Preuve :** connecté en admin sur `/admin`, envoyez un `.php` puis un `.svg`. Les deux sont refusés.
- **Question : « Et un script renommé en .jpg ? »** Ses premiers octets sont `<?php`, pas `FF D8 FF` : il est refusé. Même s'il passait, il serait renommé, stocké hors du dossier public et servi comme image en pièce jointe. Il ne serait jamais exécuté.

### 🤫 Erreurs génériques
- **Code :** `app/main.py`, gestionnaires `unexpected_error`, `http_error` et `validation_error`. `APP_ENV=production` par défaut : pas de debug et pas de `/docs`.
- **Preuve :** lancez `docker compose stop db`, puis ouvrez la boutique. Elle affiche « Service momentanément indisponible » avec une référence. `docker compose logs app` montre la trace complète avec cette même référence.
- **Question : « Où est passé le détail ? »** Dans les logs du serveur, rattaché à l'identifiant d'incident. L'utilisateur ne voit que cet identifiant.

### 🤖 Le test automatisé
- **Code :** `tests/test_r2_douves.py`. Il couvre l'injection SQL (recherche et avis), la XSS (avis, recherche, prénom) et l'upload (`.php`, `.svg`, script déguisé, fichier trop gros).
- **Question : « Comment sais-tu que l'attaque a échoué ? »** On vérifie le résultat : aucun produit affiché, balise absente mais version échappée présente, dossier d'upload vide. Nous avons aussi réintroduit chaque faille volontairement : le test correspondant passe au rouge.

---

# 🌉 Rempart 3 · Le Pont-levis

### 🧂 Mots de passe hachés
- **Code :** `app/auth.py` (`hash_password`, `verify_password`), avec Argon2id via `argon2-cffi`.
- **Preuve :** inscrivez-vous, puis lancez `docker compose exec db psql -U admin boutique -c "select email, password_hash from users"`. La colonne contient un hash qui commence par `$argon2id$`.
- **Question : « Pourquoi lent et salé, pas SHA-256 ? »** SHA-256 est conçu pour être rapide : une carte graphique en teste des milliards par seconde. Argon2id est volontairement lent et gourmand en mémoire, ce qui rend la force brute très coûteuse. Le sel aléatoire fait que deux mots de passe identiques donnent deux hash différents, et il rend les tables précalculées inutiles. Aucun mot de passe n'apparaît dans les journaux (test `test_aucun_mot_de_passe_dans_les_journaux`).

### 🚦 Connexion discrète et freinée
- **Code :** `app/main.py` (`connexion`, `LOGIN_ERROR`) et `app/auth.py` (`too_many_failures`, `check_credentials` avec son hash factice, qui donne le même temps de réponse).
- **Limites :** 5 échecs par compte et 20 par IP sur 15 minutes. L'e-mail est stocké haché dans `login_failures`.
- **Mot de passe :** 12 caractères minimum, sans règle de complexité. Une phrase de passe comme « le chien dort au soleil » est acceptée.
- **Preuve :** essayez un e-mail inconnu, puis un mauvais mot de passe : même message, même code 401. Six essais ratés sur le même compte : « Trop de tentatives » (429), même avec le bon mot de passe.
- **Inscription :** la réponse est aussi identique, que l'adresse soit libre ou déjà prise (« Si cette adresse n'avait pas déjà de compte, il est créé »). L'inscription ne permet donc pas de deviner qui est client.
- **Question : « Que voit-on dans les deux cas ? »** Exactement la même page. Un attaquant ne peut donc pas savoir si un compte existe. Le temps de réponse est identique aussi, parce qu'on vérifie un hash factice quand l'e-mail est inconnu.

### 🍪 Le cookie durci
- **Code :** `app/main.py` (`sessions_middleware`, `set_cookie`) et `app/auth.py` (sessions stockées en base).
- **Preuve :** ouvrez DevTools, onglet Application, puis Cookies, et regardez `chiens_session`.
- **Question : « Explique chaque attribut. »**
  - `HttpOnly` : JavaScript ne peut pas lire le cookie, donc une XSS ne peut pas le voler.
  - `Secure` : il n'est envoyé qu'en HTTPS, donc jamais en clair sur le réseau.
  - `SameSite=Lax` : il n'est pas envoyé sur un POST venant d'un autre site, ce qui fait une première barrière contre le CSRF.
  - `Max-Age=7200` : il expire au bout de 2 heures. Côté serveur, `expires_at` est vérifié à chaque requête.
  - L'identifiant est régénéré à la connexion (`open_session`), contre la fixation de session. À la déconnexion, la ligne est supprimée en base : rejouer l'ancien cookie ne marche plus.

### 🎖️ Rôles vérifiés côté serveur
- **Code :** `app/main.py`, décorateur `@access(PUBLIC | USER | ADMIN)` et dépendance globale `access_control`.
- **Refus par défaut :** une route sans `@access` est refusée à tout le monde (test `test_refus_par_defaut_d_une_route_non_declaree`). Un autre test vérifie que chaque route déclare son niveau.
- **Preuve :** connecté en client, ouvrez `/admin`. La réponse est 403 « Accès refusé », et le refus est journalisé.
- **Question : « Où est le contrôle ? »** Dans `access_control`, qui s'exécute avant toutes les routes. Il ne fait pas confiance au menu (qui cache juste le lien) : le serveur relit le rôle en base, via la session, à chaque requête.

### 🏷️ Chacun chez soi (IDOR)
- **Code :** `app/db.py`, dans `get_order_for_owner` : `WHERE o.id = %s AND o.user_id = %s`.
- **Preuve :** créez deux comptes. Alice passe une commande, Bob ouvre `/commandes/<n° d'Alice>` et obtient 404.
- **Mass assignment :** `/commander` ne lit que `product_id`, `quantity` et `address`. Un `price_cents=1` ou un `user_id` ajouté au formulaire est ignoré, et le prix vient de la base.
- **Question : « Que se passe-t-il si on enlève la ligne ? »** N'importe quel client connecté lirait la commande, l'adresse et les achats de tous les autres en changeant le numéro dans l'URL. C'est la menace n° 2 de notre threat model. Le test `test_la_commande_d_un_autre_renvoie_404` passe alors au rouge.

### 🛂 Anti-CSRF
- **Code :** `app/main.py`, dans `access_control`. Tout POST doit porter un `csrf_token` égal à celui de la session, comparé avec `secrets.compare_digest`. Chaque formulaire a un champ caché `csrf_token`.
- **Aucune modification par GET :** déconnexion, commande, avis, suppression de compte, upload et génération du secret 2FA (`/compte/2fa/nouveau`) sont tous des POST. Un test le vérifie pour la page 2FA.
- **Preuve :** dans DevTools, onglet Réseau, clic droit sur le POST d'un avis puis « Copier en tant que cURL ». Rejouez-le sans le champ `csrf_token` : la réponse est 403.
- **Question : « Pourquoi un GET ne doit rien modifier ? »** Un GET se déclenche tout seul : une balise `<img src="…/deconnexion">` sur n'importe quel site, un lien, un préchargement. Le navigateur y joint le cookie, et on ne peut pas y mettre de jeton secret.

### 📱 La double clé (TOTP, légendaire)
- **Code :** `app/auth.py` (section TOTP) et `app/main.py` (`/compte/2fa`, `/connexion/code`).
- **Parcours :** sur Mon compte, cliquez « l'activer », scannez le QR code, puis confirmez avec un premier code. Les 8 codes de secours ne s'affichent qu'une seule fois. À la connexion suivante, le code est demandé après le mot de passe, avec une tolérance de ±30 s (`valid_window=1`).
- **Question : « Où est le secret, et si l'utilisateur perd son téléphone ? »** Le secret est dans `users.totp_secret_enc`, chiffré en AES-256-GCM avec une clé qui n'est pas dans la base (`DATA_KEYS`). Si le téléphone est perdu, l'utilisateur se connecte avec un code de secours : chacun est haché en Argon2id et ne sert qu'une fois.

---

# 💎 Rempart 4 · La Salle du Trésor

### 🔐 HTTPS (Caddy et mkcert)
- **Code :** `Caddyfile` et `docker-compose.yml` (service `caddy`). L'app n'a plus de port publié : on passe forcément par Caddy.
- **Mise en place (une fois) :** `brew install mkcert && mkcert -install && mkdir -p certs && mkcert -cert-file certs/local.pem -key-file certs/local-key.pem localhost 127.0.0.1`
- **Preuve :** lancez `curl -I http://127.0.0.1`, qui répond par une redirection 308 vers `https://`. Puis `curl -I https://127.0.0.1` montre `Strict-Transport-Security`.
- **Question : « Que garantit TLS, que ne garantit-il pas, et HSTS ? »** TLS garantit la confidentialité et l'intégrité de la connexion, et l'identité du serveur grâce au certificat. Il ne protège ni contre une faille dans l'app, ni contre un serveur compromis, ni les données une fois arrivées. HSTS oblige le navigateur à toujours utiliser HTTPS pour ce site, même si on tape `http://`, ce qui empêche une attaque qui forcerait le passage en HTTP.

### 📨 En-têtes de sécurité
- **Code :** `app/main.py` (`security_headers`) et `Caddyfile` (HSTS).
- **Preuve :** la sortie de `curl -kI https://127.0.0.1`.
- **Question : « Lis ta CSP. »** `default-src 'self'` : par défaut, seulement notre domaine. `script-src 'self'` : aucun script inline ni externe. `img-src 'self'` et `style-src 'self'` : idem pour les images et les styles. `object-src 'none'` : pas de plugin. `base-uri 'none'` : pas de détournement des liens relatifs. `form-action 'self'` : les formulaires ne partent que chez nous. `frame-ancestors 'none'` : personne ne peut nous mettre dans une iframe (anti-clickjacking). On envoie aussi `nosniff`, `Referrer-Policy: same-origin` et `Permissions-Policy` (caméra, micro, géolocalisation et paiement coupés).

### 🚪 CORS
- **Code :** aucun middleware CORS, volontairement : l'app n'est appelée que par ses propres pages.
- **Preuve :** `curl -kI -H "Origin: https://pirate.example" https://127.0.0.1/` ne renvoie aucun `Access-Control-Allow-Origin` (test `test_pas_de_cors_pour_une_autre_origine`).
- **Question : « CORS protège-t-il l'app ? »** Non. CORS n'est pas une protection, c'est un assouplissement : il autorise un autre site à lire nos réponses en JavaScript. Sans en-tête, le navigateur applique la politique de même origine, la plus stricte. Refléter l'origine ou accepter `null` reviendrait à laisser n'importe quel site lire les données d'un client connecté.

### 🧹 Secrets hors du dépôt
- **Code :** `.gitignore` (`.env`, `certs/`, `*.pem`, `*.key`) et `.env.example`, où chaque valeur vaut « a-changer… ». gitleaks analyse tout l'historique dans la CI.
- **Question : « Un secret a fuité hier : dans quel ordre ? »** D'abord, révoquer et remplacer le secret (rotation) : il est déjà compromis, et le supprimer du dépôt ne suffit pas, puisque l'historique a pu être cloné. Ensuite, vérifier dans les journaux s'il a été utilisé. Puis le retirer de l'historique (`git filter-repo`), forcer le push et prévenir l'équipe pour qu'elle reclone. Enfin, comprendre pourquoi il est passé et ajouter gitleaks en pre-commit.

### 🗑️ Suppression de compte
- **Code :** `app/auth.py` (`delete_account`) et `app/main.py` (`/compte/supprimer`, mot de passe demandé).
- **Effet :** l'utilisateur, ses avis, ses sessions et ses codes de secours sont réellement supprimés (`DELETE` et cascade). Les commandes sont gardées, mais avec `user_id` à `NULL` et l'adresse effacée.
- **Preuve :** lancez `select * from users`, `reviews`, `orders` et `sessions`, avant et après la suppression.
- **Question : « Que reste-t-il, et pourquoi ? »** Il reste le produit, la quantité, le montant et la date de la commande, rattachés à personne. Le Code de commerce (art. L123-22) impose de garder les pièces comptables 10 ans : c'est une obligation légale au sens de l'article 6.1.c du RGPD. Ces données ne permettent plus d'identifier la personne.

### 💎 Chiffrement AES-256-GCM (palier or)
- **Code :** `app/crypto.py`. Il chiffre l'adresse de livraison (`orders.address_enc`) et le secret TOTP. Le nonce est aléatoire pour chaque valeur.
- **Clé :** variable d'environnement `DATA_KEYS`, jamais dans le code ni dans la base. Plan de rotation : voir `app/rotate_keys.py` (id de clé en préfixe, re-chiffrement, puis retrait de l'ancienne clé).
- **Confidentialité :** page `/confidentialite`, avec finalités, bases légales, durées, droits et contact.
- **Preuve :** `select id, address_enc from orders` montre des valeurs `v1:…:…` illisibles. Deux adresses identiques donnent deux chiffrés différents.
- **Question : « Où est la clé, qui peut la lire ? »** Dans le fichier `.env` de la machine, transmis au seul conteneur `app` par la variable `DATA_KEYS`. Elle est absente de la base, donc un vol de la base seule ne livre aucune adresse. Peuvent la lire : qui a accès au serveur ou au `.env`, c'est-à-dire l'équipe. GCM détecte aussi toute modification du chiffré.

---

# 🛡️ Préparation du Siège (J6) : corrections faites la veille

TriForce audite notre app demain. Nous avons relu notre propre code et corrigé trois points qui auraient pu être déposés comme constats :
1. **Énumération des comptes par l'inscription** (constat bas ou moyen) : l'inscription répond maintenant de la même façon que l'adresse existe ou non.
2. **Modification par GET** sur `/compte/2fa` (constat moyen) : le secret est désormais généré par un POST protégé par le jeton CSRF.
3. **En-tête `server: uvicorn`** (constat bas) : uvicorn est lancé avec `--no-server-header`, et Caddy retire aussi son propre en-tête.

---

# 🗼 Rempart 5 · Les Tours de Guet

### Le pipeline de sécurité
- **Code :** `.github/workflows/securite.yml`, déclenché à chaque push et pull request. Il lance les tests, `pip-audit`, Semgrep (règles maison et OWASP), gitleaks sur tout l'historique, et ZAP.
- **Preuve du run rouge :** sur une branche, remplacez dans `app/db.py` une requête par une f-string. Semgrep et les tests échouent : faites une capture, puis supprimez la branche.

### Des dépendances saines
- **Code :** `requirements.in` (dépendances directes) et `requirements.txt` (fichier verrouillé avec versions exactes et empreintes SHA-256, installé avec `--require-hashes`).
- **État :** `pip-audit` ne signale aucune vulnérabilité connue au 16 décembre 2026.

### ZAP sur votre app
- **Rapports :** le job `zap` de la CI publie le rapport à chaque run (artefact « rapport-zap »). Le run n° 1 sert de rapport **avant**, le run suivant de rapport **après**.
- **Avant (run n° 1) :** aucune alerte haute ni moyenne. Il y avait 3 alertes basses (en-têtes Cross-Origin-Embedder, Opener et Resource-Policy manquants) et 3 informatives.
- **Corrigé :** COOP `same-origin`, CORP `same-origin` et COEP `require-corp` ont été ajoutés dans `security_headers`, avec `Cache-Control: no-store` sur les pages HTML. Un test le vérifie.
- **Après (run n° 4) :** aucune alerte haute, moyenne ni basse. Il reste 4 alertes informatives, justifiées :
  - *Authentication Request Identified* : ZAP signale simplement qu'il a trouvé le formulaire de connexion. Ce n'est pas une faille.
  - *Session Management Response Identified* : ZAP a repéré notre cookie de session, qui est bien HttpOnly, Secure et SameSite.
  - *Non-Storable Content* : c'est la confirmation du `Cache-Control: no-store` sur les pages.
  - *Storable and Cacheable Content* : il s'agit de la feuille de style publique `/static/style.css`, qu'il est normal de laisser en cache.
  - Dans la CI, le cookie n'est pas `Secure` (`COOKIE_SECURE=false`), parce que le job sert l'app en HTTP sur 127.0.0.1. En vrai, il passe par Caddy en HTTPS.
- **En local :** `docker run --rm --network host -v "$PWD:/zap/wrk" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://127.0.0.1 -r zap-local.html`

### Le journal de sécurité
- **Code :** `app/seclog.py`. Événements journalisés : `connexion_echouee`, `connexion_bloquee`, `acces_refuse` (401, 403, CSRF, IDOR), `action_admin`, `compte_supprime`, `2fa_activee`. Les e-mails sont masqués (`j***@exemple.fr`), sans mot de passe ni jeton.
- **Alerte :** `SECURITE ALERTE` au-delà de 10 échecs de connexion en une minute.
- **Preuve :** `docker compose logs app | grep SECURITE`.

### Fermé en cas de panne
- **Code :** `app/main.py`. Dans `access_control`, toute exception renvoie 403. Si la base est coupée, `sessions_middleware` renvoie 503 sans rien laisser passer.
- **Preuve :** lancez `docker compose stop db` puis ouvrez `/compte` : la page reste fermée. Tests `test_base_coupee_la_route_reste_fermee` et `test_controle_d_acces_qui_plante_refuse`.

### La tour automatique (palier or)
- **Code :** job `zap` de la CI. L'app est démarrée dans le job, ZAP baseline tourne contre elle, et le run échoue s'il y a une alerte de risque haut (`riskcode == 3`). L'image Docker tourne sous `appuser`, sans root (`USER` dans le `Dockerfile`).

### La forteresse livrée
- `docker compose up --build` démarre tout. Les seuls ports publiés sont ceux de Caddy, liés à `127.0.0.1`. Aucun montage hors du projet, aucun `privileged`, et `no-new-privileges` est activé.
- **Tag :** `git tag v1.0 && git push origin v1.0`, **avant 16h15**.
