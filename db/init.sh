#!/bin/bash
# Exécuté UNE SEULE FOIS par l'image postgres, au premier démarrage (base vide).
# Il crée les tables avec le super-utilisateur, puis un compte applicatif
# au moindre privilège : c'est ce compte-là, et lui seul, que l'app utilise.
set -euo pipefail

psql -v ON_ERROR_STOP=1 \
     -v app_user="$APP_DB_USER" \
     -v app_pw="$APP_DB_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'

-- ---------- Catalogue ----------
CREATE TABLE products (
    id          SERIAL PRIMARY KEY,
    name        TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
    image       TEXT    NULL          -- nom du fichier renommé (ex. 3f2a….png)
);

-- ---------- Comptes ----------
CREATE TABLE users (
    id                  SERIAL PRIMARY KEY,
    email               TEXT NOT NULL UNIQUE,          -- toujours en minuscules
    display_name        TEXT NOT NULL,
    password_hash       TEXT NOT NULL,                 -- Argon2id, jamais le mot de passe
    role                TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    totp_secret_enc     TEXT NULL,                     -- secret TOTP chiffré AES-256-GCM
    totp_pending_enc    TEXT NULL,                     -- secret en cours d'activation
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE backup_codes (
    id         SERIAL PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,                          -- haché comme un mot de passe
    used_at    TIMESTAMPTZ NULL
);

-- Sessions côté serveur. On stocke le SHA-256 du jeton, pas le jeton :
-- une fuite de la base ne donne pas de session utilisable.
CREATE TABLE sessions (
    token_hash    TEXT PRIMARY KEY,
    user_id       INTEGER NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_user_id   INTEGER NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token    TEXT NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL
);

-- Tentatives de connexion échouées (limitation par compte et par IP).
-- L'e-mail est stocké haché : pas de donnée personnelle inutile.
CREATE TABLE login_failures (
    id          SERIAL PRIMARY KEY,
    email_hash  TEXT NOT NULL,
    ip          TEXT NOT NULL,
    at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON login_failures (at);

-- ---------- Contenu des utilisateurs ----------
CREATE TABLE reviews (
    id          SERIAL PRIMARY KEY,
    product_id  INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    author      TEXT    NOT NULL,
    content     TEXT    NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE orders (
    id           SERIAL PRIMARY KEY,
    user_id      INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    product_id   INTEGER NOT NULL REFERENCES products(id),
    quantity     INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 10),
    total_cents  INTEGER NOT NULL CHECK (total_cents >= 0),  -- calculé par le serveur
    address_enc  TEXT NULL,                                 -- adresse chiffrée AES-256-GCM
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- Données de démo ----------
INSERT INTO products (name, description, price_cents) VALUES
    ('Collier en cuir',      'Collier réglable, cuir véritable.',        1990),
    ('Laisse rétractable',   'Laisse de 5 m avec bouton de blocage.',    2490),
    ('Panier moelleux',      'Panier lavable en machine, taille M.',     3990),
    ('Os à mâcher',          'Lot de 3 os en nylon renforcé.',            890),
    ('Gamelle inox',         'Gamelle antidérapante, 750 ml.',           1290);

-- ---------- Compte applicatif au moindre privilège ----------
-- Pas SUPERUSER, pas CREATEDB, pas CREATEROLE : il ne peut ni créer
-- ni supprimer de table, et n'a que les droits listés ci-dessous.
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_user";

-- Produits : lecture seule, sauf la colonne image (upload admin). Les prix sont intouchables.
GRANT SELECT ON products TO :"app_user";
GRANT UPDATE (image) ON products TO :"app_user";

GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, backup_codes TO :"app_user";
GRANT SELECT, INSERT, DELETE ON login_failures, reviews TO :"app_user";
-- Avis : l'utilisateur peut corriger le TEXTE de son avis, rien d'autre
-- (pas l'auteur, pas le produit, pas la date).
GRANT UPDATE (content) ON reviews TO :"app_user";
GRANT SELECT, INSERT ON orders TO :"app_user";
-- Suppression de compte : on anonymise les commandes (obligation comptable), on ne les modifie pas autrement.
GRANT UPDATE (user_id, address_enc) ON orders TO :"app_user";

GRANT USAGE ON SEQUENCE users_id_seq, backup_codes_id_seq, login_failures_id_seq,
                        reviews_id_seq, orders_id_seq TO :"app_user";
SQL
