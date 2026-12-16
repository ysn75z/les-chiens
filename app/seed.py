"""Crée les deux comptes de test documentés dans le README (utilisateur et admin).

    docker compose exec app python -m app.seed

Les mots de passe viennent de TEST_USER_PASSWORD et TEST_ADMIN_PASSWORD (fichier .env).
Ne JAMAIS lancer ce script sur une vraie production.
"""
import os
import sys

from app import auth, config

ACCOUNTS = [
    ("client@chiens.test", "Client", "TEST_USER_PASSWORD", "user"),
    ("admin@chiens.test", "Admin", "TEST_ADMIN_PASSWORD", "admin"),
]

if __name__ == "__main__":
    for email, name, env_var, role in ACCOUNTS:
        password = os.environ.get(env_var, "")
        if len(password) < config.PASSWORD_MIN_LENGTH:
            sys.exit(f"{env_var} manquant ou trop court ({config.PASSWORD_MIN_LENGTH} caractères minimum)")
        created = auth.create_user(email, name, password, role)
        print(f"{email} ({role}) : {'créé' if created else 'existe déjà'}")
