"""Rotation de la clé de chiffrement : re-chiffre toutes les valeurs avec la clé courante.

Plan de rotation :
  1. générer une nouvelle clé :  python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
  2. l'ajouter dans .env :       DATA_KEYS=v1:<ancienne>,v2:<nouvelle>   et   DATA_KEY_CURRENT=v2
  3. redémarrer l'app (les nouvelles valeurs sont chiffrées en v2, les anciennes se lisent encore en v1)
  4. lancer :                    docker compose exec app python -m app.rotate_keys
  5. retirer v1 de DATA_KEYS et redémarrer.
Ce script tourne avec un compte qui a le droit UPDATE sur address_enc (le compte applicatif l'a).
"""
from app import crypto, db

if __name__ == "__main__":
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, address_enc FROM orders WHERE address_enc IS NOT NULL"
        ).fetchall()
        n = 0
        for row in rows:
            if crypto.needs_rotation(row["address_enc"]):
                conn.execute(
                    "UPDATE orders SET address_enc = %s WHERE id = %s",
                    (crypto.encrypt(crypto.decrypt(row["address_enc"])), row["id"]),
                )
                n += 1
        users = conn.execute(
            "SELECT id, totp_secret_enc FROM users WHERE totp_secret_enc IS NOT NULL"
        ).fetchall()
        for u in users:
            if crypto.needs_rotation(u["totp_secret_enc"]):
                conn.execute(
                    "UPDATE users SET totp_secret_enc = %s WHERE id = %s",
                    (crypto.encrypt(crypto.decrypt(u["totp_secret_enc"])), u["id"]),
                )
                n += 1
    print(f"{n} valeur(s) re-chiffrée(s) avec la clé courante.")
