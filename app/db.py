"""Accès à la base. TOUTES les requêtes passent par ici, et TOUTES sont paramétrées.

Règle : la donnée de l'utilisateur n'est JAMAIS collée dans le texte SQL
(pas de f-string, pas de +, pas de .format). On écrit %s dans la requête et on
passe les valeurs à part, dans un tuple. psycopg les envoie séparément au
serveur : Postgres les traite comme des valeurs, jamais comme du code.
"""
import os

import psycopg
from psycopg.rows import dict_row


def connect():
    # L'app se connecte avec le compte au moindre privilège (APP_DB_USER),
    # PAS avec POSTGRES_USER (le super-utilisateur qui a créé la base).
    return psycopg.connect(
        host=os.environ.get("DB_HOST", "db"),
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["APP_DB_USER"],
        password=os.environ["APP_DB_PASSWORD"],
        connect_timeout=3,
        row_factory=dict_row,
    )


def ping():
    with connect() as conn:
        conn.execute("SELECT 1")


def list_products():
    with connect() as conn:
        return conn.execute(
            "SELECT id, name, price_cents FROM products ORDER BY id"
        ).fetchall()


def search_products(term: str):
    # Le terme cherché est passé en paramètre (%s), puis entouré de % côté SQL.
    # Même si term vaut  ' OR '1'='1  il est cherché tel quel, comme du texte.
    with connect() as conn:
        return conn.execute(
            "SELECT id, name, price_cents FROM products "
            "WHERE name ILIKE '%%' || %s || '%%' ORDER BY id",
            (term,),
        ).fetchall()


def get_product(product_id: int):
    with connect() as conn:
        return conn.execute(
            "SELECT id, name, description, price_cents, image "
            "FROM products WHERE id = %s",
            (product_id,),
        ).fetchone()


def list_reviews(product_id: int):
    # On renvoie id et user_id : la page s'en sert pour n'afficher les boutons
    # « modifier / supprimer » QUE sur les avis de l'utilisateur connecté.
    with connect() as conn:
        return conn.execute(
            "SELECT id, user_id, author, content, created_at FROM reviews "
            "WHERE product_id = %s ORDER BY created_at DESC, id DESC",
            (product_id,),
        ).fetchall()


def add_review(product_id: int, user_id: int, author: str, content: str):
    with connect() as conn:
        conn.execute(
            "INSERT INTO reviews (product_id, user_id, author, content) VALUES (%s, %s, %s, %s)",
            (product_id, user_id, author, content),
        )


def get_review_for_owner(review_id: int, user_id: int):
    # Le contrôle de propriété est DANS la requête (AND user_id = %s) : l'avis
    # d'un autre n'est jamais renvoyé, donc jamais modifiable ni supprimable.
    with connect() as conn:
        return conn.execute(
            "SELECT id, product_id, content FROM reviews WHERE id = %s AND user_id = %s",
            (review_id, user_id),
        ).fetchone()


def update_review(review_id: int, user_id: int, content: str) -> bool:
    with connect() as conn:
        row = conn.execute(
            "UPDATE reviews SET content = %s WHERE id = %s AND user_id = %s RETURNING id",
            (content, review_id, user_id),
        ).fetchone()
    return row is not None


def delete_review(review_id: int, user_id: int) -> bool:
    with connect() as conn:
        row = conn.execute(
            "DELETE FROM reviews WHERE id = %s AND user_id = %s RETURNING id",
            (review_id, user_id),
        ).fetchone()
    return row is not None


def set_product_image(product_id: int, filename: str):
    with connect() as conn:
        conn.execute(
            "UPDATE products SET image = %s WHERE id = %s",
            (filename, product_id),
        )


def list_all_products_admin():
    with connect() as conn:
        return conn.execute(
            "SELECT id, name, price_cents, image FROM products ORDER BY id"
        ).fetchall()


# ---------- Commandes ----------
def create_order(user_id: int, product_id: int, quantity: int, address_enc: str):
    # Le prix vient de la BASE, jamais du formulaire : impossible d'acheter à 0,01 €.
    with connect() as conn:
        return conn.execute(
            "INSERT INTO orders (user_id, product_id, quantity, total_cents, address_enc) "
            "SELECT %s, p.id, %s, p.price_cents * %s, %s FROM products p WHERE p.id = %s "
            "RETURNING id",
            (user_id, quantity, quantity, address_enc, product_id),
        ).fetchone()


def list_orders(user_id: int):
    with connect() as conn:
        return conn.execute(
            "SELECT o.id, o.quantity, o.total_cents, o.created_at, p.name "
            "FROM orders o JOIN products p ON p.id = o.product_id "
            "WHERE o.user_id = %s ORDER BY o.id DESC",
            (user_id,),
        ).fetchall()


def get_order_for_owner(order_id: int, user_id: int):
    # Le contrôle de propriété est DANS la requête : « AND o.user_id = %s ».
    # La commande d'un autre n'est jamais lue, la route renvoie 404.
    with connect() as conn:
        return conn.execute(
            "SELECT o.id, o.quantity, o.total_cents, o.address_enc, o.created_at, p.name "
            "FROM orders o JOIN products p ON p.id = o.product_id "
            "WHERE o.id = %s AND o.user_id = %s",
            (order_id, user_id),
        ).fetchone()
