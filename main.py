import os
import psycopg
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI()


@app.get("/", response_class=HTMLResponse)
def accueil():
    return "<h1>🐶 Les Chiens – Boutique</h1><p>Bienvenue sur la boutique !</p>"


@app.get("/health")
def health():
    try:
        with psycopg.connect(
            host="db",
            dbname=os.environ["POSTGRES_DB"],
            user=os.environ["POSTGRES_USER"],
            password=os.environ["POSTGRES_PASSWORD"],
            connect_timeout=3,
        ) as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "database": "ok"}
    except Exception:
        return JSONResponse(status_code=503, content={"status": "error", "database": "injoignable"})
