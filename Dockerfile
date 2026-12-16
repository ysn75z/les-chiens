FROM python:3.12-slim
WORKDIR /srv

# Dépendances verrouillées : versions exactes ET empreintes vérifiées (--require-hashes).
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

COPY app ./app
COPY tests ./tests
COPY pytest.ini .

# L'app ne tourne pas en root. Les uploads vont dans /data/uploads,
# en dehors du code et du dossier public (app/static).
RUN useradd --create-home appuser \
    && mkdir -p /data/uploads \
    && chown appuser /data/uploads
USER appuser

# Pas de --reload ni de mode debug. --proxy-headers : l'IP réelle vient de Caddy
# (utile pour limiter les tentatives par IP). L'app n'est joignable QUE par Caddy.
# --no-server-header : on n'annonce pas le nom ni la version du serveur.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
