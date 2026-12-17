# Image de la base : le script d'initialisation est intégré à l'image.
# Monté depuis le dossier du projet (bind mount), Postgres le voit toujours
# comme exécutable sur Docker Desktop Mac et échoue à le lancer ; copié dans
# l'image, il est sur le disque du conteneur où tout fonctionne.
FROM postgres:16
COPY init.sh /docker-entrypoint-initdb.d/init.sh
