FROM postgres:16

# L'extension d'audit doit etre presente dans l'image : le conteneur ne
# l'installera pas lui-meme au demarrage.
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-16-pgaudit \
 && rm -rf /var/lib/apt/lists/*

# Le volume de journaux doit appartenir a postgres, sinon le collecteur
# de logs ne peut pas y ecrire et l'agent ne trouve aucun fichier.
RUN mkdir -p /var/log/postgresql \
 && chown postgres:postgres /var/log/postgresql \
 && chmod 755 /var/log/postgresql
