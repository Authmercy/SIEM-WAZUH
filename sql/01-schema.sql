-- 01-schema.sql : les deux bases, les roles, les droits.
-- Execute une seule fois, a la creation du conteneur.

CREATE DATABASE rh;

-- Les roles applicatifs. Trois profils, trois niveaux de risque.
CREATE ROLE "a.morel" LOGIN SUPERUSER PASSWORD 'Morel2026!';
CREATE ROLE app_portail LOGIN PASSWORD 'Portail2026!';
CREATE ROLE svc_backup LOGIN PASSWORD 'Backup2026!';

-- Base commerciale : le portail lit, et rien d'autre.
\c gestion
CREATE EXTENSION pgaudit;

CREATE TABLE clients (
  id int PRIMARY KEY,
  raison_sociale text NOT NULL,
  courriel text NOT NULL,
  ville text
);

CREATE TABLE produits (
  id int PRIMARY KEY,
  libelle text NOT NULL,
  prix numeric(10,2) NOT NULL
);

CREATE TABLE commandes (
  id int PRIMARY KEY,
  client_id int NOT NULL,
  date_commande date NOT NULL,
  montant numeric(10,2) NOT NULL
);

CREATE TABLE lignes_commande (
  id int PRIMARY KEY,
  commande_id int NOT NULL,
  produit_id int NOT NULL,
  quantite int NOT NULL
);

GRANT CONNECT ON DATABASE gestion TO app_portail, svc_backup;
GRANT USAGE ON SCHEMA public TO app_portail;
GRANT SELECT ON clients, produits, commandes, lignes_commande TO app_portail;
GRANT pg_read_all_data TO svc_backup;

-- Base paie : le portail n'y a aucun droit. C'est le point du TP.
\c rh
CREATE EXTENSION pgaudit;

CREATE TABLE effectif (
  id int PRIMARY KEY,
  nom text NOT NULL,
  service text NOT NULL
);

CREATE TABLE salaires (
  id int PRIMARY KEY,
  effectif_id int NOT NULL,
  montant_brut numeric(10,2) NOT NULL,
  mois date NOT NULL
);

CREATE TABLE absences (
  id int PRIMARY KEY,
  effectif_id int NOT NULL,
  debut date NOT NULL,
  motif text
);

GRANT CONNECT ON DATABASE rh TO svc_backup;
GRANT pg_read_all_data TO svc_backup;
