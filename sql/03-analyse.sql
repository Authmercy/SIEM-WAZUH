-- 03-analyse.sql : analyse des alertes en SQL.
-- Le SIEM ecrit un fichier JSON, une alerte par ligne. On le charge dans
-- une table jsonb : c'est du semi-structure, et c'est le travail du data analyst.

\c postgres
CREATE DATABASE siem;

\c siem

CREATE TABLE alerts_raw (
  doc jsonb NOT NULL
);

-- Chargement. Le volume "alerts" du manager est monte en lecture seule
-- dans ce conteneur sous /siem.
-- COPY alerts_raw FROM '/siem/alerts.json';

-- Vue de lecture : on aplatit les champs utiles une seule fois.
CREATE VIEW alertes AS
SELECT
  (doc->>'timestamp')::timestamptz              AS ts,
  doc->'agent'->>'name'                          AS agent,
  doc->'rule'->>'id'                             AS rule_id,
  (doc->'rule'->>'level')::int                   AS niveau,
  doc->'rule'->>'description'                    AS description,
  doc->'data'->>'audit_class'                    AS classe,
  doc->'data'->>'audit_command'                  AS commande,
  doc->'data'->>'object_name'                    AS objet,
  doc->>'full_log'                               AS ligne_brute
FROM alerts_raw;

-- Les trois chiffres du TP, en SQL.
-- 1. Repartition par classe et par niveau : la sante de la detection.
SELECT classe, niveau, count(*) AS evenements
FROM alertes
GROUP BY classe, niveau
ORDER BY evenements DESC;

-- 2. Ecart a la moyenne, par jour : la ligne de base.
WITH par_jour AS (
  SELECT date_trunc('day', ts) AS jour, count(*) AS n
  FROM alertes
  WHERE classe = 'READ'
  GROUP BY 1
),
base AS (
  SELECT avg(n) AS moyenne, stddev_samp(n) AS ecart_type FROM par_jour
)
SELECT j.jour, j.n, round(b.moyenne, 1) AS moyenne,
       round(j.n / nullif(b.moyenne, 0), 2) AS facteur
FROM par_jour j CROSS JOIN base b
ORDER BY j.jour;

-- 3. Taux de decodage : part des evenements dont les champs sont extraits.
SELECT
  count(*) FILTER (WHERE classe IS NOT NULL) AS decodees,
  count(*) AS totales,
  round(100.0 * count(*) FILTER (WHERE classe IS NOT NULL) / nullif(count(*), 0), 2) AS taux_pct
FROM alertes;
