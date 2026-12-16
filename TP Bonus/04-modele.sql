
-- ============================================================
-- 04-modele.sql
-- TP SIEM - Modele de donnees Wazuh / PostgreSQL
-- Version adaptee aux alertes Wazuh et aux logs pgaudit
-- ============================================================

\set ON_ERROR_STOP on

-- ============================================================
-- BLOC 0 : TABLE BRUTE
-- ============================================================

CREATE TABLE IF NOT EXISTS alerts_raw (
    doc jsonb NOT NULL,
    cle text GENERATED ALWAYS AS (
        md5(
            COALESCE(doc->>'timestamp', '') || '|' ||
            COALESCE(doc->>'full_log', '')
        )
    ) STORED
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_raw_cle
ON alerts_raw(cle);


-- ============================================================
-- BLOC 1 : EXTRACTION ET TYPAGE DES EVENEMENTS
-- ============================================================

CREATE OR REPLACE FUNCTION pgaudit_champ(
    ligne text,
    position_champ integer
)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    resultat text[];
BEGIN
    resultat := regexp_match(
        ligne,
        'AUDIT: ([A-Za-z]+),([0-9]+),([0-9]+),([A-Za-z_]+),([A-Za-z ]+),([A-Za-z ]*),([^,]*),'
    );

    IF resultat IS NULL THEN
        RETURN NULL;
    END IF;

    RETURN resultat[position_champ];
END;
$$;


DROP MATERIALIZED VIEW IF EXISTS mv_synthese;
DROP VIEW IF EXISTS v_qualite;
DROP VIEW IF EXISTS v_evenement;


CREATE OR REPLACE VIEW v_evenement AS
SELECT
    a.cle,

    (a.doc->>'timestamp')::timestamptz AS ts_siem,

    CASE
        WHEN a.ligne ~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'
        THEN
            (
                split_part(a.ligne, ' ', 1) || ' ' ||
                split_part(a.ligne, ' ', 2)
            )::timestamp
            AT TIME ZONE
            CASE
                WHEN split_part(a.ligne, ' ', 3) = 'UTC'
                THEN 'UTC'
                ELSE 'Europe/Paris'
            END
    END AS ts_source,

    CASE
        WHEN a.ligne LIKE '%AUDIT:%'
        THEN (regexp_match(a.ligne, '\] ([^ @\[\]]+)@'))[1]
    END AS compte,

    CASE
        WHEN a.ligne LIKE '%AUDIT:%' THEN 'PGAUDIT'
        WHEN a.doc->'decoder'->>'name' = 'sca' THEN 'SCA'
        WHEN a.ligne IS NULL THEN 'SANS_FULL_LOG'
        ELSE 'AUTRE'
    END AS type_log,

    a.doc->'decoder'->>'name' AS decoder,

    CASE
        WHEN a.ligne LIKE '%AUDIT:%'
        THEN pgaudit_champ(a.ligne, 4)
    END AS classe,

    CASE
        WHEN a.ligne LIKE '%AUDIT:%'
        THEN pgaudit_champ(a.ligne, 5)
    END AS commande,

    CASE
        WHEN a.ligne LIKE '%AUDIT:%'
        THEN pgaudit_champ(a.ligne, 6)
    END AS type_objet,

    CASE
        WHEN a.ligne LIKE '%AUDIT:%'
        THEN NULLIF(pgaudit_champ(a.ligne, 7), '')
    END AS objet,

    a.doc->'rule'->>'id' AS rule_id,

    (a.doc->'rule'->>'level')::integer AS niveau,

    a.doc->'rule'->>'description' AS description,

    a.doc->'agent'->>'name' AS agent,

    COALESCE(
        a.doc->'data',
        a.doc->'syscheck',
        a.doc->'sca'
    ) AS details,

    a.ligne

FROM (
    SELECT
        cle,
        doc,
        doc->>'full_log' AS ligne
    FROM alerts_raw
) a;


-- ============================================================
-- BLOC 2 : DIMENSIONS
-- ============================================================

CREATE TABLE IF NOT EXISTS dim_compte (
    id_compte serial PRIMARY KEY,
    compte text UNIQUE NOT NULL,
    type_compte text
);

CREATE TABLE IF NOT EXISTS dim_objet (
    id_objet serial PRIMARY KEY,
    objet text UNIQUE NOT NULL,
    schema_objet text,
    sensible boolean DEFAULT false
);

CREATE TABLE IF NOT EXISTS dim_regle (
    id_regle serial PRIMARY KEY,
    rule_id text UNIQUE NOT NULL,
    niveau integer,
    description text
);


-- ============================================================
-- BLOC 3 : TABLE DE FAITS
-- ============================================================

CREATE TABLE IF NOT EXISTS fact_evenement (
    cle text PRIMARY KEY,
    ts_siem timestamptz,
    ts_source timestamptz,
    ecart_s integer,
    id_compte integer REFERENCES dim_compte(id_compte),
    id_objet integer REFERENCES dim_objet(id_objet),
    id_regle integer REFERENCES dim_regle(id_regle),
    classe text,
    commande text,
    agent text
);

-- Ajout des colonnes complementaires si la table existe deja.

ALTER TABLE fact_evenement
    ADD COLUMN IF NOT EXISTS type_log text,
    ADD COLUMN IF NOT EXISTS decoder text,
    ADD COLUMN IF NOT EXISTS type_objet text,
    ADD COLUMN IF NOT EXISTS details jsonb;


-- ============================================================
-- BLOC 4 : ALIMENTATION DES DIMENSIONS
-- ============================================================

INSERT INTO dim_compte (compte, type_compte)
SELECT DISTINCT
    v.compte,
    CASE
        WHEN v.compte = 'svc_backup' THEN 'technique'
        WHEN v.compte = 'a.morel' THEN 'administration'
        ELSE 'applicatif'
    END
FROM v_evenement v
WHERE v.compte IS NOT NULL
ON CONFLICT (compte) DO NOTHING;


INSERT INTO dim_objet (
    objet,
    schema_objet,
    sensible
)
SELECT DISTINCT
    v.objet,
    split_part(v.objet, '.', 1),
    CASE
        WHEN v.objet ILIKE '%salaires%' THEN true
        ELSE false
    END
FROM v_evenement v
WHERE v.objet IS NOT NULL
ON CONFLICT (objet) DO NOTHING;


INSERT INTO dim_regle (
    rule_id,
    niveau,
    description
)
SELECT DISTINCT
    v.rule_id,
    v.niveau,
    v.description
FROM v_evenement v
WHERE v.rule_id IS NOT NULL
ON CONFLICT (rule_id) DO NOTHING;


-- ============================================================
-- BLOC 5 : ALIMENTATION DE LA TABLE DE FAITS
-- ============================================================

-- Mise a jour des faits deja charges.

UPDATE fact_evenement f
SET
    ts_siem = v.ts_siem,
    ts_source = v.ts_source,
    ecart_s = EXTRACT(
        EPOCH FROM v.ts_siem - v.ts_source
    )::integer,
    id_compte = c.id_compte,
    id_objet = o.id_objet,
    id_regle = r.id_regle,
    classe = v.classe,
    commande = v.commande,
    agent = v.agent,
    type_log = v.type_log,
    decoder = v.decoder,
    type_objet = v.type_objet,
    details = v.details

FROM v_evenement v

LEFT JOIN dim_compte c
    ON c.compte = v.compte

LEFT JOIN dim_objet o
    ON o.objet = v.objet

LEFT JOIN dim_regle r
    ON r.rule_id = v.rule_id

WHERE f.cle = v.cle;


-- Insertion des nouveaux faits.

INSERT INTO fact_evenement (
    cle,
    ts_siem,
    ts_source,
    ecart_s,
    id_compte,
    id_objet,
    id_regle,
    classe,
    commande,
    agent,
    type_log,
    decoder,
    type_objet,
    details
)

SELECT
    v.cle,
    v.ts_siem,
    v.ts_source,
    EXTRACT(
        EPOCH FROM v.ts_siem - v.ts_source
    )::integer,
    c.id_compte,
    o.id_objet,
    r.id_regle,
    v.classe,
    v.commande,
    v.agent,
    v.type_log,
    v.decoder,
    v.type_objet,
    v.details

FROM v_evenement v

LEFT JOIN dim_compte c
    ON c.compte = v.compte

LEFT JOIN dim_objet o
    ON o.objet = v.objet

LEFT JOIN dim_regle r
    ON r.rule_id = v.rule_id

ON CONFLICT (cle) DO NOTHING;


-- ============================================================
-- BLOC 6 : VERITE TERRAIN ET SCENARIOS
-- ============================================================

CREATE TABLE IF NOT EXISTS verite_terrain (
    debut timestamptz NOT NULL,
    fin timestamptz NOT NULL,
    label text NOT NULL,
    note text
);

CREATE TABLE IF NOT EXISTS scenario (
    id_scenario serial PRIMARY KEY,
    nom text NOT NULL,
    rule_attendue text,
    debut timestamptz,
    fin timestamptz,
    description text
);


-- ============================================================
-- BLOC 7 : QUALITE DE LA COLLECTE
-- ============================================================

CREATE OR REPLACE VIEW v_qualite AS
SELECT
    COUNT(*) AS total_alertes,

    COUNT(*) FILTER (
        WHERE type_log = 'PGAUDIT'
    ) AS alertes_pgaudit,

    COUNT(*) FILTER (
        WHERE type_log = 'SCA'
    ) AS alertes_sca,

    COUNT(*) FILTER (
        WHERE type_log = 'AUTRE'
    ) AS alertes_autres,

    COUNT(*) FILTER (
        WHERE type_log = 'SANS_FULL_LOG'
    ) AS alertes_sans_full_log,

    COUNT(*) FILTER (
        WHERE type_log = 'PGAUDIT'
          AND classe IS NOT NULL
    ) AS exploitables,

    ROUND(
        100.0 * COUNT(*) FILTER (
            WHERE type_log = 'PGAUDIT'
              AND classe IS NOT NULL
        )
        / NULLIF(
            COUNT(*) FILTER (
                WHERE type_log = 'PGAUDIT'
            ),
            0
        ),
        2
    ) AS taux_extraction_pct,

    COUNT(*) FILTER (
        WHERE type_log = 'PGAUDIT'
          AND ts_source IS NULL
    ) AS pgaudit_sans_horodatage,

    ROUND(
        percentile_cont(0.5)
        WITHIN GROUP (
            ORDER BY ABS(ecart_s)
        ) FILTER (
            WHERE type_log = 'PGAUDIT'
              AND ecart_s IS NOT NULL
        )::numeric,
        0
    ) AS ecart_median_s,

    COUNT(*) FILTER (
        WHERE type_log = 'PGAUDIT'
          AND id_compte IS NULL
    ) AS pgaudit_sans_compte,

    COUNT(*) FILTER (
        WHERE type_log = 'PGAUDIT'
          AND id_objet IS NULL
    ) AS pgaudit_sans_objet

FROM fact_evenement;


-- ============================================================
-- BLOC 8 : SYNTHESE DE LA DETECTION
-- ============================================================

DROP MATERIALIZED VIEW IF EXISTS mv_synthese;

CREATE MATERIALIZED VIEW mv_synthese AS

WITH mesures AS (
    SELECT
        r.rule_id,
        r.niveau,
        f.ts_siem,

        EXISTS (
            SELECT 1
            FROM verite_terrain t
            WHERE f.ts_siem BETWEEN t.debut AND t.fin
              AND t.label = 'incident'
        ) AS vrai_positif,

        EXISTS (
            SELECT 1
            FROM verite_terrain t
            WHERE f.ts_siem BETWEEN t.debut AND t.fin
        ) AS evalue

    FROM fact_evenement f

    JOIN dim_regle r
        ON r.id_regle = f.id_regle

    WHERE r.niveau > 0
),

jours_observes AS (
    SELECT
        COUNT(DISTINCT ts_siem::date) AS jours
    FROM fact_evenement
)

SELECT
    m.rule_id,
    m.niveau,

    COUNT(*) AS alertes,

    COUNT(*) FILTER (
        WHERE m.evalue AND m.vrai_positif
    ) AS vrais_positifs,

    COUNT(*) FILTER (
        WHERE m.evalue AND NOT m.vrai_positif
    ) AS faux_positifs,

    ROUND(
        100.0 * COUNT(*) FILTER (
            WHERE m.evalue AND m.vrai_positif
        )
        / NULLIF(
            COUNT(*) FILTER (WHERE m.evalue),
            0
        ),
        1
    ) AS precision_pct,

    ROUND(
        COUNT(*) FILTER (
            WHERE m.evalue AND NOT m.vrai_positif
        )::numeric
        / NULLIF(j.jours, 0),
        2
    ) AS bruit_par_jour,

    NOW() AS calcule_le

FROM mesures m
CROSS JOIN jours_observes j

GROUP BY
    m.rule_id,
    m.niveau,
    j.jours;


-- ============================================================
-- BLOC 9 : ASSERTIONS QUALITE
-- ============================================================

\echo '=== 1. CONTROLES GENERAUX'

SELECT
    (SELECT COUNT(*) FROM alerts_raw) AS lignes_brutes,
    (SELECT COUNT(*) FROM fact_evenement) AS faits,
    (SELECT COUNT(*) FROM dim_compte) AS comptes,
    (SELECT COUNT(*) FROM dim_objet) AS objets,
    (SELECT COUNT(*) FROM dim_regle) AS regles;


\echo '=== 2. REPARTITION DES EVENEMENTS'

SELECT
    type_log,
    COUNT(*) AS nombre
FROM fact_evenement
GROUP BY type_log
ORDER BY nombre DESC;


\echo '=== 3. QUALITE DE LA COLLECTE'

SELECT *
FROM v_qualite;


\echo '=== 4. ASSERTIONS'

SELECT
    'extraction pgaudit insuffisante' AS anomalie,
    taux_extraction_pct AS valeur
FROM v_qualite
WHERE taux_extraction_pct < 98

UNION ALL

SELECT
    'pgaudit sans horodatage',
    pgaudit_sans_horodatage
FROM v_qualite
WHERE pgaudit_sans_horodatage > 0

UNION ALL

SELECT
    'pgaudit sans compte',
    pgaudit_sans_compte
FROM v_qualite
WHERE pgaudit_sans_compte > 0

UNION ALL

SELECT
    'verite terrain vide',
    0
WHERE NOT EXISTS (
    SELECT 1 FROM verite_terrain
);


\echo '=== 5. SYNTHESE PAR REGLE'

SELECT *
FROM mv_synthese
ORDER BY alertes DESC;


\echo '=== 6. EVENEMENTS PGAUDIT EXTRAITS'

SELECT
    ts_siem,
    compte,
    classe,
    commande,
    type_objet,
    objet,
    rule_id,
    niveau
FROM fact_evenement
WHERE type_log = 'PGAUDIT'
ORDER BY ts_siem;


\echo '=== 7. LIGNE DE BASE QUOTIDIENNE'

WITH par_jour AS (
    SELECT
        date_trunc('day', ts_siem) AS jour,
        COUNT(*) AS n
    FROM fact_evenement
    WHERE classe = 'READ'
    GROUP BY 1
)

SELECT
    jour,
    n,

    ROUND(
        AVG(n) OVER (
            ORDER BY jour
            ROWS BETWEEN 7 PRECEDING AND 1 PRECEDING
        ),
        1
    ) AS moyenne_sans_jour_j,

    ROUND(
        AVG(n) OVER (
            ORDER BY jour
            ROWS BETWEEN 7 PRECEDING AND CURRENT ROW
        ),
        1
    ) AS moyenne_avec_jour_j,

    ROUND(
        n::numeric /
        NULLIF(
            AVG(n) OVER (
                ORDER BY jour
                ROWS BETWEEN 7 PRECEDING AND 1 PRECEDING
            ),
            0
        ),
        2
    ) AS facteur

FROM par_jour
ORDER BY jour;


\echo '=== FIN DU SCRIPT'
