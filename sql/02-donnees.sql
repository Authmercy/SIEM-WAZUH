-- 02-donnees.sql : jeu synthetique, volumes realistes, aucune donnee reelle.
-- 60 000 commandes, 200 000 lignes, 800 salaries.

\c gestion

INSERT INTO clients (id, raison_sociale, courriel, ville)
SELECT g,
       'Client ' || g,
       'contact' || g || '@exemple.test',
       (ARRAY['Lyon','Nantes','Lille','Bordeaux','Toulouse'])[1 + (g % 5)]
FROM generate_series(1, 4000) g;

INSERT INTO produits (id, libelle, prix)
SELECT g, 'Produit ' || g, (10 + (g % 490))::numeric(10,2)
FROM generate_series(1, 500) g;

INSERT INTO commandes (id, client_id, date_commande, montant)
SELECT g,
       1 + (g % 4000),
       DATE '2024-01-01' + ((g % 700)::text || ' days')::interval,
       (50 + (g % 950))::numeric(10,2)
FROM generate_series(1, 60000) g;

INSERT INTO lignes_commande (id, commande_id, produit_id, quantite)
SELECT g,
       1 + (g % 60000),
       1 + (g % 500),
       1 + (g % 4)
FROM generate_series(1, 200000) g;

\c rh

INSERT INTO effectif (id, nom, service)
SELECT g, 'Salarie ' || g, (ARRAY['Commercial','Production','Support','Direction'])[1 + (g % 4)]
FROM generate_series(1, 800) g;

INSERT INTO salaires (id, effectif_id, montant_brut, mois)
SELECT g, 1 + (g % 800), (2200 + (g % 1800))::numeric(10,2), DATE '2026-11-01'
FROM generate_series(1, 800) g;

INSERT INTO absences (id, effectif_id, debut, motif)
SELECT g, 1 + (g % 800), DATE '2026-01-01' + (g % 300), 'Motif ' || (g % 6)
FROM generate_series(1, 1200) g;

-- Verification rapide, visible dans les logs du conteneur au premier demarrage.
\c gestion
SELECT 'commandes' AS table_, count(*) FROM commandes
UNION ALL SELECT 'lignes_commande', count(*) FROM lignes_commande
UNION ALL SELECT 'clients', count(*) FROM clients;
