# Laboratoire TP SIEM - tout en conteneurs

Trois services, un seul hôte Docker. Aucune machine virtuelle, aucun hyperviseur.

| Service | Image | Rôle |
|---|---|---|
| `db` | construction locale (`postgres:16` + pgaudit) | produit les traces d'audit |
| `wazuh.manager` | `wazuh/wazuh-manager:4.14.11` | décode, applique les règles, écrit `alerts.json` |
| `agent` | `wazuh/wazuh-agent:4.14.11` | lit le journal de la base par volume partagé |

## Démarrage

```bash
cd tp-lab
docker compose up -d --build
docker compose ps
```

Le premier démarrage construit l'image de la base et charge le jeu de données :
comptez trois à cinq minutes. Vérifier ensuite :

```bash
docker compose logs db | tail -20
docker compose exec wazuh.manager /var/ossec/bin/wazuh-control status
```

## Où sont les fichiers

| Quoi | Où |
|---|---|
| Journal PostgreSQL | volume `pglogs`, chemin `/var/log/postgresql/postgresql.log` |
| Alertes SIEM | volume `alerts`, chemin `/var/ossec/logs/alerts/alerts.json` |
| Décodeurs | `wazuh/decoders/local_decoder.xml` |
| Règles | `wazuh/rules/local_rules.xml` |
| SQL d'initialisation | `sql/` (joué une seule fois, à la création du volume) |

## Tester le décodeur

```bash
docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
```

Coller une ligne du journal. La phase 2 doit afficher le nom du décodeur et les
champs `audit_class`, `audit_command`, `object_name`.

## Repartir de zéro

```bash
docker compose down -v
```

`-v` supprime les volumes, donc les données et les journaux. Sans `-v`, le jeu de
données n'est pas rechargé au démarrage suivant.
