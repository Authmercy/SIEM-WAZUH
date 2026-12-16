#!/bin/bash
# A placer dans le dossier du labo (celui du docker-compose.yml), avec figure1.py.
# Usage : bash lancer_figure1.sh
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --quiet matplotlib
docker compose cp wazuh.manager:/var/ossec/logs/alerts/alerts.json ./alerts.json
python figure1.py alerts.json
