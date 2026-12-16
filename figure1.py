"""Figure 1 : alertes pgaudit par heure (UTC). Usage : python3 figure1.py alerts.json"""
import json, sys, collections, datetime as dt
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

heures = collections.Counter()
for ligne in open(sys.argv[1], encoding="utf-8"):
    if not ligne.strip():
        continue
    a = json.loads(ligne)
    if "AUDIT:" not in a.get("full_log", ""):
        continue
    t = dt.datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(dt.timezone.utc)
    heures[t.replace(minute=0, second=0, microsecond=0)] += 1

if not heures:
    sys.exit("Aucune alerte AUDIT: dans ce fichier.")
debut, fin = min(heures), max(heures)
x = [debut + dt.timedelta(hours=i) for i in range(int((fin - debut).total_seconds() // 3600) + 1)]
plt.figure(figsize=(10, 3.2))
barres = plt.bar([h.strftime("%d/%m %Hh") for h in x], [heures[h] for h in x], color="#1f4e79")
plt.bar_label(barres)
plt.xlabel("Heure (UTC)"); plt.ylabel("Nombre d'alertes")
plt.title(f"Alertes pgaudit par heure, {debut:%d/%m/%Y} au {fin:%d/%m/%Y} (UTC)")
plt.xticks(rotation=45, ha="right"); plt.tight_layout()
plt.savefig("figure1.png", dpi=200)
print("figure1.png cree")
