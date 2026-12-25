"""Montage pour essayer les modèles ``deploy/systemd`` dans un conteneur Debian 13 où systemd tourne. À lancer sous le compte ``mqtt-agent-bus``.

Trois serveurs Mosquitto et le connecteur de l'autre zone tournent ici ; la passerelle et le connecteur de zone-a sont lancés par systemd. Écrit
``pret``, puis à chaque ligne lue sur l'entrée envoie un message et écrit ``recu`` ou ``perdu``."""
import json
import sys
import time
from pathlib import Path

from test_lancement import Programmes
from test_reseau import REGLE, Hub, attendre, envoyer

ETC, BASE = Path("/etc/mqtt-agent-bus"), "/var/lib/mqtt-agent-bus"

if __name__ == "__main__":
    r = Programmes(ETC)
    try:
        r.droits("a", "b", sortie=[REGLE], entree=[REGLE])
        r.droits("b", "a", sortie=[REGLE], entree=[REGLE])
        r.fichier_passerelle(base=f"{BASE}/passerelle.db")
        (ETC / r.fichier_connecteur("a", base=f"{BASE}/connecteur.db")).rename(ETC / "connecteur.json")
        r.lancer("connecteur", r.fichier_connecteur("b"))
        r.recepteur = Hub(r, "b")
        r.fils.append(r.recepteur)
        r.emetteur = r.agent("a", "agent-serveur-a", "federation/v1/refus/agent-serveur-a")
        assert attendre(lambda: r.emetteur.raisons, 10)
        print("pret", flush=True)
        for _ in sys.stdin:
            fin, vu = time.monotonic() + 90, False
            while not vu and time.monotonic() < fin:
                ident = f"message-{time.monotonic_ns()}"
                envoyer(r, ident, texte=ident)
                vu = attendre(lambda: ident in json.dumps(r.recepteur.recus, default=str), 5)
            print("recu" if vu else "perdu", flush=True)
    finally:
        r.fermer()
