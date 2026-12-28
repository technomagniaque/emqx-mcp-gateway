"""Dépôt temporaire de documents signés par ``admin`` sur ``federation/v1/documents/<cn>``.

Utilisé uniquement tant que ``mqtt-agent-bus admin deposer`` n'est pas encore fusionné.
Chaque document déposé reste créé et signé par les vraies commandes ``admin``.
"""
from __future__ import annotations

import argparse
import json
import ssl
import threading
from pathlib import Path

import paho.mqtt.client as mqtt

VOL = Path("/volumes/admin/travail")


def deposer(zone: str, pieces: list[tuple[str, Path]]) -> None:
    suf = zone[-1]
    id_dir = VOL / "id" / f"controleur-{suf}"
    cn = f"controleur-{zone}"
    hote = f"ensemble-mosquitto-{suf}"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(id_dir / "organisation.crt"))
    ctx.load_cert_chain(certfile=str(id_dir / f"{cn}.crt"), keyfile=str(id_dir / f"{cn}.cle"))

    recu: dict[str, object] = {}
    ok = threading.Event()
    connecte = threading.Event()

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cn, protocol=mqtt.MQTTv5)
    client.tls_set_context(ctx)

    def on_connect(c, _u, _f, rc, _p):
        if rc.is_failure:
            recu["erreur"] = str(rc)
            ok.set()
            return
        c.subscribe(f"federation/v1/refus/{cn}", qos=1)
        connecte.set()

    def on_message(_c, _u, msg):
        recu["reponse"] = json.loads(msg.payload.decode("utf-8"))
        ok.set()

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(hote, 8883, keepalive=30)
    client.loop_start()
    try:
        if not connecte.wait(10):
            raise TimeoutError(f"connexion impossible à {hote}:8883")
        charge = json.dumps({
            "v": 1,
            "documents": [{"genre": g, "texte": p.read_text(encoding="utf-8")} for g, p in pieces],
        })
        client.publish(f"federation/v1/documents/{cn}", charge, qos=1).wait_for_publish(10)
        if not ok.wait(15):
            raise TimeoutError(f"aucune réponse de {zone} après dépôt")
        if "erreur" in recu:
            raise RuntimeError(f"refus MQTT ({zone}) : {recu['erreur']}")
        rep = recu["reponse"]["documents"]
        if rep.get("code") is not None:
            raise RuntimeError(f"dépôt refusé par {zone} : {rep}")
        for r in rep.get("resultats", []):
            if r.get("code") is not None:
                raise RuntimeError(f"document refusé par {zone} ({r['genre']}) : {r}")
    finally:
        client.disconnect()
        client.loop_stop()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("zone", choices=("zone-a", "zone-b"))
    p.add_argument("piece", nargs="+", help="format genre=chemin")
    args = p.parse_args()
    pieces = []
    for item in args.piece:
        genre, sep, chemin = item.partition("=")
        if not sep:
            raise ValueError(f"format attendu genre=chemin : {item!r}")
        pieces.append((genre, Path(chemin)))
    deposer(args.zone, pieces)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
