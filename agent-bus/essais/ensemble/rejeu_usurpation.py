"""Scénarios 7 (rejeu manuel) et 8 (usurpation d'identité et de zone)."""
from __future__ import annotations

import argparse
import json
import ssl
import threading
import uuid
from datetime import timedelta
from pathlib import Path

import paho.mqtt.client as mqtt

from mqtt_agent_bus.federation import enveloppe as env
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.certificats import Signataire
from mqtt_agent_bus.federation.reseau import maintenant_utc

ADM = Path("/volumes/admin/travail")


def _charger_agent(nom_dossier: str, cn: str) -> tuple[ssl.SSLContext, Signataire]:
    d = ADM / "id" / nom_dossier
    cert = (d / f"{cn}.crt").read_text(encoding="utf-8")
    cle = (d / f"{cn}.cle").read_text(encoding="utf-8")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(d / "organisation.crt"))
    ctx.load_cert_chain(certfile=str(d / f"{cn}.crt"), keyfile=str(d / f"{cn}.cle"))
    return ctx, Signataire(cert, cle)


def _publier_et_attendre_refus(ctx: ssl.SSLContext, cn: str, sujet: str, charge: str, *, attendre_refus: bool) -> dict | None:
    connecte = threading.Event()
    reponses: list[dict] = []
    recu_refus = threading.Event()
    pub_rc: list[int] = []

    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cn, protocol=mqtt.MQTTv5)
    c.tls_set_context(ctx)

    def on_connect(cli, _u, _f, rc, _p):
        if not rc.is_failure:
            cli.subscribe(f"federation/v1/refus/{cn}", qos=1)
            connecte.set()

    def on_message(_cli, _u, msg):
        obj = json.loads(msg.payload.decode("utf-8"))
        reponses.append(obj)
        if "code" in obj:
            recu_refus.set()

    def on_publish(_cli, _u, _mid, reason_code, _p):
        pub_rc.append(int(reason_code.value))

    c.on_connect = on_connect
    c.on_message = on_message
    c.on_publish = on_publish
    c.connect("ensemble-mosquitto-a", 8883, keepalive=30)
    c.loop_start()
    try:
        if not connecte.wait(10):
            raise TimeoutError("connexion MQTT impossible pour agent-rejeu-a")
        info = c.publish(sujet, charge, qos=1)
        info.wait_for_publish(10)
        if attendre_refus:
            if not recu_refus.wait(10):
                return {"pub_rc": pub_rc, "reponses": reponses}
            for r in reponses:
                if "code" in r:
                    return r
        return {"pub_rc": pub_rc, "reponses": reponses}
    finally:
        c.disconnect()
        c.loop_stop()


def faire_enveloppe_valide(ident: str, texte: str) -> str:
    _, sig = _charger_agent("agent-rejeu-a", "agent-rejeu-a")
    t = maintenant_utc()
    return env.creer(sig, {
        "id": ident,
        "zone_origine": "zone-a",
        "organisation": "organisation-a",
        "zone_destination": "zone-b",
        "nature": "donnee",
        "sujet": "questions/materiel",
        "de": "agent@rejeu-a",
        "vers": "claude@serveur-b/principal",
        "texte": texte,
        "fil": None,
        "reponse_a": None,
        "donnees": None,
        "emis": l.ecrire_date(t),
        "expire": l.ecrire_date(t + timedelta(minutes=5)),
    })


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="action", required=True)
    e = sub.add_parser("emettre")
    e.add_argument("--texte", required=True)
    e.add_argument("--sauver", type=Path, required=True)
    r = sub.add_parser("rejouer")
    r.add_argument("--fichier", type=Path, required=True)
    sub.add_parser("usurper-membre")
    sub.add_parser("usurper-acl")
    sub.add_parser("usurper-zone")
    args = p.parse_args()

    ctx, sig = _charger_agent("agent-rejeu-a", "agent-rejeu-a")

    if args.action == "emettre":
        brut = faire_enveloppe_valide(uuid.uuid4().hex, args.texte)
        args.sauver.write_text(brut, encoding="utf-8")
        res = _publier_et_attendre_refus(ctx, "agent-rejeu-a", "federation/v1/depot/agent-rejeu-a", brut, attendre_refus=False)
        print(json.dumps({"emis": True, "detail": res}))
        return 0

    if args.action == "rejouer":
        brut = args.fichier.read_text(encoding="utf-8")
        res = _publier_et_attendre_refus(ctx, "agent-rejeu-a", "federation/v1/depot/agent-rejeu-a", brut, attendre_refus=False)
        print(json.dumps({"rejoue": True, "detail": res}))
        return 0

    if args.action == "usurper-membre":
        t = maintenant_utc()
        brut = env.creer(sig, {
            "id": uuid.uuid4().hex,
            "zone_origine": "zone-a",
            "organisation": "organisation-a",
            "zone_destination": "zone-b",
            "nature": "donnee",
            "sujet": "questions/materiel",
            "de": "claude@serveur-a/principal",
            "vers": "claude@serveur-b/principal",
            "texte": "e3-s8-usurp-membre",
            "fil": None,
            "reponse_a": None,
            "donnees": None,
            "emis": l.ecrire_date(t),
            "expire": l.ecrire_date(t + timedelta(minutes=5)),
        })
        res = _publier_et_attendre_refus(ctx, "agent-rejeu-a", "federation/v1/depot/agent-rejeu-a", brut, attendre_refus=True)
        print(json.dumps(res))
        return 0

    if args.action == "usurper-acl":
        brut = faire_enveloppe_valide(uuid.uuid4().hex, "e3-s8-usurp-acl")
        res = _publier_et_attendre_refus(ctx, "agent-rejeu-a", "federation/v1/depot/agent-serveur-a", brut, attendre_refus=False)
        print(json.dumps(res))
        return 0

    if args.action == "usurper-zone":
        t = maintenant_utc()
        brut = env.creer(sig, {
            "id": uuid.uuid4().hex,
            "zone_origine": "zone-b",
            "organisation": "organisation-b",
            "zone_destination": "zone-a",
            "nature": "donnee",
            "sujet": "questions/materiel",
            "de": "claude@serveur-b/principal",
            "vers": "claude@serveur-a/principal",
            "texte": "e3-s8-usurp-zone",
            "fil": None,
            "reponse_a": None,
            "donnees": None,
            "emis": l.ecrire_date(t),
            "expire": l.ecrire_date(t + timedelta(minutes=5)),
        })
        res = _publier_et_attendre_refus(ctx, "agent-rejeu-a", "federation/v1/depot/agent-rejeu-a", brut, attendre_refus=True)
        print(json.dumps(res))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
