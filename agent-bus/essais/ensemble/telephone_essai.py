"""Client téléphone simulé : inscription HTTPS (attestation d'essai) et session MQTT mTLS."""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mqtt_agent_bus.federation import confiance_appareil as ca
from mqtt_agent_bus.federation import enveloppe as env
from mqtt_agent_bus.federation import invitation as inv
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.certificats import Signataire
from mqtt_agent_bus.inscription import attestation as aa

ADM = Path("/volumes/admin/travail")
APP_TEST = "org.exemple.agentbus"
APP_EMPREINTE = "5a" * 32


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _tlv(etiquette: bytes, valeur: bytes) -> bytes:
    n = len(valeur)
    if n < 0x80:
        return etiquette + bytes([n]) + valeur
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return etiquette + bytes([0x80 | len(b)]) + b + valeur


def _entier(v: int) -> bytes:
    return _tlv(b"\x02", v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _enum(v: int) -> bytes:
    return _tlv(b"\x0a", bytes([v]))


def _octets(v: bytes) -> bytes:
    return _tlv(b"\x04", v)


def _booleen(v: bool) -> bytes:
    return _tlv(b"\x01", b"\xff" if v else b"\x00")


def _suite(*xs: bytes) -> bytes:
    return _tlv(b"\x30", b"".join(xs))


def _ensemble(*xs: bytes) -> bytes:
    return _tlv(b"\x31", b"".join(sorted(xs)))


def _explicite(n: int, contenu: bytes) -> bytes:
    if n < 31:
        return _tlv(bytes([0xA0 | n]), contenu)
    parts = [n & 0x7F]
    while n := n >> 7:
        parts.insert(0, (n & 0x7F) | 0x80)
    return _tlv(bytes([0xBF, *parts]), contenu)


def _description_attestation(role: str, defi: bytes) -> bytes:
    nul = _tlv(b"\x05", b"")
    ident = _suite(
        _ensemble(_suite(_octets(APP_TEST.encode("ascii")), _entier(1))),
        _ensemble(_octets(bytes.fromhex(APP_EMPREINTE))),
    )
    rot = _suite(_octets(b"\x00" * 32), _booleen(True), _enum(0), _octets(b"\x00" * 32))
    materiel = {
        aa.TAG_PURPOSE: _ensemble(_entier(2)),
        aa.TAG_ALGORITHM: _entier(3),
        aa.TAG_KEY_SIZE: _entier(256),
        aa.TAG_DIGEST: _ensemble(_entier(4)) if role == "ordres" else _ensemble(_entier(0), _entier(4)),
        aa.TAG_EC_CURVE: _entier(1),
        aa.TAG_ORIGIN: _entier(0),
        aa.TAG_ROOT_OF_TRUST: rot,
        **({aa.TAG_USER_AUTH_TYPE: _entier(2)} if role == "ordres" else {aa.TAG_NO_AUTH_REQUIRED: nul}),
    }
    champs = [_explicite(t, v) for t, v in sorted(materiel.items())]
    logiciel = [_explicite(aa.TAG_APPLICATION, _octets(ident))]
    return _suite(
        _entier(400), _enum(aa.STRONGBOX), _entier(400), _enum(aa.STRONGBOX),
        _octets(defi), _octets(b""), _suite(*logiciel), _suite(*champs),
    )


def _cert_x509(sujet: str, cle_pub, emetteur: str, cle_emet, *,
               ext: bytes | None = None, ac: bool | None = None, signe: bool | None = None) -> x509.Certificate:
    maintenant = datetime.now(timezone.utc)
    def nom(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (
        x509.CertificateBuilder()
        .subject_name(nom(sujet))
        .issuer_name(nom(emetteur))
        .public_key(cle_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - timedelta(days=5))
        .not_valid_after(maintenant + timedelta(days=30))
    )
    if ext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(aa.OID_ATTESTATION, ext), critical=False)
    if ac is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ac, path_length=None), critical=True)
    if signe is not None:
        b = b.add_extension(x509.KeyUsage(not signe, False, False, False, False, signe, False, False, False), critical=True)
    return b.sign(cle_emet, hashes.SHA256())


def _chaine_attestation(role: str, cle_role: ec.EllipticCurvePrivateKey, defi: bytes) -> str:
    racine = x509.load_pem_x509_certificate((ADM / "attestation-essai" / "racine.crt").read_bytes())
    cle_racine = serialization.load_pem_private_key((ADM / "attestation-essai" / "racine.cle").read_bytes(), password=None)
    cle_inter = ec.generate_private_key(ec.SECP256R1())
    cle_puce = ec.generate_private_key(ec.SECP256R1())
    c_inter = _cert_x509("inter", cle_inter.public_key(), "racine-attestation-essai", cle_racine, ac=True, signe=True)
    c_puce = _cert_x509("puce", cle_puce.public_key(), "inter", cle_inter, ac=True, signe=True)
    c_feuille = _cert_x509("Android Keystore Key", cle_role.public_key(), "puce", cle_puce, ext=_description_attestation(role, defi))
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in (c_feuille, c_puce, c_inter, racine))


def _post_https(hote: str, port: int, chemin: str, corps_obj: dict[str, Any], ca_pem: str) -> tuple[int, dict[str, Any]]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.load_verify_locations(cadata=ca_pem)
    conn = http.client.HTTPSConnection(hote, port, context=ctx, timeout=15)
    try:
        corps = l.ecrire_json(corps_obj)
        conn.request("POST", chemin, body=corps.encode("utf-8"), headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        brut = resp.read().decode("utf-8")
        return resp.status, json.loads(brut)
    finally:
        conn.close()


def _extraire_code(texte_invite: str) -> str:
    m = re.search(r"code\s*:\s*([A-Za-z0-9-]+)", texte_invite)
    if not m:
        raise ValueError(f"code introuvable dans :\n{texte_invite}")
    return m.group(1)


def _inscrire(args: argparse.Namespace) -> int:
    code_texte = _extraire_code(Path(args.invite).read_text(encoding="utf-8")) if args.invite else args.code
    code = inv.normaliser_code(code_texte)
    public, cle_code = inv.deriver_cle(code)
    cle_temoin = inv.deriver_temoin(code)

    from mqtt_agent_bus.federation import vues
    conf = vues.confiance_du_dossier(Path(args.dossier_zone), datetime.now(timezone.utc))
    ca_pem = conf.pem_des_appareils(args.organisation)

    nonce = os.urandom(32)
    st, rep_ouv = _post_https(args.hote, args.port, "/v1/invitation/ouvrir",
                              {"v": 2, "id": public, "nonce": _b64(nonce)}, ca_pem)
    if st != 200:
        raise RuntimeError(f"ouvrir refusé ({st}) : {rep_ouv}")
    assert inv.preuve_serveur(cle_code, rep_ouv["corps"]) == base64.b64decode(rep_ouv["preuve"])
    ouv = json.loads(rep_ouv["corps"])
    assert ouv["nonce"] == _b64(nonce)
    ca.verifier_ouverture(rep_ouv["corps"], cle_temoin)

    defi = base64.b64decode(ouv["defi"])
    cle_tls = ec.generate_private_key(ec.SECP256R1())
    cle_ordres = ec.generate_private_key(ec.SECP256R1())
    csr_pem = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "telephone-essai")]))
        .sign(cle_tls, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )
    corps = l.ecrire_json({
        "id": ouv["id"],
        "defi": ouv["defi"],
        "appareil": {"nom": "Téléphone d'essai"},
        "cles": [
            {"role": "tls", "csr_pem": csr_pem,
             "attestation": {"genre": "android", "donnees": _chaine_attestation("tls", cle_tls, defi)}},
            {"role": "ordres",
             "attestation": {"genre": "android", "donnees": _chaine_attestation("ordres", cle_ordres, defi)}},
        ],
    })
    st, rep_insc = _post_https(args.hote, args.port, "/v1/invitation/inscrire", {
        "corps": corps,
        "preuve": _b64(inv.preuve_appareil(cle_code, corps)),
        "temoin": _b64(inv.temoin_appareil(cle_temoin, corps)),
    }, ca_pem)
    if st != 200:
        raise RuntimeError(f"inscrire refusé ({st}) : {rep_insc}")

    sortie = Path(args.sortie)
    sortie.mkdir(parents=True, exist_ok=True)
    os.chmod(sortie, 0o700)
    tls_pem = rep_insc["certificats"]["tls"]
    ordres_pem = rep_insc["certificats"]["ordres"]
    cle_tls_pem = cle_tls.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
    cle_ordres_pem = cle_ordres.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
    fichiers = {
        "tls.crt": tls_pem,
        "tls.cle": cle_tls_pem,
        "ordres.crt": ordres_pem,
        "ordres.cle": cle_ordres_pem,
        "ca.pem": rep_insc["ca_pem"],
        "meta.json": json.dumps({
            "machine": rep_insc["machine"],
            "organisation": ouv["organisation"],
            "zone": ouv["zone"],
            "groupe": args.groupe,
            "expire": rep_insc["expire"],
        }, indent=2),
    }
    for nom, txt in fichiers.items():
        p = sortie / nom
        p.write_text(txt, encoding="utf-8")
        os.chmod(p, 0o600)
    print(json.dumps({"machine": rep_insc["machine"], "dossier": str(sortie)}))
    return 0


def _session(args: argparse.Namespace) -> int:
    dossier = Path(args.dossier)
    meta = json.loads((dossier / "meta.json").read_text(encoding="utf-8"))
    machine = meta["machine"]
    groupe = meta["groupe"]
    org = meta["organisation"]
    zone = meta["zone"]
    ident = f"OU={groupe},CN=telephone-{machine}"
    sig_tls = Signataire((dossier / "tls.crt").read_text(encoding="utf-8"), (dossier / "tls.cle").read_bytes())
    sig_ordres = Signataire((dossier / "ordres.crt").read_text(encoding="utf-8"), (dossier / "ordres.cle").read_bytes())

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=args.ca_serveur)
    ctx.load_cert_chain(certfile=str(dossier / "tls.crt"), keyfile=str(dossier / "tls.cle"))

    verrou = threading.Lock()
    def emettre(obj: dict[str, Any]) -> None:
        with verrou:
            sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            sys.stdout.flush()

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=ident, protocol=mqtt.MQTTv5)
    client.tls_set_context(ctx)
    client.reconnect_delay_set(min_delay=1, max_delay=2)

    def on_connect(c, _u, _f, rc, _p):
        if rc.is_failure:
            emettre({"event": "connect_fail", "rc": str(rc), "t": time.monotonic()})
            return
        c.subscribe(f"federation/v1/descente/{ident}", qos=1)
        c.publish(f"federation/v1/presence/{ident}", "1", qos=1, retain=True)
        emettre({"event": "connect", "ident": ident, "t": time.monotonic()})

    def on_connect_fail(_c, _u):
        emettre({"event": "connect_fail", "t": time.monotonic()})

    def on_disconnect(_c, _u, _f, rc, _p):
        emettre({"event": "disconnect", "rc": str(rc), "t": time.monotonic()})

    def on_message(_c, _u, msg):
        emettre({"event": "message", "topic": msg.topic, "payload": json.loads(msg.payload.decode("utf-8")), "t": time.monotonic()})

    client.on_connect = on_connect
    client.on_connect_fail = on_connect_fail
    client.on_disconnect = on_disconnect
    client.on_message = on_message
    client.connect(args.hote, args.port, keepalive=15)
    client.loop_start()

    try:
        for ligne in sys.stdin:
            ligne = ligne.strip()
            if not ligne:
                continue
            req = json.loads(ligne)
            cmd = req.get("cmd")
            if cmd == "quitter":
                break
            if cmd == "envoyer":
                maintenant = datetime.now(timezone.utc)
                msg_id = req.get("id") or uuid.uuid4().hex
                nature = req["nature"]
                sig = sig_ordres if nature == "ordre" else sig_tls
                enveloppe = env.creer(sig, {
                    "id": msg_id,
                    "zone_origine": zone,
                    "organisation": org,
                    "zone_destination": req.get("zone_destination", zone),
                    "nature": nature,
                    "sujet": req["sujet"],
                    "de": f"agent@{machine}",
                    "vers": req["vers"],
                    "texte": req["texte"],
                    "fil": None,
                    "reponse_a": None,
                    "donnees": req.get("donnees"),
                    "emis": l.ecrire_date(maintenant),
                    "expire": l.ecrire_date(maintenant + timedelta(minutes=5)),
                })
                info = client.publish(f"federation/v1/montee/{ident}", enveloppe, qos=1)
                emettre({"event": "published", "id": msg_id, "rc": info.rc, "t": time.monotonic()})
    finally:
        client.disconnect()
        client.loop_stop()
    return 0


def _sonder(args: argparse.Namespace) -> int:
    dossier = Path(args.dossier)
    meta = json.loads((dossier / "meta.json").read_text(encoding="utf-8"))
    ident = f"OU={meta['groupe']},CN=telephone-{meta['machine']}"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=args.ca_serveur)
    ctx.load_cert_chain(certfile=str(dossier / "tls.crt"), keyfile=str(dossier / "tls.cle"))
    resultat: dict[str, Any] = {"accepte": False, "erreur": "delai"}
    done = threading.Event()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"{ident}-sonde", protocol=mqtt.MQTTv5)
    client.tls_set_context(ctx)

    def on_connect(_c, _u, _f, rc, _p):
        resultat["accepte"] = not rc.is_failure
        resultat["rc"] = str(rc)
        resultat.pop("erreur", None)
        done.set()

    def on_connect_fail(_c, _u):
        resultat["erreur"] = "connect_fail"
        done.set()

    def on_disconnect(_c, _u, _f, rc, _p):
        if not done.is_set():
            resultat["erreur"] = f"disconnect:{rc}"
            done.set()

    client.on_connect = on_connect
    client.on_connect_fail = on_connect_fail
    client.on_disconnect = on_disconnect
    try:
        client.connect(args.hote, args.port, keepalive=10)
        client.loop_start()
        done.wait(4.0)
    except (ssl.SSLError, OSError) as exc:
        resultat["erreur"] = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            client.disconnect()
            client.loop_stop()
        except Exception:
            pass
    print(json.dumps(resultat))
    return 0


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="action", required=True)

    p_ins = sub.add_parser("inscrire")
    p_ins.add_argument("--invite", help="fichier généré par inviter --vers")
    p_ins.add_argument("--code")
    p_ins.add_argument("--hote", default="ensemble-inscription")
    p_ins.add_argument("--port", type=int, default=8443)
    p_ins.add_argument("--dossier-zone", default=str(ADM / "zone-a"))
    p_ins.add_argument("--organisation", default="organisation-a")
    p_ins.add_argument("--groupe", default="principal")
    p_ins.add_argument("--sortie", required=True)

    for act in ("session", "sonder"):
        ps = sub.add_parser(act)
        ps.add_argument("--dossier", required=True)
        ps.add_argument("--hote", default="ensemble-mosquitto-p")
        ps.add_argument("--port", type=int, default=8884)
        ps.add_argument("--ca-serveur", default=str(ADM / "id" / "passerelle-1" / "organisation.crt"))

    args = p.parse_args()
    if args.action == "inscrire":
        return _inscrire(args)
    if args.action == "sonder":
        return _sonder(args)
    return _session(args)


if __name__ == "__main__":
    raise SystemExit(main())
