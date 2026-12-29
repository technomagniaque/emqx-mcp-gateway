"""Scénario 16 : reprise après restauration (passerelle, connecteur, inscription), contrat § 9."""
from __future__ import annotations

import json
import os
import re
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI))

from mcp_client import ClientMcpServe, attendre_condition  # noqa: E402
from scenarios_e2 import (  # noqa: E402
    COMPOSE,
    PROJET,
    _admin_deposer,
    _attendre_refus,
    _dc,
    _deposer_reglages_et_configuration,
    _envoyer_jusqua_livraison,
    _exec_admin_py,
    _purger_boites,
    _signer_et_deposer_droits,
    _verifier_absence,
)
from scenarios_e4 import _exec_admin_depose_et_attend_inscription  # noqa: E402


@dataclass
class Resultat:
    nom: str
    fait: str
    attendu: str
    observe: str
    duree_s: float
    ok: bool


def _sauvegarder_service(service: str, base: str, vers: str, kind: str = "etat") -> None:
    res = _dc("exec", "-T", service, "python3", "/app/essais/reprise_essai.py",
              "sauvegarder", "--base", base, "--vers", vers, "--type", kind)
    if res.returncode != 0:
        raise RuntimeError(f"sauvegarde {service} ({res.returncode}) :\n{res.stdout}\n{res.stderr}")


def _restaurer_service(service: str, base: str, depuis: str) -> None:
    res = _dc("run", "--rm", "--no-deps", "-T", "--entrypoint", "python3", service,
              "/app/essais/reprise_essai.py", "restaurer", "--base", base, "--depuis", depuis)
    if res.returncode != 0:
        raise RuntimeError(f"restauration {service} ({res.returncode}) :\n{res.stdout}\n{res.stderr}")


def _marqueur_present(service: str, base: str) -> bool:
    res = _dc("exec", "-T", service, "test", "-e", f"{base}.reprise_requise")
    return res.returncode == 0


def _partage_series_telephones() -> list[int]:
    res = _dc(
        "--profile", "outils", "run", "--rm", "-T", "admin", "-c",
        "from pathlib import Path; "
        "from mqtt_agent_bus.federation.entree import series; "
        "p = Path('/volumes/partage-p/telephones.crl'); "
        "print(sorted(series(p.read_text(encoding='ascii')) if p.exists() else []))",
    )
    if res.returncode != 0:
        raise RuntimeError(f"lecture telephones.crl :\n{res.stderr}")
    return eval(res.stdout.strip())  # noqa: S307 — liste d'entiers générée localement


def _cert_serie_admin(chemin_crt: str) -> int:
    res = _dc(
        "--profile", "outils", "run", "--rm", "-T", "admin", "-c",
        "from pathlib import Path; "
        "from mqtt_agent_bus.federation.certificats import lire_certificat; "
        f"print(lire_certificat(Path({chemin_crt!r}).read_text(encoding='utf-8')).serial_number)",
    )
    if res.returncode != 0:
        raise RuntimeError(f"lecture série cert {chemin_crt} :\n{res.stderr}")
    return int(res.stdout.strip())


def _sonde_inscription_statut() -> tuple[int, str]:
    res = _dc(
        "--profile", "outils", "run", "--rm", "-T", "admin", "-c",
        "import json, ssl, http.client; "
        "from datetime import datetime, timezone; "
        "from pathlib import Path; "
        "from mqtt_agent_bus.federation import vues; "
        "c = vues.confiance_du_dossier(Path('/volumes/admin/travail/zone-a'), datetime.now(timezone.utc)); "
        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.minimum_version = ssl.TLSVersion.TLSv1_3; "
        "ctx.load_verify_locations(cadata=c.pem_des_appareils('organisation-a')); "
        "conn = http.client.HTTPSConnection('ensemble-inscription', 8443, context=ctx, timeout=5); "
        "conn.request('POST', '/v1/invitation/ouvrir', body=b'{}', headers={'Content-Type': 'application/json'}); "
        "r = conn.getresponse(); body = r.read().decode(); "
        "print(json.dumps({'status': r.status, 'body': json.loads(body)}))",
    )
    if res.returncode != 0:
        raise RuntimeError(f"sonde inscription :\n{res.stdout}\n{res.stderr}")
    obj = json.loads(res.stdout.strip().splitlines()[-1])
    return int(obj["status"]), str(obj["body"].get("erreur", ""))


def _reprise_passerelle(a1: ClientMcpServe, b1: ClientMcpServe) -> Resultat:
    t0 = time.monotonic()
    # 1. Sauvegarde à chaud de passerelle.db avant révocation de poste-a
    _sauvegarder_service("passerelle", "/srv/passerelle.db", "/srv/passerelle.db.bak")

    # 2. Démarrer hub-a2 (poste-a) et vérifier qu'il communique avec B, puis révoquer son certificat
    assert _dc("--profile", "e2", "up", "-d", "--wait", "--wait-timeout", "30").returncode == 0
    p_ancien = ClientMcpServe("ensemble-hub-a2", "claude", "principal")
    try:
        attendre_condition(lambda: p_ancien.appeler("bus_status").get("connected"), delai=15, etiquette="hub-a2")
        _purger_boites(a1, b1, p_ancien)
        _envoyer_jusqua_livraison(p_ancien, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e5-s16a-avant")

        rev_doc = _exec_admin_py(
            "/app/essais/telephone_admin_essai.py", "revoquer", "zone-a",
            "/volumes/admin/travail/id/agent-poste-a/agent-poste-a.crt",
        ).splitlines()[-1]
        assert _admin_deposer(rev_doc, attendre=15).returncode == 0

        # Vérifier la révocation côté connecteur-a/passerelle/connecteur-b avant arrêt
        e_rev = p_ancien.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e5-s16a-revoque", "zone": "zone-b", "sujet": "questions/materiel"})
        refus_av = _attendre_refus(p_ancien, e_rev["id"], delai=15.0)
        _verifier_absence([b1], "e5-s16a-revoque")

        # 3. Arrêter passerelle, connecteur-a, connecteur-b ; restaurer ancienne base + marqueur
        assert _dc("stop", "passerelle", "connecteur-a", "connecteur-b").returncode == 0
        _restaurer_service("passerelle", "/srv/passerelle.db", "/srv/passerelle.db.bak")

        # 4. Relancer passerelle et connecteur-a SANS connecteur-b : passerelle reste en reprise
        assert _dc("up", "-d", "--wait", "--wait-timeout", "30", "passerelle", "connecteur-a").returncode == 0
        assert _marqueur_present("passerelle", "/srv/passerelle.db"), "marqueur passerelle disparu trop tôt"

        _purger_boites(a1, b1)
        e_pend = a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e5-s16a-pendant", "zone": "zone-b", "sujet": "questions/materiel"})
        refus_rep = _attendre_refus(a1, e_pend["id"], delai=15.0)
        code_rep = refus_rep["zone"]["avis"]["code"]
        assert code_rep == "service_en_reprise", f"attendu service_en_reprise, reçu {refus_rep}"
        assert _marqueur_present("passerelle", "/srv/passerelle.db")
        _verifier_absence([b1], "e5-s16a-pendant")

        # 5. Relancer connecteur-b : passerelle relit les documents des deux voisins et efface le marqueur
        assert _dc("up", "-d", "--wait", "--wait-timeout", "30", "connecteur-b").returncode == 0
        attendre_condition(lambda: not _marqueur_present("passerelle", "/srv/passerelle.db"),
                           delai=30, etiquette="fin de reprise passerelle")

        # 6. Le membre révoqué (poste-a) reste refusé malgré l'ancienne base, puis a1->b1 repart
        e_post = p_ancien.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e5-s16a-poste-apres", "zone": "zone-b", "sujet": "questions/materiel"})
        refus_post = _attendre_refus(p_ancien, e_post["id"], delai=15.0)
        _verifier_absence([b1], "e5-s16a-poste-apres")

        _, n_apres = _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e5-s16a-apres")
        return Resultat(
            "Scénario 16a",
            "Reprise passerelle après restauration",
            "Refus service_en_reprise avant voisins ; révocation tenue ; reprise OK",
            f"avant_rev={refus_av['zone']['avis']['code']}, reprise={code_rep}, post_rev={refus_post['zone']['avis']['code']}, A->B({n_apres})",
            time.monotonic() - t0,
            True,
        )
    finally:
        p_ancien.fermer()


def _reprise_connecteur(a1: ClientMcpServe, b1: ClientMcpServe) -> Resultat:
    t0 = time.monotonic()
    # 1. Sauvegarde à chaud de connecteur.db avant révocation de agent-rejeu-a
    _sauvegarder_service("connecteur-a", "/srv/connecteur.db", "/srv/connecteur.db.bak")

    # 2. Révoquer agent-rejeu-a et propager la révocation vers passerelle
    rev_doc = _exec_admin_py(
        "/app/essais/telephone_admin_essai.py", "revoquer", "zone-a",
        "/volumes/admin/travail/id/agent-rejeu-a/agent-rejeu-a.crt",
    ).splitlines()[-1]
    assert _admin_deposer(rev_doc, attendre=15).returncode == 0

    # Attendre que passerelle connaisse la révocation de rejeu-a (dépôt partage-p rafraîchi)
    serie_rejeu = _cert_serie_admin("/volumes/admin/travail/id/agent-rejeu-a/agent-rejeu-a.crt")
    assert serie_rejeu > 0
    attendre_condition(
        lambda: "revocations" in _dc("logs", "--no-color", "passerelle").stdout or
                _dc("--profile", "outils", "run", "--rm", "-T", "admin", "-c",
                    "from pathlib import Path; "
                    "from datetime import datetime, timezone; "
                    "from mqtt_agent_bus.federation.etat import Etat; "
                    "from mqtt_agent_bus.federation.partage import Depot; "
                    "from mqtt_agent_bus.federation.confiance import Confiance; "
                    "import json; "
                    "c = Confiance.lire(Path('/volumes/admin/travail/zone-a/confiance.json').read_text()); "
                    "e = Etat(':memory:'); d = Depot(Path('/volumes/partage-p/documents.json'), e, c); "
                    "d.relire(datetime.now(timezone.utc)); "
                    "conf = e.confiance(c, datetime.now(timezone.utc)); e.fermer(); "
                    f"print(any({hex(serie_rejeu)[2:]!r} in str(v.revoques) or len(v.revoques) >= 2 for v in conf.listes.values()))"
                   ).stdout.strip().endswith("True"),
        delai=20, etiquette="propagation révocation rejeu-a à passerelle",
    )

    # 3. Arrêter connecteur-a et passerelle ; restaurer connecteur.db + poser marqueur
    assert _dc("stop", "connecteur-a", "passerelle").returncode == 0
    _restaurer_service("connecteur-a", "/srv/connecteur.db", "/srv/connecteur.db.bak")

    # 4. Relancer connecteur-a SEUL sans passerelle
    assert _dc("up", "-d", "--wait", "--wait-timeout", "30", "connecteur-a").returncode == 0
    assert _marqueur_present("connecteur-a", "/srv/connecteur.db"), "marqueur connecteur-a disparu trop tôt"

    _purger_boites(a1, b1)
    e_pend = a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e5-s16b-pendant", "zone": "zone-b", "sujet": "questions/materiel"})
    refus_rep = _attendre_refus(a1, e_pend["id"], delai=15.0)
    code_rep = refus_rep["zone"]["avis"]["code"]
    assert code_rep == "service_en_reprise", f"attendu service_en_reprise sur connecteur-a, reçu {refus_rep}"
    assert _marqueur_present("connecteur-a", "/srv/connecteur.db")
    _verifier_absence([b1], "e5-s16b-pendant")

    # 5. Relancer passerelle : connecteur-a relit les documents et retrouve la révocation de rejeu-a
    assert _dc("up", "-d", "--wait", "--wait-timeout", "30", "passerelle").returncode == 0
    attendre_condition(lambda: not _marqueur_present("connecteur-a", "/srv/connecteur.db"),
                       delai=30, etiquette="fin de reprise connecteur-a")

    # Vérifier que rejeu-a (révoqué après sauvegarde) reste bloqué par connecteur-a
    code_rejeu_refuse = _tester_envoi_revoque_dans_zone_a()
    assert code_rejeu_refuse == "certificat_revoque", f"attendu certificat_revoque pour rejeu-a, reçu {code_rejeu_refuse}"

    _, n_apres = _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e5-s16b-apres")
    return Resultat(
        "Scénario 16b",
        "Reprise connecteur-a après restauration",
        "Refus service_en_reprise sans passerelle ; révocation retrouvée ; reprise OK",
        f"reprise={code_rep}, rejeu_a={code_rejeu_refuse}, A->B({n_apres})",
        time.monotonic() - t0,
        True,
    )


def _tester_envoi_revoque_dans_zone_a() -> str:
    """Envoie un message signé par ``agent-rejeu-a`` à ``connecteur-zone-a`` et lit l'avis de refus."""
    script = r"""
import json, ssl, threading, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import paho.mqtt.client as mqtt
from mqtt_agent_bus.federation import enveloppe as env, lecture as l
from mqtt_agent_bus.federation.certificats import Signataire

d = Path('/volumes/admin/travail/id/agent-rejeu-a')
sig = Signataire((d / 'agent-rejeu-a.crt').read_text(), (d / 'agent-rejeu-a.cle').read_bytes())
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.check_hostname = False
ctx.load_verify_locations(cafile=str(d / 'organisation.crt'))
ctx.load_cert_chain(certfile=str(d / 'agent-rejeu-a.crt'), keyfile=str(d / 'agent-rejeu-a.cle'))

rep = {}
ok = threading.Event()
c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='agent-rejeu-a', protocol=mqtt.MQTTv5)
c.tls_set_context(ctx)
def on_connect(cli, _u, _f, rc, _p):
    cli.subscribe('federation/v1/refus/agent-rejeu-a', qos=1)
    t = datetime.now(timezone.utc)
    envel = env.creer(sig, {
        'id': uuid.uuid4().hex, 'zone_origine': 'zone-a', 'organisation': 'organisation-a',
        'zone_destination': 'zone-b', 'nature': 'donnee', 'sujet': 'questions/materiel',
        'de': 'claude@rejeu-a', 'vers': 'claude@serveur-b', 'texte': 'e5-s16b-rejeu-bloque',
        'fil': None, 'reponse_a': None, 'donnees': None,
        'emis': l.ecrire_date(t), 'expire': l.ecrire_date(t + timedelta(minutes=5)),
    })
    cli.publish('federation/v1/depot/agent-rejeu-a', envel, qos=1)
def on_msg(_cli, _u, msg):
    obj = json.loads(msg.payload.decode())
    if 'code' in obj:
        rep['code'] = obj['code']
        ok.set()
c.on_connect = on_connect
c.on_message = on_msg
c.connect('ensemble-mosquitto-a', 8883, keepalive=15)
c.loop_start()
try:
    assert ok.wait(10), 'aucun refus reçu pour agent-rejeu-a'
    print(rep['code'])
finally:
    c.disconnect()
    c.loop_stop()
"""
    res = _dc("--profile", "outils", "run", "--rm", "-T", "admin", "-c", script)
    if res.returncode != 0:
        raise RuntimeError(f"test revoque rejeu-a :\n{res.stdout}\n{res.stderr}")
    return res.stdout.strip().splitlines()[-1]


def _reprise_inscription() -> Resultat:
    t0 = time.monotonic()
    # 1. Sauvegarde à chaud d'inscription.db (+ .documents) AVANT inscription de mobile-a2
    _sauvegarder_service("inscription", "/srv/inscription.db", "/srv/inscription.db.bak", kind="inscription")

    # 2. Inviter, inscrire mobile-a2, puis le révoquer -> attendre son numéro dans /partage/telephones.crl
    invite = _exec_admin_py(
        "/app/essais/telephone_admin_essai.py", "inviter", "zone-a",
        "--machine", "mobile-a2", "--vers", "/volumes/admin/travail/invite-a2.txt",
    ).splitlines()[-1]
    dossier_tel2 = "/volumes/admin/travail/telephones/mobile-a2"
    _exec_admin_py("/app/essais/telephone_essai.py", "inscrire", "--invite", invite, "--sortie", dossier_tel2)
    serie_m2 = _cert_serie_admin(f"{dossier_tel2}/tls.crt")

    rev_doc = _exec_admin_py(
        "/app/essais/telephone_admin_essai.py", "revoquer", "zone-a", f"{dossier_tel2}/tls.crt",
    ).splitlines()[-1]
    assert _admin_deposer(rev_doc, attendre=15).returncode == 0
    attendre_condition(lambda: serie_m2 in _partage_series_telephones(),
                       delai=20, etiquette="numéro mobile-a2 dans /partage/telephones.crl")
    # Attendre aussi que entree-p pose la CRL sur mosquitto-p
    attendre_condition(
        lambda: not json.loads(_exec_admin_py("/app/essais/telephone_essai.py", "sonder", "--dossier", dossier_tel2).splitlines()[-1])["accepte"],
        delai=20, etiquette="sonde mTLS mobile-a2 refusée avant restauration",
    )

    # 3. Arrêter inscription et passerelle, restaurer inscription.db (d'avant mobile-a2) + poser marqueur
    assert _dc("stop", "inscription", "passerelle").returncode == 0
    _restaurer_service("inscription", "/srv/inscription.db", "/srv/inscription.db.bak")

    # 4. Relancer inscription SEUL (aucun dépôt de passerelle plus récent que la restauration)
    assert _dc("up", "-d", "--wait", "--wait-timeout", "30", "inscription").returncode == 0
    assert _marqueur_present("inscription", "/srv/inscription.db")

    st_pend, err_pend = _sonde_inscription_statut()
    assert st_pend == 500 and err_pend == "erreur_interne", f"attendu 500 en reprise, reçu {st_pend} {err_pend}"
    assert serie_m2 in _partage_series_telephones(), "telephones.crl a perdu mobile-a2 pendant la reprise !"

    # 5. Relancer passerelle : un nouveau documents.json daté après la restauration clôt la reprise d'inscription
    assert _dc("up", "-d", "--wait", "--wait-timeout", "30", "passerelle").returncode == 0
    attendre_condition(lambda: not _marqueur_present("inscription", "/srv/inscription.db"),
                       delai=30, etiquette="fin de reprise inscription")

    st_apres, err_apres = _sonde_inscription_statut()
    assert st_apres == 400 and err_apres == "requete_invalide", f"attendu 400 prêt après reprise, reçu {st_apres} {err_apres}"
    assert serie_m2 in _partage_series_telephones(), "telephones.crl a perdu mobile-a2 après reprise !"
    sonde_m2 = json.loads(_exec_admin_py("/app/essais/telephone_essai.py", "sonder", "--dossier", dossier_tel2).splitlines()[-1])
    assert not sonde_m2["accepte"], f"mobile-a2 accepté après reprise : {sonde_m2}"

    return Resultat(
        "Scénario 16c",
        "Reprise inscription après restauration",
        "500 avant dépôt neuf ; CRL téléphone conservée ; reprise OK",
        f"pendant={st_pend}/{err_pend}, apres={st_apres}/{err_apres}, crl_serie={serie_m2 in _partage_series_telephones()}, sonde_rejet={sonde_m2.get('erreur', 'refus')[:32]}",
        time.monotonic() - t0,
        True,
    )


def main() -> int:
    a1 = ClientMcpServe("ensemble-hub-a", "claude", "principal")
    b1 = ClientMcpServe("ensemble-hub-b", "claude", "principal")
    resultats: list[Resultat] = []
    try:
        attendre_condition(lambda: a1.appeler("bus_status").get("connected"), delai=15, etiquette="hub-a")
        attendre_condition(lambda: b1.appeler("bus_status").get("connected"), delai=15, etiquette="hub-b")

        _deposer_reglages_et_configuration()
        _exec_admin_depose_et_attend_inscription()
        _signer_et_deposer_droits("zone-a", "zone-b", "sortie")
        _signer_et_deposer_droits("zone-b", "zone-a", "entree")
        _purger_boites(a1, b1)
        _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e5-s16-init")

        resultats.append(_reprise_passerelle(a1, b1))
        resultats.append(_reprise_connecteur(a1, b1))
        resultats.append(_reprise_inscription())
    finally:
        a1.fermer()
        b1.fermer()

    print("\n=== RÉSUMÉ E5 (Scénario 16 : reprise après restauration) ===")
    print(f"{'Étape':14} | {'Verdict':6} | {'Durée':7} | Observé")
    print("-" * 105)
    for r in resultats:
        verdict = "PASS" if r.ok else "FAIL"
        print(f"{r.nom:14} | {verdict:6} | {r.duree_s:5.2f}s | {r.observe}")
    return 0 if all(r.ok for r in resultats) else 1


if __name__ == "__main__":
    raise SystemExit(main())
