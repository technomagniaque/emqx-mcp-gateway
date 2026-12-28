"""Scénarios E2 (inclut E1 en sens unique puis scénarios 3 à 6)."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI))

from mcp_client import ClientMcpServe, attendre_condition  # noqa: E402

COMPOSE = ICI / "compose.yml"
PROJET = "ensemble"


@dataclass
class Resultat:
    nom: str
    fait: str
    attendu: str
    observe: str
    duree_s: float
    ok: bool


def _dc(*args: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["nice", "-n", "10", "docker", "compose", "-p", PROJET, "-f", str(COMPOSE), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _exec_admin_py(script: str, *args: str) -> str:
    res = _dc("--profile", "outils", "run", "--rm", "-T", "admin", script, *args)
    if res.returncode != 0:
        raise RuntimeError(f"admin {script} {' '.join(args)} (code={res.returncode}) :\n{res.stdout}\n{res.stderr}")
    return res.stdout.strip()


def _deposer_reglages_et_configuration() -> None:
    _exec_admin_py(
        "/app/essais/depot_temp.py", "zone-a",
        "reglages=/volumes/admin/travail/zone-a/documents/reglages-1.json",
        "configuration=/volumes/admin/travail/zone-a/documents/configuration-passerelle-1-1.json",
    )
    _exec_admin_py(
        "/app/essais/depot_temp.py", "zone-b",
        "reglages=/volumes/admin/travail/zone-b/documents/reglages-1.json",
    )


def _signer_droits_sans_deposer(zone: str, avec: str, sens: str, *, auteurs: str = "*", destinataires: str = "*", sujet: str = "questions/*") -> str:
    return _exec_admin_py(
        "/app/essais/droits_admin_essai.py", zone, avec,
        "--sens", sens, "--auteurs", auteurs, "--destinataires", destinataires, "--sujet", sujet,
    ).splitlines()[-1]


def _signer_et_deposer_droits(zone: str, avec: str, sens: str, *, auteurs: str = "*", destinataires: str = "*", sujet: str = "questions/*") -> str:
    chemin = _signer_droits_sans_deposer(zone, avec, sens, auteurs=auteurs, destinataires=destinataires, sujet=sujet)
    _exec_admin_py("/app/essais/depot_temp.py", zone, f"droits={chemin}")
    return chemin


def _admin_deposer(chemin_doc: str, attendre: int = 15) -> subprocess.CompletedProcess[str]:
    return _dc(
        "--profile", "outils", "run", "--rm", "-T", "admin",
        "-m", "mqtt_agent_bus", "admin", "deposer", chemin_doc,
        "--attendre", str(attendre), "--socket", "/run/hub/hub.sock",
    )


def _purger_boites(*clients: ClientMcpServe) -> None:
    for c in clients:
        c.appeler("agent_inbox", {"wait_seconds": 0, "limit": 100})


def _attendre_refus(emetteur: ClientMcpServe, msg_id: str, delai: float = 15.0) -> dict:
    def chercher():
        rep = emetteur.appeler("agent_inbox", {"wait_seconds": 0.3, "limit": 50})
        for m in rep.get("messages", []):
            z = m.get("zone") or {}
            avis = z.get("avis") or {}
            if avis.get("id") == msg_id and avis.get("code"):
                return m
        return None
    return attendre_condition(chercher, delai=delai, etiquette=f"refus pour {msg_id}")


def _verifier_absence(recepteurs: list[ClientMcpServe], texte: str) -> None:
    for r in recepteurs:
        rep = r.appeler("agent_inbox", {"wait_seconds": 0, "limit": 50})
        for m in rep.get("messages", []):
            if m.get("text") == texte:
                raise AssertionError(f"message inattendu reçu chez {r.conteneur}/{r.instance} : {m}")


def _envoyer_jusqua_livraison(emetteur: ClientMcpServe, recepteur: ClientMcpServe, *, to: str, zone: str,
                              prefixe: str, sujet: str = "questions/materiel", delai: float = 20.0) -> tuple[dict, int]:
    fin = time.monotonic() + delai
    n = 0
    while time.monotonic() < fin:
        n += 1
        texte = f"{prefixe}-{n}"
        envoi = emetteur.appeler("agent_send", {"to": to, "text": texte, "zone": zone, "sujet": sujet})
        tour = time.monotonic()
        while time.monotonic() - tour < 4.0:
            boite_r = recepteur.appeler("agent_inbox", {"wait_seconds": 0.2, "limit": 50}).get("messages", [])
            corresp = [m for m in boite_r if m.get("text") == texte]
            if corresp:
                return corresp[0], n
            boite_e = emetteur.appeler("agent_inbox", {"wait_seconds": 0, "limit": 50}).get("messages", [])
            if any((m.get("zone") or {}).get("avis", {}).get("id") == envoi["id"] for m in boite_e):
                break
    raise TimeoutError(f"livraison non obtenue pour {prefixe}")


def _collecter_lot(recepteur: ClientMcpServe, attendus: set[str], delai: float = 30.0) -> list[dict]:
    trouves: list[dict] = []
    fin = time.monotonic() + delai
    while time.monotonic() < fin:
        boite = recepteur.appeler("agent_inbox", {"wait_seconds": 0.2, "limit": 100}).get("messages", [])
        for m in boite:
            if m.get("text") in attendus:
                trouves.append(m)
        if {m.get("text") for m in trouves} >= attendus:
            return trouves
    manquants = sorted(attendus - {m.get("text") for m in trouves})
    raise TimeoutError(f"messages manquants ({len(manquants)}) : {manquants}")


def main() -> int:
    resultats: list[Resultat] = []
    clients: list[ClientMcpServe] = []
    try:
        _deposer_reglages_et_configuration()
        a1 = ClientMcpServe("ensemble-hub-a", "claude", "principal")
        a2 = ClientMcpServe("ensemble-hub-a", "agent", "temoin")
        b1 = ClientMcpServe("ensemble-hub-b", "claude", "principal")
        b2 = ClientMcpServe("ensemble-hub-b", "agent", "temoin")
        clients.extend([a1, a2, b1, b2])

        attendre_condition(lambda: a1.appeler("bus_status").get("connected") and b1.appeler("bus_status").get("connected"),
                           delai=15, etiquette="connexion hubs")
        _purger_boites(a1, a2, b1, b2)

        # --- Scénario 1 : sans droit ---
        t0 = time.monotonic()
        e1 = a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e2-s1", "zone": "zone-b", "sujet": "questions/materiel"})
        r1 = _attendre_refus(a1, e1["id"])
        _verifier_absence([b1, b2], "e2-s1")
        resultats.append(Resultat("Scénario 1", "Sans droit A->B", "Refus clair ; rien en B",
                                  f"Refus {r1['zone']['avis']['code']}", time.monotonic() - t0, True))

        # --- Scénario 2 : ouverture unidirectionnelle A -> B (2a puis 2b) ---
        t0 = time.monotonic()
        _signer_et_deposer_droits("zone-a", "zone-b", "sortie")
        e2a = a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e2-s2a", "zone": "zone-b", "sujet": "questions/materiel"})
        r2a = _attendre_refus(a1, e2a["id"])
        _verifier_absence([b1, b2], "e2-s2a")
        _signer_et_deposer_droits("zone-b", "zone-a", "entree")
        msg2b, n2b = _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e2-s2b")
        resultats.append(Resultat("Scénario 2", "Droit unidirectionnel A->B", "Refus à moitié, livré des 2 côtés",
                                  f"Refus {r2a['zone']['avis']['code']} puis livré ({n2b} essai, auteur={msg2b['zone']['de']})",
                                  time.monotonic() - t0, msg2b["zone"]["verifiee"] and msg2b["zone"]["de"] == "claude@serveur-a/principal"))

        # --- Scénario 3 : sens inverse fermé tant qu'il n'est pas ouvert ---
        t0 = time.monotonic()
        e3a = b1.appeler("agent_send", {"to": "claude@serveur-a/principal", "text": "e2-s3-ferme", "zone": "zone-a", "sujet": "questions/materiel"})
        r3a = _attendre_refus(b1, e3a["id"])
        _verifier_absence([a1, a2], "e2-s3-ferme")
        _signer_et_deposer_droits("zone-b", "zone-a", "deux")
        _signer_et_deposer_droits("zone-a", "zone-b", "deux")
        msg3b, n3b = _envoyer_jusqua_livraison(b1, a1, to="claude@serveur-a/principal", zone="zone-a", prefixe="e2-s3-ouvert")
        resultats.append(Resultat("Scénario 3", "Sens inverse B->A fermé puis ouvert", "Refus B->A avant ouverture, puis livré",
                                  f"Refus {r3a['zone']['avis']['code']} ; après ouverture livré ({n3b} essai, de={msg3b['zone']['de']})",
                                  time.monotonic() - t0, msg3b["zone"]["verifiee"] and msg3b["zone"]["de"] == "claude@serveur-b/principal"))

        # --- Scénario 4 : droit retiré, fermé aussitôt, mesure du délai ---
        _signer_et_deposer_droits("zone-a", "zone-b", "aucun")
        t_retrait = time.monotonic()
        ferme = False
        code_retrait = ""
        n_ret = 0
        while time.monotonic() - t_retrait < 15.0:
            n_ret += 1
            texte = f"e2-s4-{n_ret}"
            e4 = a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": texte, "zone": "zone-b", "sujet": "questions/materiel"})
            debut_t = time.monotonic()
            refus4 = None
            while time.monotonic() - debut_t < 2.5:
                boite_a = a1.appeler("agent_inbox", {"wait_seconds": 0.1, "limit": 50}).get("messages", [])
                for m in boite_a:
                    avis = (m.get("zone") or {}).get("avis") or {}
                    if avis.get("id") == e4["id"] and avis.get("code"):
                        refus4 = avis["code"]
                        break
                if refus4:
                    break
            if refus4:
                delai_fermeture = time.monotonic() - t_retrait
                _verifier_absence([b1, b2], texte)
                ferme = True
                code_retrait = refus4
                break
        resultats.append(Resultat(
            "Scénario 4", "Retrait des droits A->B", "Fermé aussitôt ; rien en B",
            f"Refus {code_retrait} mesuré en {delai_fermeture:.2f}s" if ferme else "Encore passé après 15s",
            time.monotonic() - t_retrait, ferme,
        ))

        # --- Scénario 5 : machine bloquée puis remplacée ---
        t0 = time.monotonic()
        up_e2 = _dc("--profile", "e2", "up", "-d", "--wait", "--wait-timeout", "30")
        if up_e2.returncode != 0:
            raise RuntimeError(f"démarrage hub-a2 :\n{up_e2.stdout}\n{up_e2.stderr}")
        p_ancien = ClientMcpServe("ensemble-hub-a2", "claude", "principal")
        clients.append(p_ancien)
        attendre_condition(lambda: p_ancien.appeler("bus_status").get("connected"), delai=15, etiquette="connexion hub-a2")

        # Droits ciblés nommément sur poste-a (émission + réception) pour prouver l'héritage vers poste-a.r2
        _signer_et_deposer_droits("zone-a", "zone-b", "sortie", auteurs="organisation-a/agent-poste-a")
        _signer_et_deposer_droits("zone-b", "zone-a", "deux", auteurs="organisation-a/agent-poste-a,organisation-b/agent-serveur-b",
                                  destinataires="claude@poste-a/principal,claude@serveur-b/principal")
        _signer_et_deposer_droits("zone-a", "zone-b", "deux", auteurs="organisation-a/agent-poste-a,organisation-b/agent-serveur-b",
                                  destinataires="claude@poste-a/principal,claude@serveur-b/principal")
        msg_av, _ = _envoyer_jusqua_livraison(p_ancien, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e2-s5-avant")

        doc_bloq = _exec_admin_py("/app/essais/identifiants_admin_essai.py", "bloquer", "zone-a", "poste-a").splitlines()[-1]
        _exec_admin_py("/app/essais/depot_temp.py", "zone-a", f"identifiants={doc_bloq}")

        e5_bloq = p_ancien.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e2-s5-bloque", "zone": "zone-b", "sujet": "questions/materiel"})
        r5_bloq = _attendre_refus(p_ancien, e5_bloq["id"])
        _verifier_absence([b1, b2], "e2-s5-bloque")

        doc_rempl = _exec_admin_py("/app/essais/identifiants_admin_essai.py", "remplacer", "zone-a", "poste-a").splitlines()[-1]
        _exec_admin_py("/app/essais/depot_temp.py", "zone-a", f"identifiants={doc_rempl}")

        # Refaire ``preparer serveur-de-zone`` avec poste-a.r2 À LA PLACE de poste-a, puis redémarrer mosquitto-a
        _exec_admin_py("/app/essais/identifiants_admin_essai.py", "repreparer-serveur", "zone-a")
        assert _dc("restart", "mosquitto-a").returncode == 0
        attendre_condition(lambda: "healthy" in _dc("ps", "mosquitto-a").stdout.lower(), delai=25, etiquette="mosquitto-a healthy")
        attendre_condition(lambda: a1.appeler("bus_status").get("connected"), delai=20, etiquette="reconnexion hub-a")

        up_r2 = _dc("--profile", "e2-rempl", "up", "-d", "--wait", "--wait-timeout", "30")
        if up_r2.returncode != 0:
            raise RuntimeError(f"démarrage hub-a2-rempl :\n{up_r2.stdout}\n{up_r2.stderr}")
        p_rempl = ClientMcpServe("ensemble-hub-a2-rempl", "claude", "principal")
        clients.append(p_rempl)
        attendre_condition(lambda: p_rempl.appeler("bus_status").get("connected"), delai=15, etiquette="connexion hub-a2-rempl")

        # 5a : la remplaçante envoie vers B
        msg_r2, n_r2 = _envoyer_jusqua_livraison(p_rempl, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e2-s5-rempl")
        # 5b : B envoie vers la remplaçante (poste-a.r2 REÇOIT) et vers l'ancienne (poste-a NE REÇOIT PLUS RIEN)
        msg_recu_r2, n_recu_r2 = _envoyer_jusqua_livraison(b1, p_rempl, to="claude@poste-a.r2/principal", zone="zone-a", prefixe="e2-s5-vers-r2")
        e5_vers_ancien = b1.appeler("agent_send", {"to": "claude@poste-a/principal", "text": "e2-s5-vers-ancien", "zone": "zone-a", "sujet": "questions/materiel"})
        r5_vers_ancien = _attendre_refus(b1, e5_vers_ancien["id"])
        _verifier_absence([p_ancien, p_rempl], "e2-s5-vers-ancien")

        ok5 = (
            msg_av["zone"]["verifiee"]
            and bool(r5_bloq["zone"]["avis"]["code"])
            and msg_r2["zone"]["verifiee"]
            and msg_r2["zone"]["signe_par"] == "organisation-a/agent-poste-a.r2"
            and msg_recu_r2["zone"]["verifiee"]
            and bool(r5_vers_ancien["zone"]["avis"]["code"])
        )
        resultats.append(Resultat(
            "Scénario 5", "Machine bloquée puis remplacée (.r2)", "Ancienne refusée en émission/réception ; .r2 émet et reçoit",
            f"Avant OK, bloquée ({r5_bloq['zone']['avis']['code']}), .r2 émet ({n_r2}), .r2 reçoit ({n_recu_r2}), vers ancienne refusé ({r5_vers_ancien['zone']['avis']['code']})",
            time.monotonic() - t0, ok5,
        ))
        p_ancien.fermer()
        _dc("stop", "hub-a2")
        p_rempl.fermer()
        _dc("stop", "hub-a2-rempl")

        # --- Scénario 6 : passerelle arrêtée puis relancée ; serveur de zone arrêté puis relancé ---
        _signer_et_deposer_droits("zone-a", "zone-b", "sortie")
        _signer_et_deposer_droits("zone-b", "zone-a", "entree")
        # Attendre que le nouveau droit soit actif avant de couper
        _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e2-s6-amorce")
        _purger_boites(b1, b2)

        t0 = time.monotonic()
        # 6a : arrêt passerelle
        assert _dc("stop", "passerelle").returncode == 0
        lot_p = {f"e2-s6-pass-{i}" for i in range(5)}
        for txt in sorted(lot_p):
            a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": txt, "zone": "zone-b", "sujet": "questions/materiel"})
        for txt in lot_p:
            _verifier_absence([b1], txt)
        assert _dc("start", "passerelle").returncode == 0
        attendre_condition(lambda: "healthy" in _dc("ps", "passerelle").stdout.lower(), delai=25, etiquette="passerelle healthy")
        recus_p = _collecter_lot(b1, lot_p, delai=30.0)
        doublons_p = len(recus_p) != len(lot_p)
        if not doublons_p:
            extra = [m for m in b1.appeler("agent_inbox", {"wait_seconds": 0.5, "limit": 50}).get("messages", []) if m.get("text") in lot_p]
            doublons_p = bool(extra)

        # 6b : arrêt mosquitto-b
        assert _dc("stop", "mosquitto-b").returncode == 0
        lot_srv = {f"e2-s6-srv-{i}" for i in range(5)}
        for txt in sorted(lot_srv):
            a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": txt, "zone": "zone-b", "sujet": "questions/materiel"})
        assert _dc("start", "mosquitto-b").returncode == 0
        attendre_condition(lambda: "healthy" in _dc("ps", "mosquitto-b").stdout.lower(), delai=25, etiquette="mosquitto-b healthy")
        attendre_condition(lambda: b1.appeler("bus_status").get("connected"), delai=25, etiquette="reconnexion hub-b")
        recus_srv = _collecter_lot(b1, lot_srv, delai=30.0)
        doublons_srv = len(recus_srv) != len(lot_srv)
        if not doublons_srv:
            extra = [m for m in b1.appeler("agent_inbox", {"wait_seconds": 0.5, "limit": 50}).get("messages", []) if m.get("text") in lot_srv]
            doublons_srv = bool(extra)

        ok6 = (not doublons_p) and (not doublons_srv)
        resultats.append(Resultat(
            "Scénario 6", "Arrêt/relance passerelle puis mosquitto-b", "5+5 messages livrés sans perte ni doublon",
            f"Passerelle: {len(recus_p)}/5 (doublons={doublons_p}) ; mosquitto-b: {len(recus_srv)}/5 (doublons={doublons_srv})",
            time.monotonic() - t0, ok6,
        ))

        # --- Scénario 11 : ``admin deposer`` depuis zone-a avec le vrai Mosquitto ---
        t0 = time.monotonic()
        doc_prec = _signer_droits_sans_deposer("zone-a", "zone-b", "sortie", sujet="deposer-v1/*")
        rep_v1 = _admin_deposer(doc_prec, attendre=15)
        doc_neuf = _signer_droits_sans_deposer("zone-a", "zone-b", "sortie", sujet="deposer-v2/*")
        rep_neuf = _admin_deposer(doc_neuf, attendre=15)
        rep_ancien = _admin_deposer(doc_prec, attendre=15)

        assert _dc("stop", "connecteur-a").returncode == 0
        rep_sans_conn = _admin_deposer(doc_neuf, attendre=2)
        assert _dc("start", "connecteur-a").returncode == 0
        attendre_condition(lambda: "healthy" in _dc("ps", "connecteur-a").stdout.lower(), delai=25, etiquette="connecteur-a healthy")

        for c in (a1, a2):
            c.fermer()
        assert _dc("stop", "hub-a").returncode == 0
        rep_sans_hub = _admin_deposer(doc_neuf, attendre=2)

        ok_neuf = rep_v1.returncode == 0 and rep_neuf.returncode == 0 and "accepté par le connecteur" in rep_neuf.stdout
        ok_ancien = rep_ancien.returncode == 3 and "rien n'a changé" in rep_ancien.stdout
        ok_sans_conn = rep_sans_conn.returncode == 1 and "ON NE SAIT PAS" in rep_sans_conn.stdout
        ok_sans_hub = rep_sans_hub.returncode in (1, 78) and (
            "hub_indisponible" in rep_sans_hub.stderr or "ON NE SAIT PAS" in rep_sans_hub.stdout
        )
        ok11 = ok_neuf and ok_ancien and ok_sans_conn and ok_sans_hub
        resultats.append(Resultat(
            "Scénario 11",
            "admin deposer (neuf, ancien, pannes)",
            "neuf=0, ancien=3, sans connecteur=1 (ON NE SAIT PAS), sans hub=hub_indisponible",
            f"neuf={rep_neuf.returncode}, ancien={rep_ancien.returncode}, sans_conn={rep_sans_conn.returncode}, sans_hub={rep_sans_hub.returncode}",
            time.monotonic() - t0,
            ok11,
        ))
    finally:
        for c in clients:
            c.fermer()

    print("\n=== RÉSUMÉ E2 ===")
    print(f"{'Étape':<14} | {'Verdict':<6} | {'Durée':<7} | {'Observé'}")
    print("-" * 100)
    tout_ok = True
    for r in resultats:
        tout_ok = tout_ok and r.ok
        print(f"{r.nom:<14} | {'PASS' if r.ok else 'FAIL':<6} | {r.duree_s:5.2f}s | {r.observe}")
    return 0 if tout_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
