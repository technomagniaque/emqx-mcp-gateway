"""Scénarios E3 : rejeu (7), usurpation (8), arrêt/relance complet (9), vol/rendre (10) et série IPv6 seul."""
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
COMPOSE_IPV6 = ICI / "compose.ipv6.yml"
PROJET = "ensemble"


@dataclass
class Resultat:
    nom: str
    fait: str
    attendu: str
    observe: str
    duree_s: float
    ok: bool


def _dc(*args: str, ipv6_seul: bool = False, timeout: float = 90.0) -> subprocess.CompletedProcess[str]:
    fichiers = ["-f", str(COMPOSE)] + (["-f", str(COMPOSE_IPV6)] if ipv6_seul else [])
    return subprocess.run(
        ["nice", "-n", "10", "docker", "compose", "-p", PROJET, *fichiers, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _exec_admin_py(script: str, *args: str, ipv6_seul: bool = False) -> str:
    res = _dc("--profile", "outils", "run", "--rm", "-T", "admin", script, *args, ipv6_seul=ipv6_seul)
    if res.returncode != 0:
        raise RuntimeError(f"admin {script} {' '.join(args)} (code={res.returncode}) :\n{res.stdout}\n{res.stderr}")
    return res.stdout.strip()


def _deposer_reglages_et_configuration(*, ipv6_seul: bool = False) -> None:
    _exec_admin_py(
        "/app/essais/depot_temp.py", "zone-a",
        "reglages=/volumes/admin/travail/zone-a/documents/reglages-1.json",
        "configuration=/volumes/admin/travail/zone-a/documents/configuration-passerelle-1-1.json",
        ipv6_seul=ipv6_seul,
    )
    _exec_admin_py(
        "/app/essais/depot_temp.py", "zone-b",
        "reglages=/volumes/admin/travail/zone-b/documents/reglages-1.json",
        ipv6_seul=ipv6_seul,
    )


def _signer_et_deposer_droits(zone: str, avec: str, sens: str, *, sujet: str = "questions/*", ipv6_seul: bool = False) -> None:
    chemin = _exec_admin_py(
        "/app/essais/droits_admin_essai.py", zone, avec, "--sens", sens, "--sujet", sujet, ipv6_seul=ipv6_seul,
    ).splitlines()[-1]
    _exec_admin_py("/app/essais/depot_temp.py", zone, f"droits={chemin}", ipv6_seul=ipv6_seul)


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


def _connecter_hubs() -> tuple[ClientMcpServe, ClientMcpServe, ClientMcpServe, ClientMcpServe]:
    a1 = ClientMcpServe("ensemble-hub-a", "claude", "principal")
    a2 = ClientMcpServe("ensemble-hub-a", "agent", "temoin")
    b1 = ClientMcpServe("ensemble-hub-b", "claude", "principal")
    b2 = ClientMcpServe("ensemble-hub-b", "agent", "temoin")
    attendre_condition(lambda: a1.appeler("bus_status").get("connected") and b1.appeler("bus_status").get("connected"),
                       delai=20, etiquette="connexion hubs")
    for c in (a1, a2, b1, b2):
        c.appeler("agent_inbox", {"wait_seconds": 0, "limit": 100})
    return a1, a2, b1, b2


def _verifier_absence(recepteurs: list[ClientMcpServe], texte: str) -> None:
    for r in recepteurs:
        for m in r.appeler("agent_inbox", {"wait_seconds": 0.3, "limit": 50}).get("messages", []):
            if m.get("text") == texte:
                raise AssertionError(f"message inattendu reçu chez {r.conteneur}/{r.instance} : {m}")


def _executer_scenarios_7_a_10() -> list[Resultat]:
    resultats: list[Resultat] = []
    _deposer_reglages_et_configuration()
    _signer_et_deposer_droits("zone-a", "zone-b", "sortie")
    _signer_et_deposer_droits("zone-b", "zone-a", "entree")

    a1, a2, b1, b2 = _connecter_hubs()
    try:
        # S'assurer que l'accord initial est propagé
        _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e3-amorce")

        # --- Scénario 7 : rejeu manuel d'un même message ---
        t0 = time.monotonic()
        _exec_admin_py("/app/essais/rejeu_usurpation.py", "emettre",
                       "--texte", "e3-s7-unique", "--sauver", "/volumes/admin/travail/enveloppe-s7.json")
        attendre_condition(
            lambda: any(m.get("text") == "e3-s7-unique" for m in b1.appeler("agent_inbox", {"wait_seconds": 0.2, "limit": 50}).get("messages", [])),
            delai=15, etiquette="première livraison s7",
        )
        _exec_admin_py("/app/essais/rejeu_usurpation.py", "rejouer",
                       "--fichier", "/volumes/admin/travail/enveloppe-s7.json")
        _verifier_absence([b1, b2], "e3-s7-unique")
        logs_conn = _dc("logs", "--no-color", "connecteur-a").stdout
        rejeu_vu = "refus rejeu" in logs_conn
        resultats.append(Resultat(
            "Scénario 7", "Rejeu manuel d'un message signé", "Livré 1 fois ; rejeu refusé sans 2e livraison",
            f"1re livraison OK ; rejeu vu dans connecteur-a={rejeu_vu} ; aucune 2e livraison",
            time.monotonic() - t0, rejeu_vu,
        ))

        # --- Scénario 8 : usurpation d'un membre et d'une autre zone ---
        t0 = time.monotonic()
        u_membre = json.loads(_exec_admin_py("/app/essais/rejeu_usurpation.py", "usurper-membre").splitlines()[-1])
        u_acl = json.loads(_exec_admin_py("/app/essais/rejeu_usurpation.py", "usurper-acl").splitlines()[-1])
        u_zone = json.loads(_exec_admin_py("/app/essais/rejeu_usurpation.py", "usurper-zone").splitlines()[-1])
        _verifier_absence([b1, b2], "e3-s8-usurp-membre")
        _verifier_absence([b1, b2], "e3-s8-usurp-acl")
        _verifier_absence([a1, a2, b1, b2], "e3-s8-usurp-zone")
        acl_bloque = any(code != 0 for code in u_acl.get("pub_rc", []))
        ok8 = bool(u_membre.get("code")) and acl_bloque and bool(u_zone.get("code"))
        resultats.append(Resultat(
            "Scénario 8", "Usurpation membre, sujet ACL et zone", "Tous refusés",
            f"membre={u_membre.get('code')}, acl_rc={u_acl.get('pub_rc')}, zone={u_zone.get('code')}",
            time.monotonic() - t0, ok8,
        ))

        # --- Scénario 9 : tout éteindre, tout rallumer : même état, mêmes droits ---
        t0 = time.monotonic()
        for c in (a1, a2, b1, b2):
            c.fermer()
        assert _dc("stop").returncode == 0
        assert _dc("up", "-d", "--wait", "--wait-timeout", "45").returncode == 0
        a1, a2, b1, b2 = _connecter_hubs()
        msg9, n9 = _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e3-s9-apres")
        # Le rejeu de S7 doit rester refusé après redémarrage complet (SQLite persistant)
        _exec_admin_py("/app/essais/rejeu_usurpation.py", "rejouer",
                       "--fichier", "/volumes/admin/travail/enveloppe-s7.json")
        _verifier_absence([b1, b2], "e3-s7-unique")
        ok9 = msg9["zone"]["verifiee"] and ("refus rejeu" in _dc("logs", "--no-color", "connecteur-a").stdout)
        resultats.append(Resultat(
            "Scénario 9", "Arrêt et relance complets", "Mêmes droits et anti-rejeu conservés",
            f"Livré après redémarrage ({n9} essai) ; anti-rejeu conservé",
            time.monotonic() - t0, ok9,
        ))

        # --- Scénario 10 : vol du contrôleur principal de zone-a puis rendre ---
        t0 = time.monotonic()
        _signer_et_deposer_droits("zone-b", "zone-a", "entree", sujet="*")
        res_vol = json.loads(_exec_admin_py("/app/essais/vol_rendre_essai.py", "voler").splitlines()[-1])
        msg_vol, n_vol = _envoyer_jusqua_livraison(
            a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e3-s10-interim", sujet="interim/test",
        )
        res_rend = json.loads(_exec_admin_py("/app/essais/vol_rendre_essai.py", "rendre").splitlines()[-1])
        droits_rend_ok = bool(res_rend.get("droits_apres_rendre_ok"))
        n_rend = 0
        rendu_livre = False
        if droits_rend_ok:
            msg_rend, n_rend = _envoyer_jusqua_livraison(
                a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e3-s10-rendu", sujet="retour/test",
            )
            rendu_livre = bool(msg_rend["zone"]["verifiee"])
        ok10 = (
            bool(res_vol["vole_refuse_admin"])
            and bool(res_vol["vole_refuse_reseau"])
            and msg_vol["zone"]["verifiee"]
            and bool(res_rend["rendu"])
            and droits_rend_ok
            and rendu_livre
        )
        obs10 = (
            f"Volé refusé (admin={res_vol['vole_refuse_admin']}, réseau={res_vol['vole_refuse_reseau']}), "
            f"intérim livré ({n_vol}), rendu={res_rend['rendu']}, "
            + (f"droits post-rendu livrés ({n_rend})" if droits_rend_ok else f"échec droits post-rendu: {res_rend.get('erreur_droits')}")
        )
        resultats.append(Resultat(
            "Scénario 10", "Vol du principal puis rendre", "Volé refusé, successeur actif, puis rôle rendu au certificat neuf",
            obs10, time.monotonic() - t0, ok10,
        ))
    finally:
        for c in (a1, a2, b1, b2):
            c.fermer()
    return resultats


def _executer_serie_ipv6_seul() -> Resultat:
    t0 = time.monotonic()
    # Repartir sur une pile neuve en IPv6 seul
    _dc("--profile", "outils", "down", "-v", "--remove-orphans")
    _exec_admin_py("/app/essais/mise_en_place.py", ipv6_seul=True)
    up = _dc("up", "-d", "--wait", "--wait-timeout", "45", ipv6_seul=True)
    if up.returncode != 0:
        raise RuntimeError(f"démarrage IPv6 seul échoué :\n{up.stdout}\n{up.stderr}")

    code_py = (
        "import json, socket; "
        "out = {h: sorted({ai[0].name for ai in socket.getaddrinfo(h, 8883, type=socket.SOCK_STREAM)}) "
        "for h in ('ensemble-mosquitto-p', 'ensemble-mosquitto-a', 'ensemble-mosquitto-b')}; "
        "print(json.dumps(out))"
    )
    res_dns = _dc("--profile", "outils", "run", "--rm", "-T", "admin", "-c", code_py, ipv6_seul=True)
    if res_dns.returncode != 0:
        raise RuntimeError(f"contrôle DNS IPv6 seul :\n{res_dns.stderr}")
    familles = json.loads(res_dns.stdout)
    ipv6_strict = all(fams == ["AF_INET6"] for fams in familles.values())

    _deposer_reglages_et_configuration(ipv6_seul=True)
    _signer_et_deposer_droits("zone-a", "zone-b", "sortie", ipv6_seul=True)
    _signer_et_deposer_droits("zone-b", "zone-a", "entree", ipv6_seul=True)

    a1, a2, b1, b2 = _connecter_hubs()
    try:
        msg, n = _envoyer_jusqua_livraison(a1, b1, to="claude@serveur-b/principal", zone="zone-b", prefixe="e3-ipv6-seul")
        ok = ipv6_strict and msg["zone"]["verifiee"] and msg["zone"]["de"] == "claude@serveur-a/principal"
    finally:
        for c in (a1, a2, b1, b2):
            c.fermer()

    return Resultat(
        "IPv6 seul", "Réseaux IPv6 sans IPv4 + envoi A->B", "Uniquement AF_INET6 et livraison vérifiée",
        f"familles={json.dumps(familles)}, livré ({n} essai)",
        time.monotonic() - t0, ok,
    )


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "tous"
    resultats: list[Resultat] = []
    if mode in ("tous", "e3"):
        resultats.extend(_executer_scenarios_7_a_10())
    if mode in ("tous", "ipv6"):
        resultats.append(_executer_serie_ipv6_seul())

    print("\n=== RÉSUMÉ E3 ===")
    print(f"{'Étape':<14} | {'Verdict':<6} | {'Durée':<7} | {'Observé'}")
    print("-" * 100)
    tout_ok = True
    for r in resultats:
        tout_ok = tout_ok and r.ok
        print(f"{r.nom:<14} | {'PASS' if r.ok else 'FAIL':<6} | {r.duree_s:5.2f}s | {r.observe}")
    return 0 if tout_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
