"""Scénarios E1 : dépôt initial, contrôle double pile, scénarios 1 et 2."""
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


def _dc(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["nice", "-n", "10", "docker", "compose", "-p", PROJET, "-f", str(COMPOSE), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _exec_admin_py(script: str, *args: str) -> str:
    res = _dc("--profile", "outils", "run", "--rm", "-T", "admin", script, *args)
    if res.returncode != 0:
        raise RuntimeError(f"admin {script} {' '.join(args)} (code={res.returncode}) :\n{res.stdout}\n{res.stderr}")
    return res.stdout


def _verifier_double_pile() -> Resultat:
    t0 = time.monotonic()
    code_py = (
        "import json, socket; "
        "out = {h: sorted({ai[0].name for ai in socket.getaddrinfo(h, 8883, type=socket.SOCK_STREAM)}) "
        "for h in ('ensemble-mosquitto-p', 'ensemble-mosquitto-a', 'ensemble-mosquitto-b')}; "
        "print(json.dumps(out))"
    )
    res = _dc("--profile", "outils", "run", "--rm", "-T", "admin", "-c", code_py)
    if res.returncode != 0:
        raise RuntimeError(f"vérification double pile échouée :\n{res.stderr}")
    familles = json.loads(res.stdout)
    manquants = [h for h, fams in familles.items() if not ("AF_INET" in fams and "AF_INET6" in fams)]
    ok = not manquants
    return Resultat(
        nom="Double pile",
        fait="Résolution DNS vers mosquitto-{p,a,b} depuis les réseaux internes",
        attendu="AF_INET et AF_INET6 présents pour les 3 serveurs",
        observe=json.dumps(familles, ensure_ascii=False),
        duree_s=time.monotonic() - t0,
        ok=ok,
    )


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


def _signer_et_deposer_droits(zone: str, avec: str) -> None:
    _exec_admin_py("/app/essais/droits_admin_essai.py", zone, avec)
    _exec_admin_py(
        "/app/essais/depot_temp.py", zone,
        f"droits=/volumes/admin/travail/{zone}/documents/droits-{avec}-1.json",
    )


def _purger_boites(*clients: ClientMcpServe) -> None:
    for c in clients:
        c.appeler("agent_inbox", {"wait_seconds": 0, "limit": 100})


def _attendre_refus(emetteur: ClientMcpServe, msg_id: str, delai: float = 15.0) -> dict:
    def chercher():
        rep = emetteur.appeler("agent_inbox", {"wait_seconds": 0.5, "limit": 50})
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


def main() -> int:
    resultats: list[Resultat] = []
    a1 = a2 = b1 = b2 = None
    try:
        resultats.append(_verifier_double_pile())
        _deposer_reglages_et_configuration()

        a1 = ClientMcpServe("ensemble-hub-a", "claude", "principal")
        a2 = ClientMcpServe("ensemble-hub-a", "agent", "temoin")
        b1 = ClientMcpServe("ensemble-hub-b", "claude", "principal")
        b2 = ClientMcpServe("ensemble-hub-b", "agent", "temoin")

        # Attendre que les hubs soient connectés et voient leur connexion active
        attendre_condition(lambda: a1.appeler("bus_status").get("connected") and b1.appeler("bus_status").get("connected"),
                           delai=15, etiquette="connexion des hubs")
        _purger_boites(a1, a2, b1, b2)

        # --- Scénario 1 : sans droit signé ---
        t0 = time.monotonic()
        envoi1 = a1.appeler("agent_send", {
            "to": "claude@serveur-b/principal",
            "text": "e1-sans-droit",
            "zone": "zone-b",
            "sujet": "questions/materiel",
        })
        refus1 = _attendre_refus(a1, envoi1["id"])
        _verifier_absence([b1, b2], "e1-sans-droit")
        avis1 = refus1["zone"]["avis"]
        resultats.append(Resultat(
            nom="Scénario 1",
            fait="Envoi A -> B sans droit signé",
            attendu="Rien reçu en B ; refus clair pour l'expéditeur",
            observe=f"Refus ({avis1['code']}, definitif={avis1['definitif']}) : {refus1['text']} ; rien en B",
            duree_s=time.monotonic() - t0,
            ok=bool(avis1["code"]),
        ))

        # --- Scénario 2a : droit signé d'un seul côté (zone-a) ---
        t0 = time.monotonic()
        _signer_et_deposer_droits("zone-a", "zone-b")
        envoi2a = a1.appeler("agent_send", {
            "to": "claude@serveur-b/principal",
            "text": "e1-moitie-accord",
            "zone": "zone-b",
            "sujet": "questions/materiel",
        })
        refus2a = _attendre_refus(a1, envoi2a["id"])
        _verifier_absence([b1, b2], "e1-moitie-accord")
        avis2a = refus2a["zone"]["avis"]
        resultats.append(Resultat(
            nom="Scénario 2a",
            fait="Droit signé par zone-a seule, puis envoi A -> B",
            attendu="Toujours refusé ; rien reçu en B",
            observe=f"Refus ({avis2a['code']}, definitif={avis2a['definitif']}) : {refus2a['text']} ; rien en B",
            duree_s=time.monotonic() - t0,
            ok=bool(avis2a["code"]),
        ))

        # --- Scénario 2b : droit signé des deux côtés ---
        t0 = time.monotonic()
        _signer_et_deposer_droits("zone-b", "zone-a")
        # Laisser la remise se propager entre zone-b, passerelle-1 et zone-a via retry/envoi conditionnel :
        # On vérifie que la première tentative ou la propagation aboutit sans erreur fatale
        recu = None
        fin_2b = time.monotonic() + 20.0
        n_essai = 0
        while time.monotonic() < fin_2b:
            n_essai += 1
            texte = f"e1-accord-complet-{n_essai}"
            res_envoi = a1.appeler("agent_send", {
                "to": "claude@serveur-b/principal",
                "text": texte,
                "zone": "zone-b",
                "sujet": "questions/materiel",
            })
            # Attendre soit la livraison chez b1, soit un refus chez a1 (remise encore en vol)
            debut_tour = time.monotonic()
            while time.monotonic() - debut_tour < 5.0:
                boite_b1 = b1.appeler("agent_inbox", {"wait_seconds": 0.2, "limit": 50}).get("messages", [])
                corresp = [m for m in boite_b1 if m.get("text") == texte]
                if corresp:
                    recu = (corresp, texte)
                    break
                boite_a1 = a1.appeler("agent_inbox", {"wait_seconds": 0, "limit": 50}).get("messages", [])
                if any((m.get("zone") or {}).get("avis", {}).get("id") == res_envoi["id"] for m in boite_a1):
                    break
            if recu is not None:
                break
        if recu is None:
            raise TimeoutError("aucun message livré après accord des deux côtés")

        corresp, texte_livre = recu
        assert len(corresp) == 1, f"reçu {len(corresp)} fois au lieu d'une"
        msg = corresp[0]
        # Vérifier l'absence de doublon chez b1 et chez l'agent témoin b2
        extra_b1 = [m for m in b1.appeler("agent_inbox", {"wait_seconds": 0.3, "limit": 50}).get("messages", []) if m.get("text") == texte_livre]
        extra_b2 = [m for m in b2.appeler("agent_inbox", {"wait_seconds": 0, "limit": 50}).get("messages", []) if m.get("text") == texte_livre]
        assert not extra_b1 and not extra_b2, "doublon ou fuite vers agent témoin"
        z = msg["zone"]
        ok_meta = (
            z.get("verifiee") is True
            and z.get("de") == "claude@serveur-a/principal"
            and z.get("zone_origine") == "zone-a"
            and z.get("chemin") == ["organisation-a/connecteur-zone-a", "organisation-a/passerelle-1"]
        )
        resultats.append(Resultat(
            nom="Scénario 2b",
            fait="Droit signé des deux côtés, envoi A -> B",
            attendu="Livré 1 seule fois à claude@serveur-b/principal avec zone.verifiee et auteur exact",
            observe=f"Livré en {n_essai} essai(s), de={z.get('de')}, chemin={z.get('chemin')}",
            duree_s=time.monotonic() - t0,
            ok=ok_meta,
        ))
    finally:
        for c in (a1, a2, b1, b2):
            if c is not None:
                c.fermer()

    print("\n=== RÉSUMÉ E1 ===")
    print(f"{'Étape':<14} | {'Verdict':<6} | {'Durée':<7} | {'Observé'}")
    print("-" * 90)
    tout_ok = True
    for r in resultats:
        tout_ok = tout_ok and r.ok
        print(f"{r.nom:<14} | {'PASS' if r.ok else 'FAIL':<6} | {r.duree_s:5.2f}s | {r.observe}")
    return 0 if tout_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
