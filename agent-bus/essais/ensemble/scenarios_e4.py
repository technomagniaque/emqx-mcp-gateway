"""Scénarios E4 : 12 (téléphone simulé), 13 (révocation téléphone), 14 (agent bloqué connecté), 15 (sous-contrôleur)."""
from __future__ import annotations

import json
import queue
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI))

from mcp_client import ClientMcpServe, attendre_condition  # noqa: E402
from scenarios_e2 import (  # noqa: E402
    _admin_deposer,
    _dc,
    _deposer_reglages_et_configuration,
    _exec_admin_py,
    _purger_boites,
    _signer_et_deposer_droits,
)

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


class ClientTelephoneServe:
    """Pilote une session MQTT persistante du téléphone simulé dans le réseau ``federation``."""

    def __init__(self, dossier_tel: str) -> None:
        self._proc = subprocess.Popen(
            [
                "nice", "-n", "10", "docker", "compose", "-p", PROJET, "-f", str(COMPOSE),
                "--profile", "outils", "run", "--rm", "-T", "admin",
                "/app/essais/telephone_essai.py", "session", "--dossier", dossier_tel,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._evenements: list[dict[str, Any]] = []
        self._verrou = threading.Lock()
        self._lecteur = threading.Thread(target=self._lire, daemon=True)
        self._lecteur.start()

    def _lire(self) -> None:
        assert self._proc.stdout is not None
        for ligne in self._proc.stdout:
            ligne = ligne.strip()
            if not ligne.startswith("{"):
                continue
            try:
                ev = json.loads(ligne)
            except json.JSONDecodeError:
                continue
            ev["host_t"] = time.monotonic()
            with self._verrou:
                self._evenements.append(ev)

    def evenements(self, depuis_idx: int = 0) -> tuple[int, list[dict[str, Any]]]:
        with self._verrou:
            return len(self._evenements), list(self._evenements[depuis_idx:])

    def envoyer(self, nature: str, vers: str, texte: str, *, sujet: str = "questions/materiel",
                zone_destination: str = "zone-a") -> str:
        assert self._proc.stdin is not None
        idx0, _ = self.evenements()
        req = {"cmd": "envoyer", "nature": nature, "vers": vers, "texte": texte, "sujet": sujet,
               "zone_destination": zone_destination}
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()

        def trouver():
            _, evs = self.evenements(idx0)
            for ev in evs:
                if ev.get("event") == "published":
                    return ev["id"]
            return None

        return attendre_condition(trouver, delai=10, etiquette=f"envoi téléphone {nature}")

    def attendre_avis(self, msg_id: str, delai: float = 15.0) -> dict[str, Any]:
        def chercher():
            _, evs = self.evenements()
            for ev in evs:
                if ev.get("event") != "message":
                    continue
                avis = ev.get("payload", {}).get("avis") or {}
                if avis.get("id") == msg_id and avis.get("code"):
                    return avis
            return None
        return attendre_condition(chercher, delai=delai, etiquette=f"avis téléphone pour {msg_id}")

    def fermer(self) -> None:
        if self._proc.poll() is None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.write(json.dumps({"cmd": "quitter"}) + "\n")
                    self._proc.stdin.flush()
                    self._proc.stdin.close()
                self._proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self._proc.kill()
                self._proc.wait(timeout=5)


def _attendre_reception_zone(client: ClientMcpServe, texte: str, *, nature: str | None = None,
                             delai: float = 20.0) -> dict[str, Any]:
    def chercher():
        rep = client.appeler("agent_inbox", {"wait_seconds": 0.2, "limit": 50})
        for m in rep.get("messages", []):
            z = m.get("zone") or {}
            if z.get("texte") == texte or m.get("text") == texte:
                if nature is not None and z.get("nature") != nature:
                    continue
                return m
        return None
    return attendre_condition(chercher, delai=delai, etiquette=f"réception {texte}")


def _exec_admin_depose_et_attend_inscription() -> None:
    """Attend que inscription ait ingéré /partage/documents.json (prêt)."""
    def pret() -> bool:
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
            "r = conn.getresponse(); body = json.loads(r.read().decode()); "
            "print(r.status, body.get('erreur'))",
        )
        # Quand exiger_pret() passe, /v1/invitation/ouvrir avec {} retourne 400 requete_invalide (et pas 500 erreur_interne)
        return res.returncode == 0 and "400" in res.stdout

    attendre_condition(pret, delai=20, etiquette="service inscription prêt (/partage/documents.json)")


def _scenario_12(a1: ClientMcpServe, b1: ClientMcpServe) -> tuple[Resultat, ClientTelephoneServe, str]:
    t0 = time.monotonic()
    _deposer_reglages_et_configuration()
    _exec_admin_depose_et_attend_inscription()

    # Droits internes zone-a autorisant agent + telephone + ordres (l'ordre du téléphone est d'abord bloqué faute de retenir+accorder)
    doc_droits = _exec_admin_py(
        "/app/essais/droits_admin_essai.py", "zone-a", "zone-a",
        "--sens", "sortie", "--types", "agent,telephone", "--ordres",
    ).splitlines()[-1]
    res_dep = _admin_deposer(doc_droits, attendre=15)
    if res_dep.returncode != 0:
        raise RuntimeError(f"admin deposer droits zone-a :\n{res_dep.stdout}\n{res_dep.stderr}")

    invite = _exec_admin_py(
        "/app/essais/telephone_admin_essai.py", "inviter", "zone-a",
        "--machine", "mobile-a1", "--vers", "/volumes/admin/travail/invite-a1.txt",
    ).splitlines()[-1]
    contenu_inv = _dc("--profile", "outils", "run", "--rm", "-T", "admin", "-c",
                      f"from pathlib import Path; print(Path({invite!r}).read_text())").stdout
    m_code = re.search(r"code\s*:\s*([A-Za-z0-9-]+)", contenu_inv)
    assert m_code, f"code introuvable dans {invite}:\n{contenu_inv}"
    code4 = m_code.group(1).replace("-", "")[:4]

    dossier_tel = "/volumes/admin/travail/telephones/mobile-a1"
    _exec_admin_py("/app/essais/telephone_essai.py", "inscrire", "--invite", invite, "--sortie", dossier_tel)

    cfg2 = _exec_admin_py("/app/essais/telephone_admin_essai.py", "configurer-telephone", "zone-a", "mobile-a1").splitlines()[-1]
    assert _admin_deposer(cfg2, attendre=15).returncode == 0

    # Attendre que passerelle applique la nouvelle configuration (telephone-mobile-a1)
    def tel_connecte() -> ClientTelephoneServe:
        c = ClientTelephoneServe(dossier_tel)
        try:
            attendre_condition(
                lambda: any(e.get("event") == "connect" for e in c.evenements()[1]),
                delai=10, etiquette="connexion mobile-a1",
            )
            return c
        except Exception:
            c.fermer()
            raise

    tel = attendre_condition(lambda: _essayer_connect(dossier_tel), delai=20, etiquette="admission mTLS mobile-a1")

    _purger_boites(a1, b1)
    # 1. Avant retenir/accorder : message donnee passe, ordre est refusé
    tel.envoyer("donnee", "claude@serveur-a/principal", "e4-s12-msg-avant")
    recu_msg = _attendre_reception_zone(a1, "e4-s12-msg-avant", nature="donnee")

    id_ordre_refuse = tel.envoyer("ordre", "claude@serveur-a/principal", "e4-s12-ordre-avant")
    avis_refus = tel.attendre_avis(id_ordre_refuse)
    for m in a1.appeler("agent_inbox", {"wait_seconds": 0.3, "limit": 50}).get("messages", []):
        if (m.get("zone") or {}).get("texte") == "e4-s12-ordre-avant":
            raise AssertionError("un ordre sans accord a été livré !")

    # 2. retenir --voir -> accorder (admin) -> retenir --confirmer -> admin deposer
    demande_acc = _exec_admin_py("/app/essais/telephone_admin_essai.py", "retenir-voir", "zone-a", code4).splitlines()[-1]
    accord = _exec_admin_py("/app/essais/telephone_admin_essai.py", "accorder", "zone-a", demande_acc).splitlines()[-1]
    cles_doc = _exec_admin_py("/app/essais/telephone_admin_essai.py", "retenir-confirmer", "zone-a", accord).splitlines()[-1]
    res_cles = _admin_deposer(cles_doc, attendre=15)
    if res_cles.returncode != 0:
        raise RuntimeError(f"admin deposer cles_ordres :\n{res_cles.stdout}\n{res_cles.stderr}")

    # 3. Après accord + dépôt : ordre passe (on réessaie en cas de court délai d'application sur passerelle)
    def ordre_livre():
        tel.envoyer("ordre", "claude@serveur-a/principal", "e4-s12-ordre-apres")
        try:
            return _attendre_reception_zone(a1, "e4-s12-ordre-apres", nature="ordre", delai=5.0)
        except TimeoutError:
            return None

    recu_ordre = attendre_condition(ordre_livre, delai=20, etiquette="livraison ordre après accord")
    res = Resultat(
        "Scénario 12",
        "Téléphone simulé (inscrire, retenir, accorder, deposer)",
        "Message OK ; ordre refusé avant accord puis livré après",
        f"Msg={recu_msg['zone']['nature']}, avant_accord={avis_refus['code']}, ordre_apres={recu_ordre['zone']['nature']}",
        time.monotonic() - t0,
        True,
    )
    return res, tel, dossier_tel


def _essayer_connect(dossier_tel: str) -> ClientTelephoneServe | None:
    c = ClientTelephoneServe(dossier_tel)
    try:
        attendre_condition(lambda: any(e.get("event") == "connect" for e in c.evenements()[1]),
                           delai=4.0, etiquette="connect tel")
        return c
    except TimeoutError:
        c.fermer()
        return None


def _scenario_13(tel: ClientTelephoneServe, dossier_tel: str, a1: ClientMcpServe, b1: ClientMcpServe) -> Resultat:
    # Assurer les droits A->B pour vérifier la reconnexion de la fédération après redémarrage mosquitto-p
    _signer_et_deposer_droits("zone-a", "zone-b", "sortie")
    _signer_et_deposer_droits("zone-b", "zone-a", "entree")

    t0 = time.monotonic()
    idx_avant, _ = tel.evenements()
    rev_doc = _exec_admin_py(
        "/app/essais/telephone_admin_essai.py", "revoquer", "zone-a", f"{dossier_tel}/tls.crt",
    ).splitlines()[-1]
    res_dep = _admin_deposer(rev_doc, attendre=15)
    if res_dep.returncode != 0:
        raise RuntimeError(f"admin deposer revocations :\n{res_dep.stdout}\n{res_dep.stderr}")

    ev_deco = attendre_condition(
        lambda: next((e for e in tel.evenements(idx_avant)[1] if e.get("event") == "disconnect"), None),
        delai=25, etiquette="coupure du téléphone révoqué",
    )
    delai_coupure = ev_deco["host_t"] - t0

    # Vérifier que la sonde mTLS échoue et que la session ne se reconnecte jamais
    sonde = json.loads(_exec_admin_py("/app/essais/telephone_essai.py", "sonder", "--dossier", dossier_tel).splitlines()[-1])
    assert not sonde["accepte"], f"le téléphone révoqué s'est encore connecté : {sonde}"
    idx_apres, evs_apres = tel.evenements(idx_avant)
    assert not any(e.get("event") == "connect" for e in evs_apres), f"téléphone reconnecté après révocation : {evs_apres}"

    # Vérifier que les autres membres (connecteur-a, passerelle, connecteur-b) se reconnectent et livrent A->B
    _purger_boites(b1)
    def a_vers_b_passe():
        texte = f"e4-s13-temoin-{int(time.monotonic()*1000)}"
        a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": texte, "zone": "zone-b", "sujet": "questions/materiel"})
        try:
            _attendre_reception_zone(b1, texte, delai=6.0)
            return texte
        except TimeoutError:
            return None

    attendre_condition(a_vers_b_passe, delai=25, etiquette="reconnexion fédération A->B")
    delai_retabli = time.monotonic() - t0
    return Resultat(
        "Scénario 13",
        "Révocation du téléphone pendant connexion active",
        "Coupé, reconnexion impossible, fédération rétablie",
        f"coupé={delai_coupure:.2f}s, sonde_rejet={sonde.get('erreur', 'refus')[:36]}, fédération_ok={delai_retabli:.2f}s",
        time.monotonic() - t0,
        True,
    )


def _scenario_14(a1: ClientMcpServe, b1: ClientMcpServe) -> Resultat:
    t0 = time.monotonic()
    up_e2 = _dc("--profile", "e2", "up", "-d", "--wait", "--wait-timeout", "30")
    if up_e2.returncode != 0:
        raise RuntimeError(f"démarrage hub-a2 :\n{up_e2.stdout}\n{up_e2.stderr}")
    p_ancien = ClientMcpServe("ensemble-hub-a2", "claude", "principal")
    try:
        attendre_condition(lambda: p_ancien.appeler("bus_status").get("connected"), delai=15, etiquette="hub-a2 connecté")
        _purger_boites(a1, p_ancien, b1)

        # Témoin avant blocage dans zone-a (envoi direct local sur mosquitto-a)
        a1.appeler("agent_send", {"to": "claude@poste-a/principal", "text": "e4-s14-avant"})
        _attendre_reception_zone(p_ancien, "e4-s14-avant", delai=10.0)

        pid_avant = _dc("exec", "-T", "mosquitto-a", "cat", "/srv/mosquitto/mosquitto.pid").stdout.strip()
        assert pid_avant.isdigit() and int(pid_avant) > 1

        doc_bloq = _exec_admin_py("/app/essais/identifiants_admin_essai.py", "bloquer", "zone-a", "poste-a").splitlines()[-1]
        assert _admin_deposer(doc_bloq, attendre=15).returncode == 0

        # Attendre que entree-a pose `user agent-poste-a` + `topic deny #` et fasse un SIGHUP
        def acl_a_jour() -> bool:
            acl = _dc("exec", "-T", "mosquitto-a", "cat", "/srv/mosquitto/acl").stdout
            return "user agent-poste-a\ntopic deny #" in acl

        attendre_condition(acl_a_jour, delai=20, etiquette="ACL entree-a poste-a")
        # Laisser entree-a envoyer le SIGHUP dans le même tour (ou tour suivant <= 5s)
        attendre_condition(
            lambda: "machines sans accès au serveur de zone-a : poste-a" in _dc("logs", "--no-color", "entree-a").stdout,
            delai=10, etiquette="log SIGHUP entree-a",
        )

        pid_apres = _dc("exec", "-T", "mosquitto-a", "cat", "/srv/mosquitto/mosquitto.pid").stdout.strip()
        assert pid_avant == pid_apres, f"mosquitto-a a redémarré ({pid_avant} -> {pid_apres}) au lieu d'un SIGHUP"
        assert a1.appeler("bus_status").get("connected"), "hub-a a été déconnecté lors du blocage de poste-a"

        # Vérifier que poste-a (déjà connecté) ne lit plus rien de nouveau, et que a1 continue sans coupure
        a1.appeler("agent_send", {"to": "claude@poste-a/principal", "text": "e4-s14-apres-blocage"})
        a1.appeler("agent_send", {"to": "claude@serveur-b/principal", "text": "e4-s14-a-toujours-actif", "zone": "zone-b", "sujet": "questions/materiel"})
        _attendre_reception_zone(b1, "e4-s14-a-toujours-actif", delai=15.0)
        recus = p_ancien.appeler("agent_inbox", {"wait_seconds": 1.0, "limit": 50}).get("messages", [])
        if any((m.get("text") == "e4-s14-apres-blocage") or ((m.get("zone") or {}).get("texte") == "e4-s14-apres-blocage") for m in recus):
            raise AssertionError("agent bloqué déjà connecté a encore reçu un message !")

        return Resultat(
            "Scénario 14",
            "Agent bloqué dans sa zone, déjà connecté",
            "Ne lit plus rien ; autres non coupés (SIGHUP seul)",
            f"pid={pid_avant} inchangé, hub-a connecté=True, poste-a 0 reçu après blocage, A->B OK",
            time.monotonic() - t0,
            True,
        )
    finally:
        p_ancien.fermer()


def _scenario_15() -> Resultat:
    t0 = time.monotonic()
    doc_att = _exec_admin_py(
        "/app/essais/telephone_admin_essai.py", "attribuer", "zone-a", "relais-a",
        "--telephone", "mobile-r1", "--agent", "bot-r1",
    ).splitlines()[-1]
    res_dep = _admin_deposer(doc_att, attendre=15)
    if res_dep.returncode != 0:
        raise RuntimeError(f"admin deposer attributions :\n{res_dep.stdout}\n{res_dep.stderr}")

    # 1. Invitation autorisée par le sous-contrôleur (on attend l'ingestion par inscription <= 6s)
    def inviter_permis() -> str | None:
        res = _dc(
            "--profile", "outils", "run", "--rm", "-T", "admin",
            "/app/essais/telephone_admin_essai.py", "inviter", "zone-a",
            "--machine", "mobile-r1", "--identite", "relais-a", "--genre", "claude",
            "--vers", "/volumes/admin/travail/invite-relais-ok.txt",
        )
        return res.stdout.strip() if res.returncode == 0 else None

    invite_ok = attendre_condition(inviter_permis, delai=20, etiquette="invitation par sous-contrôleur dans sa liste")

    # 2. Invitation hors de sa liste -> refusée
    res_hors = _dc(
        "--profile", "outils", "run", "--rm", "-T", "admin",
        "/app/essais/telephone_admin_essai.py", "inviter", "zone-a",
        "--machine", "mobile-hors", "--identite", "relais-a", "--genre", "claude",
        "--vers", "/volumes/admin/travail/invite-relais-hors.txt",
    )
    assert res_hors.returncode != 0, "invitation hors liste acceptée à tort !"
    msg_err = (res_hors.stdout + res_hors.stderr).strip().splitlines()[-1]

    return Resultat(
        "Scénario 15",
        "Sous-contrôleur : attribuer + inviter",
        "Liste permise OK ; hors liste refusé",
        f"mobile-r1 OK ({Path(invite_ok).name}), hors liste refusé ({msg_err[:45]})",
        time.monotonic() - t0,
        True,
    )


def main() -> int:
    a1 = ClientMcpServe("ensemble-hub-a", "claude", "principal")
    b1 = ClientMcpServe("ensemble-hub-b", "claude", "principal")
    tel: ClientTelephoneServe | None = None
    resultats: list[Resultat] = []
    try:
        attendre_condition(lambda: a1.appeler("bus_status").get("connected"), delai=15, etiquette="hub-a")
        attendre_condition(lambda: b1.appeler("bus_status").get("connected"), delai=15, etiquette="hub-b")

        r12, tel, dossier_tel = _scenario_12(a1, b1)
        resultats.append(r12)
        resultats.append(_scenario_13(tel, dossier_tel, a1, b1))
        resultats.append(_scenario_14(a1, b1))
        resultats.append(_scenario_15())
    finally:
        if tel is not None:
            tel.fermer()
        a1.fermer()
        b1.fermer()

    print("\n=== RÉSUMÉ E4 ===")
    print(f"{'Étape':14} | {'Verdict':6} | {'Durée':7} | Observé")
    print("-" * 100)
    for r in resultats:
        verdict = "PASS" if r.ok else "FAIL"
        print(f"{r.nom:14} | {verdict:6} | {r.duree_s:5.2f}s | {r.observe}")
    return 0 if all(r.ok for r in resultats) else 1


if __name__ == "__main__":
    raise SystemExit(main())
