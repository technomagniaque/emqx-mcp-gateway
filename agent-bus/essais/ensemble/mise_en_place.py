"""Mise en place complète de la topologie E1 par les vraies commandes ``admin``."""
from __future__ import annotations

import json
import os
import re
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pty_admin import admin_sans_tty, lancer_admin

VOL = Path("/volumes")
ADM = VOL / "admin" / "travail"
EMPREINTE_RE = re.compile(r"--confirmer\s+([0-9a-f]{64})")
APP_TEST = "org.exemple.agentbus"
APP_EMPREINTE = "5a" * 32


def _generer_racine_attestation(dossier: Path) -> Path:
    """Crée une racine et une clé Android d'essai synthétiques (EC P-384)."""
    dossier.mkdir(parents=True, exist_ok=True)
    os.chmod(dossier, 0o700)
    maintenant = datetime.now(timezone.utc)
    cle = ec.generate_private_key(ec.SECP384R1())
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "racine-attestation-essai")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(nom)
        .issuer_name(nom)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(maintenant - timedelta(days=30))
        .not_valid_after(maintenant + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, False, False, False), critical=True)
        .sign(cle, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    cle_pem = cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (dossier / "racine.crt").write_bytes(pem)
    (dossier / "racine.cle").write_bytes(cle_pem)
    os.chmod(dossier / "racine.crt", 0o600)
    os.chmod(dossier / "racine.cle", 0o600)
    return dossier / "racine.crt"


def _exiger(code: int, etiquette: str, detail: str) -> None:
    if code != 0:
        raise RuntimeError(f"{etiquette} a échoué (code={code}) :\n{detail}")


def _copier_demandes(src_identite: Path, dst_usb: Path, motif: str = "*.demande") -> None:
    dst_usb.mkdir(parents=True, exist_ok=True)
    for f in (src_identite / "a-certifier").glob(motif):
        shutil.copy2(f, dst_usb / f.name)


def _copier_certificats_rendus(src_usb: Path, dst_identite: Path) -> None:
    # Copie uniquement les .crt rendus (sans aucune clé) dans un sous-dossier propre pour installer
    cible = dst_identite / "rendu"
    cible.mkdir(parents=True, exist_ok=True)
    for f in src_usb.glob("*.crt"):
        shutil.copy2(f, cible / f.name)


def _fusionner_confiance(chemins: list[Path], sorties: list[Path]) -> None:
    """Fusionne les sections publiques ``organisations`` et ``zones`` des deux zones."""
    base = {"v": 1, "organisations": {}, "zones": {}, "certificats_revoques": []}
    for p in chemins:
        obj = json.loads(p.read_text(encoding="utf-8"))
        base["organisations"].update(obj["organisations"])
        base["zones"].update(obj["zones"])
    texte = json.dumps(base, ensure_ascii=False, indent=2) + "\n"
    for s in sorties:
        s.write_text(texte, encoding="utf-8")
        os.chmod(s, 0o600)


def _copier_arbre(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    for p in [dst, *dst.rglob("*")]:
        os.chmod(p, 0o700 if p.is_dir() else 0o600)


def _preparer_hub(identite: Path, cn_agent: str, hote_agent: str, hote_mqtt: str, zone_fqn: str,
                  connecteur_cn: str, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for src_nom, dst_nom in (("organisation.crt", "organisation.crt"),
                             (f"{cn_agent}.crt", f"{cn_agent}.crt"),
                             (f"{cn_agent}.cle", f"{cn_agent}.cle")):
        cible = dst / dst_nom
        shutil.copy2(identite / src_nom, cible)
        os.chmod(cible, 0o600)
    env_txt = "\n".join([
        f"MQTT_HOST={hote_mqtt}",
        "MQTT_PORT=8883",
        f"AGENT_HOST={hote_agent}",
        "AGENT_KIND=agent",
        f"MQTT_USERNAME={cn_agent}",
        "MQTT_CA_FILE=/srv/organisation.crt",
        f"MQTT_CERT_FILE=/srv/{cn_agent}.crt",
        f"MQTT_KEY_FILE=/srv/{cn_agent}.cle",
        "MQTT_TLS_CHECK_HOSTNAME=false",
        f"MQTT_AGENT_BUS_CONNECTEURS={connecteur_cn}",
        f"MQTT_AGENT_BUS_ZONE={zone_fqn}",
        "MQTT_AGENT_BUS_AUDIT_LOG=/tmp/audit.jsonl",
    ]) + "\n"
    env_path = dst / "hub.env"
    env_path.write_text(env_txt, encoding="utf-8")
    os.chmod(env_path, 0o600)


def main() -> int:
    ADM.mkdir(parents=True, exist_ok=True)
    os.chmod(ADM, 0o700)
    phrases: dict[str, str] = {}

    # 1. Créer les deux organisations + vérifier une copie de chaque
    for org in ("organisation-a", "organisation-b"):
        suf = org[-1]
        c1, c2 = ADM / f"org-{suf}-1", ADM / f"org-{suf}-2"
        code, out, phr = lancer_admin(["creer-organisation", "--nom", org, "--dossier", str(c1), "--copie", str(c2)],
                                      capturer_phrase=True)
        _exiger(code, f"creer-organisation {org}", out)
        assert phr, f"phrase non capturée pour {org}"
        phrases[f"org-{suf}"] = phr
        code, out, _ = lancer_admin(["verifier-copie", str(c1)], phrases={"organisation": phr})
        _exiger(code, f"verifier-copie {org}", out)

    # 2. Créer les deux zones puis fusionner confiance.json (certificats publics uniquement)
    for z, org, ctrl in (("zone-a", "organisation-a", "claude@serveur-a"),
                         ("zone-b", "organisation-b", "claude@serveur-b")):
        suf = z[-1]
        code, out, err = admin_sans_tty(["creer-zone", z, "--autorites", str(ADM / f"org-{suf}-1"),
                                         "--criticite", "critique", "--controleur", ctrl,
                                         "--dossier", str(ADM / z)])
        _exiger(code, f"creer-zone {z}", out + err)

    _fusionner_confiance(
        [ADM / "zone-a" / "confiance.json", ADM / "zone-b" / "confiance.json"],
        [ADM / "zone-a" / "confiance.json", ADM / "zone-b" / "confiance.json", ADM / "confiance-commune.json"],
    )

    # 3. Créer les clés d'administrateur à phrase (admin-a, admin-b)
    for suf in ("a", "b"):
        code, out, phr = lancer_admin(["creer-cle", f"admin-{suf}", "--genre", "phrase",
                                       "--dossier", str(ADM / f"adm-{suf}")], capturer_phrase=True)
        _exiger(code, f"creer-cle admin-{suf}", out)
        assert phr
        phrases[f"admin-{suf}"] = phr

    # 4. Demandes d'identités (demander)
    id_dir = ADM / "id"
    id_dir.mkdir(mode=0o700, exist_ok=True)
    demandes_a = [
        ("passerelle-1", ["passerelle", "1", "--adresse", "ensemble-mosquitto-p", "--adresse", "localhost"], False),
        ("serveur-a", ["serveur-de-zone", "zone-a", "--adresse", "ensemble-mosquitto-a", "--adresse", "localhost"], False),
        ("connecteur-a", ["connecteur", "zone-a"], False),
        ("controleur-a", ["controleur", "zone-a"], False),
        ("agent-a", ["agent", "serveur-a"], False),
        ("agent-poste-a", ["agent", "poste-a"], False),
        ("agent-rejeu-a", ["agent", "rejeu-a"], False),
        ("relais-a", ["souscontroleur", "relais-a"], False),
        ("secours-a", ["secours", "organisation-a"], True),
    ]
    demandes_b = [
        ("serveur-b", ["serveur-de-zone", "zone-b", "--adresse", "ensemble-mosquitto-b", "--adresse", "localhost"], False),
        ("connecteur-b", ["connecteur", "zone-b"], False),
        ("controleur-b", ["controleur", "zone-b"], False),
        ("agent-b", ["agent", "serveur-b"], False),
        ("secours-b", ["secours", "organisation-b"], True),
    ]

    for suf, liste in (("a", demandes_a), ("b", demandes_b)):
        usb = ADM / f"usb-cert-{suf}"
        for nom, cmd, besoin_tty in liste:
            d = id_dir / nom
            if besoin_tty:
                code, out, phr = lancer_admin(["demander", *cmd, "--dossier", str(d)], capturer_phrase=True)
                _exiger(code, f"demander {nom}", out)
                assert phr
                phrases[nom] = phr
            else:
                code, out, err = admin_sans_tty(["demander", *cmd, "--dossier", str(d)])
                _exiger(code, f"demander {nom}", out + err)
            _copier_demandes(d, usb)

        code, out, _ = lancer_admin(["certifier", str(usb), "--autorites", str(ADM / f"org-{suf}-1")],
                                      phrases={"organisation": phrases[f"org-{suf}"]})
        _exiger(code, f"certifier org-{suf}", out)

        for nom, _, _ in liste:
            d = id_dir / nom
            _copier_certificats_rendus(usb, d)
            code, out, err = admin_sans_tty(["installer", str(d / "rendu"), "--dossier", str(d)])
            _exiger(code, f"installer {nom}", out + err)

    # 5. Liens vers organisation-a/passerelle-1
    usb_liens = ADM / "usb-liens"
    for nom in ("passerelle-1", "connecteur-a", "connecteur-b"):
        d = id_dir / nom
        code, out, err = admin_sans_tty(["demander-lien", "organisation-a/passerelle-1", "--dossier", str(d)])
        _exiger(code, f"demander-lien {nom}", out + err)
        usb_liens.mkdir(parents=True, exist_ok=True)
        for f in (d / "liens-a-certifier").glob("*.demande"):
            shutil.copy2(f, usb_liens / f.name)

    code, out, _ = lancer_admin(
        ["certifier-liens", str(usb_liens), "--autorites", str(ADM / "org-a-1"), "--copie", str(ADM / "org-a-2")],
        phrases={"organisation": phrases["org-a"], "liens": phrases["org-a"]},
    )
    _exiger(code, "certifier-liens", out)

    for nom in ("passerelle-1", "connecteur-a", "connecteur-b"):
        d = id_dir / nom
        args = ["installer-lien", str(usb_liens), "--dossier", str(d)]
        if nom == "connecteur-b":
            args += ["--confiance", str(ADM / "confiance-commune.json")]
        code, out, err = admin_sans_tty(args)
        _exiger(code, f"installer-lien {nom}", out + err)

    # 6. Préparation des dossiers de services (preparer) + vérification (verifier)
    racines_pem = _generer_racine_attestation(ADM / "attestation-essai")
    voyage_dir = ADM / "voyage-appareils"
    code, out, phr_voyage = lancer_admin(
        ["confier-appareils", "--autorites", str(ADM / "org-a-1"), "--vers", str(voyage_dir)],
        phrases={"organisation": phrases["org-a"]},
        capturer_phrase=True,
    )
    _exiger(code, "confier-appareils", out)
    assert phr_voyage, "phrase de voyage non capturée pour confier-appareils"

    prep = ADM / "prep"
    prep.mkdir(mode=0o700, exist_ok=True)
    preparations = [
        (["passerelle", "1", "--dossier", str(id_dir / "passerelle-1"),
          "--confiance", str(ADM / "confiance-commune.json"), "--sortie", str(prep / "passerelle"),
          "--final", "/srv", "--base", "/srv/passerelle.db", "--port", "8883",
          "--hote", "ensemble-mosquitto-p", "--gestion", "zone-a",
          "--inscription", "/partage/documents.json", "--port-telephones", "8884"], "prep passerelle"),
        (["serveur-de-zone", "zone-a", "--dossier", str(id_dir / "serveur-a"),
          "--confiance", str(ADM / "zone-a" / "confiance.json"), "--sortie", str(prep / "srv-a"),
          "--final", "/srv", "--port", "8883", "--machine", "serveur-a", "--machine", "poste-a", "--machine", "rejeu-a",
          "--entree", "/partage/documents.json"], "prep srv-a"),
        (["connecteur", "zone-a", "--dossier", str(id_dir / "connecteur-a"),
          "--confiance", str(ADM / "zone-a" / "confiance.json"), "--sortie", str(prep / "conn-a"),
          "--final", "/srv", "--base", "/srv/connecteur.db", "--serveur", "ensemble-mosquitto-a:8883",
          "--passerelle", "organisation-a/passerelle-1=ensemble-mosquitto-p:8883",
          "--entree", "/partage/documents.json"], "prep conn-a"),
        (["serveur-de-zone", "zone-b", "--dossier", str(id_dir / "serveur-b"),
          "--confiance", str(ADM / "zone-b" / "confiance.json"), "--sortie", str(prep / "srv-b"),
          "--final", "/srv", "--port", "8883", "--machine", "serveur-b"], "prep srv-b"),
        (["connecteur", "zone-b", "--dossier", str(id_dir / "connecteur-b"),
          "--confiance", str(ADM / "zone-b" / "confiance.json"), "--sortie", str(prep / "conn-b"),
          "--final", "/srv", "--base", "/srv/connecteur.db", "--serveur", "ensemble-mosquitto-b:8883",
          "--passerelle", "organisation-a/passerelle-1=ensemble-mosquitto-p:8883"], "prep conn-b"),
    ]
    for cmd, etiquette in preparations:
        code, out, err = admin_sans_tty(["preparer", *cmd])
        _exiger(code, etiquette, out + err)

    code, out, _ = lancer_admin(
        ["preparer", "inscription", "1", "--dossier", str(id_dir / "passerelle-1"),
         "--confiance", str(ADM / "confiance-commune.json"), "--sortie", str(prep / "inscription"),
         "--final", "/srv/inscription", "--port", "8443", "--base", "/srv/inscription.db",
         "--inscription", "/partage/documents.json", "--autorite", str(voyage_dir),
         "--nom-serveur", "ensemble-inscription", "--nom-serveur", "localhost",
         "--acces", "ensemble-mosquitto-p:8884",
         "--application", f"{APP_TEST}={APP_EMPREINTE}",
         "--racines", str(racines_pem)],
        phrases={"voyage": phr_voyage},
    )
    _exiger(code, "prep inscription", out)

    _copier_arbre(prep / "passerelle" / "passerelle", VOL / "passerelle" / "passerelle")
    _copier_arbre(prep / "passerelle" / "mosquitto", VOL / "mosquitto-p" / "mosquitto")
    _copier_arbre(prep / "inscription" / "inscription", VOL / "inscription" / "inscription")
    _copier_arbre(prep / "srv-a" / "mosquitto", VOL / "mosquitto-a" / "mosquitto")
    _copier_arbre(prep / "conn-a" / "connecteur", VOL / "connecteur-a" / "connecteur")
    _copier_arbre(prep / "srv-b" / "mosquitto", VOL / "mosquitto-b" / "mosquitto")
    _copier_arbre(prep / "conn-b" / "connecteur", VOL / "connecteur-b" / "connecteur")

    # Liste Google synthétique datée de maintenant pour que l'inscription fonctionne sans Internet
    google_json = VOL / "inscription" / "google.json"
    google_json.write_text(json.dumps({
        "v": 1,
        "lue": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "liste": {"entries": {}},
    }), encoding="utf-8")
    os.chmod(google_json, 0o600)
    liste_google_admin = ADM / "liste-google.json"
    liste_google_admin.write_text(json.dumps({"entries": {}}), encoding="utf-8")
    os.chmod(liste_google_admin, 0o600)
    os.chmod(VOL / "partage-p", 0o750)
    os.chmod(VOL / "partage-a", 0o750)

    _preparer_hub(id_dir / "agent-a", "agent-serveur-a", "serveur-a", "ensemble-mosquitto-a",
                  "organisation-a/zone-a", "connecteur-zone-a", VOL / "hub-a")
    _preparer_hub(id_dir / "agent-poste-a", "agent-poste-a", "poste-a", "ensemble-mosquitto-a",
                  "organisation-a/zone-a", "connecteur-zone-a", VOL / "hub-a2")
    _preparer_hub(id_dir / "agent-b", "agent-serveur-b", "serveur-b", "ensemble-mosquitto-b",
                  "organisation-b/zone-b", "connecteur-zone-b", VOL / "hub-b")

    code, out, err = admin_sans_tty([
        "verifier",
        str(VOL / "passerelle" / "passerelle"),
        str(VOL / "mosquitto-p" / "mosquitto"),
        str(VOL / "connecteur-a" / "connecteur"),
        str(VOL / "mosquitto-a" / "mosquitto"),
        str(VOL / "connecteur-b" / "connecteur"),
        str(VOL / "mosquitto-b" / "mosquitto"),
    ])
    _exiger(code, "admin verifier", out + err)

    # 7. Réglages initiaux des deux zones (nomme admin-a / admin-b)
    for suf in ("a", "b"):
        code, out, _ = lancer_admin([
            "reglages", f"zone-{suf}",
            "--dossier", str(ADM / f"zone-{suf}"),
            "--secours", str(id_dir / f"secours-{suf}"),
            "--administrateur", str(ADM / f"adm-{suf}" / f"administrateur-admin-{suf}.json"),
            "--regler", "ouverture=sensible",
            "--regler", "genres=phrase",
        ], phrases={"admin-": phrases[f"secours-{suf}"]})
        _exiger(code, f"reglages zone-{suf}", out)

    # 8. Configuration de passerelle-1 signée par zone-a (ajoute connecteur-zone-a et connecteur-zone-b)
    table_path = ADM / "table-passerelle-1.json"
    table_path.write_text(json.dumps({
        "membres": [
            {"nom": "organisation-a/connecteur-zone-a", "zones": ["zone-a"], "groupe": None, "par": None},
            {"nom": "organisation-b/connecteur-zone-b", "zones": ["zone-b"], "groupe": None, "par": None},
        ],
        "coupures": [],
        "limites": {"reserve": 1000, "par_seconde": 30},
    }, indent=2), encoding="utf-8")

    code, out, err = admin_sans_tty([
        "configuration", "zone-a", "passerelle-1",
        "--dossier", str(ADM / "zone-a"),
        "--table", str(table_path), "--voir",
    ])
    _exiger(code, "configuration --voir", out + err)
    m = EMPREINTE_RE.search(out)
    assert m, f"empreinte introuvable dans configuration --voir :\n{out}"
    code, out, err = admin_sans_tty([
        "configuration", "zone-a", "passerelle-1",
        "--dossier", str(ADM / "zone-a"),
        "--confirmer", m.group(1),
        "--identite", str(id_dir / "controleur-a"),
    ])
    _exiger(code, "configuration --confirmer", out + err)

    # Phrases conservées uniquement dans ce volume jetable pour les étapes E1..E3
    phrases_path = ADM / "phrases.json"
    phrases_path.write_text(json.dumps(phrases), encoding="utf-8")
    os.chmod(phrases_path, 0o600)
    print("Mise en place admin terminée avec succès.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
