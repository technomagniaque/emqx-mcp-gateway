"""``admin contrat --etat`` et ``--etat`` (une ligne JSON) sur ``montrer``, ``verifier`` et toutes les commandes ``--voir``."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import attestation_outils as o
from test_bloquer import publier as publier_blocages
from test_bloquer_groupe import G, accorder as accorder_g, attribuer as attribuer_g, g, signer as signer_g  # noqa: F401
from test_configuration_admin import CONNECTEUR, table
from test_demandes import PHRASE, admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import PREMIER, regler, zone  # noqa: F401
from test_droits_admin import regle, z  # noqa: F401
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_inviter import b  # noqa: F401
from test_montrer import photo
from test_nommer import G as SUCC_G, H as SUCC_H
from test_retenir import inscrire, r  # noqa: F401
from test_voler import v  # noqa: F401

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.reseau import maintenant_utc

HEX64 = re.compile(r"^[0-9a-f]{64}$")
ECHAPPEMENTS = ("\x1b", "\x9b", "\u202e", "\u2028", "\u2029", "\r")
CHEMIN_CLE = re.compile(r"\.(?:cle|key)\b", re.IGNORECASE)


def _une_ligne_json(out: str) -> dict:
    assert out.endswith("\n") and out.count("\n") == 1, f"attendu une seule ligne JSON, reçu : {out!r}"
    for car in ECHAPPEMENTS:
        assert car not in out, f"séquence dangereuse {car!r} trouvée dans : {out!r}"
    data = json.loads(out)
    assert isinstance(data, dict)
    assert data["v"] == 1
    return data


def _sans_chemin_de_cle(flux: str, *interdits: str) -> None:
    assert CHEMIN_CLE.search(flux) is None, f"chemin de clé divulgué dans : {flux!r}"
    assert "PRIVATE KEY" not in flux, f"bloc de clé divulgué dans : {flux!r}"
    for mot in interdits:
        if mot:
            assert mot not in flux, f"chaîne interdite {mot!r} trouvée dans : {flux!r}"


def _lancer_etat(capsys, *mots, code: int = 0) -> tuple[dict, str]:
    capsys.readouterr()
    assert admin(*mots, "--etat") == code
    cap = capsys.readouterr()
    data = _une_ligne_json(cap.out)
    _sans_chemin_de_cle(cap.out)
    _sans_chemin_de_cle(cap.err)
    return data, cap.err


def _brouillon_perime(dossier_zone: Path, nom: str, corps_obj: dict, heures: int = 25) -> str:
    """Écrit un brouillon daté de ``heures`` heures dans ``a-confirmer/``."""
    vieux = maintenant_utc() - timedelta(hours=heures)
    corps = l.ecrire_json({**corps_obj, "emis": l.ecrire_date(vieux)})
    vues.ecrire(dossier_zone, nom, None, corps)
    return vues.sha(corps)


def _creer_cle_exposee(dossier: Path) -> Path:
    cle = dossier / "controleur-zone-a.cle"
    cle.write_text("-----BEGIN PRIVATE KEY-----\nFICTIVE\n-----END PRIVATE KEY-----\n")
    cle.chmod(0o644)
    return cle


def _creer_cert_sans_cle(dossier: Path) -> Path:
    cle = ec.generate_private_key(ec.SECP256R1())
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-sans-cle")])
    debut = datetime.now(timezone.utc) - timedelta(days=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(sujet)
        .issuer_name(sujet)
        .public_key(cle.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(debut)
        .not_valid_after(debut + timedelta(days=120))
        .sign(cle, hashes.SHA256())
    )
    from cryptography.hazmat.primitives import serialization

    chemin = dossier / "agent-sans-cle.crt"
    chemin.write_text(cert.public_bytes(serialization.Encoding.PEM).decode())
    chemin.chmod(0o600)
    return chemin


# --- contrat ----------------------------------------------------------------------------------------------------------

def test_contrat_etat(capsys):
    data, _ = _lancer_etat(capsys, "contrat")
    assert set(data) == {"v", "contrat", "commandes"}
    assert isinstance(data["contrat"], int) and data["contrat"] >= 1
    assert data["commandes"] == sorted(set(data["commandes"]))
    for cmd in ("contrat", "montrer", "verifier", "droits", "bloquer", "remplacer", "configuration", "attribuer", "nommer-successeur", "retenir"):
        assert cmd in data["commandes"]
    capsys.readouterr()
    assert admin("contrat") == 0
    assert str(data["contrat"]) in capsys.readouterr().out


# --- montrer sur une zone entière -------------------------------------------------------------------------------------

def test_montrer_zone_vide_etat(zone, capsys):  # noqa: F811
    avant = photo(zone.racine)
    data, _ = _lancer_etat(capsys, "montrer", zone.z)
    assert data["contrat"] >= 1
    assert data["zones"] == []
    assert data["zones_sans_document"] == ["zone-a"]
    assert data["documents_refuses"] == []
    assert data["brouillons"] == []
    assert data["revocations"] == []
    assert data["configurations"] == []
    assert photo(zone.racine) == avant

    data_z, _ = _lancer_etat(capsys, "montrer", zone.z, "--zone", "zone-a")
    assert len(data_z["zones"]) == 1
    z0 = data_z["zones"][0]
    assert z0["zone"] == "zone-a"
    assert z0["controle"]["titulaire"] == "principal"
    assert z0["successeurs"] is None
    assert z0["administrateurs"] == []
    assert z0["reglages"]["en_vigueur"] is False
    assert z0["groupes"] == []
    assert z0["droits"] == []
    assert z0["bloques"] == []
    assert z0["suspendus"] == []
    assert z0["separation_des_groupes"] == {"reglage": 25, "disponible": False}
    assert photo(zone.racine) == avant


def test_montrer_zone_complete_etat(g, capsys):  # noqa: F811
    publier_blocages(g, 1, {"mobile-m": 2}, suspendus=["mobile-s"])
    corps = l.ecrire_json({
        "v": 1, "zone": "zone-a", "avec": "zone-b", "mandats": {"organisation-a": 1}, "version": 1,
        "emis": l.ecrire_date(maintenant_utc()), "sortie": [regle()], "entree": [], "ouvertures": [],
    })
    vues.ecrire(g.z, "droits-zone-b.json", None, corps)
    avant = photo(g.racine)

    data, _ = _lancer_etat(capsys, "montrer", g.z)
    assert data["documents_refuses"] == []
    assert data["zones_sans_document"] == []
    z0 = data["zones"][0]
    assert z0["zone"] == "zone-a"
    assert z0["organisation"] == "organisation-a"
    assert z0["controle"]["titulaire"] == "principal"
    assert z0["reglages"]["en_vigueur"] is True
    assert any(gr["nom"] == "serveur-g" and len(gr["membres"]) == 2 for gr in z0["groupes"])
    assert any(b_["nom"] == "mobile-m" and b_["etat"] == "bloque" for b_ in z0["bloques"])
    assert any(s_["nom"] == "mobile-s" for s_ in z0["suspendus"])
    par_nom = {x["fichier"]: x for x in data["brouillons"]}
    assert "droits-zone-b.json" in par_nom
    br = par_nom["droits-zone-b.json"]
    assert br["fichier"] == "droits-zone-b.json"
    assert br["genre"] == "vue"
    assert br["empreinte"] == vues.sha(corps)
    assert br["perime"] is False
    assert br["etat"] == "valide"
    assert br["peremption"] is not None
    assert br["texte"] == corps
    assert photo(g.racine) == avant

    # Le format français existant et montrer --groupe --etat ne changent pas.
    capsys.readouterr()
    assert admin("montrer", g.z, "--zone", "zone-a", "--groupe", "serveur-g", "--etat") == 0
    grp = _une_ligne_json(capsys.readouterr().out)
    assert set(grp) == {"v", "zone", "organisation", "groupe", "souscontroleur", "membres", "droits", "separation_des_groupes", "documents_refuses"}


def test_montrer_brouillon_perime_et_abime_etat(z, capsys):  # noqa: F811
    emp = _brouillon_perime(
        z.z, "droits-zone-b.json",
        {"v": 1, "zone": "zone-a", "avec": "zone-b", "mandats": {"organisation-a": 1}, "version": 1, "sortie": [], "entree": [], "ouvertures": []},
        heures=25,
    )
    (z.z / "a-confirmer" / "droits-zone-c.json").write_text("{pas du json")

    data, _ = _lancer_etat(capsys, "montrer", z.z, code=0)
    par_nom = {x["fichier"]: x for x in data["brouillons"]}
    perime = par_nom["droits-zone-b.json"]
    assert perime["empreinte"] == emp
    assert perime["perime"] is True
    assert perime["etat"] == "perime"
    assert perime["peremption"] is not None

    abime = par_nom["droits-zone-c.json"]
    assert abime["etat"] == "illisible"
    assert abime["empreinte"] is None
    assert abime["avertissements"]

    # --confirmer sans --etat refuse toujours un brouillon périmé.
    capsys.readouterr()
    assert admin("droits", "zone-a", "--avec", "zone-b", "--dossier", z.z, "--confirmer", emp, "--identite", z.racine / "c") == 78
    assert capsys.readouterr().err.startswith("vue_depassee : ")


def test_montrer_document_abime_etat(v, capsys):  # noqa: F811
    p = v.z / "documents" / "droits-zone-b-7.json"
    p.write_text("{")
    p.chmod(0o600)
    data, _ = _lancer_etat(capsys, "montrer", v.z, code=1)
    assert any(d["fichier"] == "droits-zone-b-7.json" and d["raison"] == "ILLISIBLE" for d in data["documents_refuses"])
    assert data["zones"][0]["successeurs"]["primaire"]["nom"] == "serveur-g"


def test_montrer_texte_piege_etat(z, capsys):  # noqa: F811
    piege = 'ligne1\nligne2\r"guillemet"\x1b[31m\x9b31m\u202e$(id)'
    corps = l.ecrire_json({
        "v": 1, "zone": "zone-a", "avec": "zone-b", "note": piege,
        "emis": l.ecrire_date(maintenant_utc()),
    })
    vues.ecrire(z.z, "droits-zone-b.json", None, corps)
    # Document abîmé dont le nom est piégé (caractères imprimables mais hostiles au shell).
    (z.z / "documents" / 'droits-"$(id)".json').write_text('{"corps":"' + 'x' * 50 + '"')
    data, _ = _lancer_etat(capsys, "montrer", z.z, code=1)
    par_nom = {x["fichier"]: x for x in data["brouillons"]}
    assert "droits-zone-b.json" in par_nom
    for car in ECHAPPEMENTS:
        assert car not in par_nom["droits-zone-b.json"]["texte"]
    assert any('droits-"$(id)".json' == d["fichier"] for d in data["documents_refuses"])


# --- verifier ---------------------------------------------------------------------------------------------------------

def test_verifier_etat_propre_cle_absente_et_cle_masquee(tmp_path, capsys):
    d_propre = tmp_path / "propre"
    d_propre.mkdir()
    _creer_cert_sans_cle(d_propre)
    data, _ = _lancer_etat(capsys, "verifier", d_propre, code=0)
    assert set(data) == {"v", "contrat", "code", "date", "constats"}
    assert data["code"] == 0
    assert data["constats"] == []

    # Clé exposée : le code reste 3, mais aucun chemin de clé ne sort ni sur stdout ni sur stderr.
    d_cle = tmp_path / "avec-cle"
    d_cle.mkdir()
    cle = _creer_cle_exposee(d_cle)
    capsys.readouterr()
    assert admin("verifier", d_cle, "--etat") == 3
    cap = capsys.readouterr()
    data_cle = _une_ligne_json(cap.out)
    _sans_chemin_de_cle(cap.out, str(cle), cle.name, "PRIVATE KEY", "FICTIVE")
    _sans_chemin_de_cle(cap.err, str(cle), cle.name, "PRIVATE KEY", "FICTIVE")
    assert data_cle["code"] == 3
    assert any(c["niveau"] == "grave" and c["chemin"] is None for c in data_cle["constats"])

    # Le texte français normal de verifier ne change pas.
    capsys.readouterr()
    assert admin("verifier", d_cle) == 3
    assert "À CORRIGER" in capsys.readouterr().out


# --- commandes --voir -------------------------------------------------------------------------------------------------

def test_voir_etat_droits(z, capsys):  # noqa: F811
    z.regles.write_text(json.dumps({"sortie": [regle()], "entree": []}))
    data, _ = _lancer_etat(capsys, "droits", "zone-a", "--avec", "zone-b", "--dossier", z.z, "--regles", z.regles, "--voir")
    assert data["commande"] == "droits"
    assert data["genre"] == "brouillon"
    assert data["fichier"] == "a-confirmer/droits-zone-b.json"
    assert HEX64.fullmatch(data["empreinte"])
    assert data["empreinte"] == vues.sha(vues.lire(z.vue, 1 << 20)[1])
    assert data["differences"]
    assert data["accord_requis"] is True
    assert data["peremption"] is not None
    assert data["avertissements"]


def test_voir_etat_bloquer_avec_doc_groupe_abime(z, capsys):  # noqa: F811
    (z.z / "documents" / "identifiants-serveur-g-1.json").write_text("{")
    data, _ = _lancer_etat(capsys, "bloquer", "zone-a", "mobile-x", "--dossier", z.z, "--voir")
    assert data["commande"] == "bloquer"
    assert data["genre"] == "brouillon"
    assert data["fichier"] == "a-confirmer/identifiants.json"
    assert HEX64.fullmatch(data["empreinte"])
    assert any("mobile-x" in d for d in data["differences"])
    assert any("identifiants-serveur-g-1.json" in a for a in data["avertissements"])
    assert data["peremption"] is not None


def test_voir_etat_remplacer_demande_et_brouillon(z, capsys):  # noqa: F811
    publier_blocages(z, 1, {"mobile-m": 1})
    dem, _ = _lancer_etat(capsys, "remplacer", "zone-a", "mobile-m", "--dossier", z.z, "--voir")
    assert dem["commande"] == "remplacer"
    assert dem["genre"] == "demande"
    assert dem["fichier"].startswith("a-confirmer/remplacement-")
    assert dem["empreinte"] is None
    assert dem["accord_requis"] is True
    assert dem["demande_accord"] == dem["fichier"]
    assert dem["peremption"] is None
    assert any("mobile-m" in d for d in dem["differences"])

    z.terminal = True
    assert admin("accorder", z.z / dem["fichier"], "--cle", z.cle[0], "--dossier", z.z) == 0
    z.terminal = False
    [accord] = (z.z / "a-confirmer").glob("accord-*.json")

    brouillon, _ = _lancer_etat(capsys, "remplacer", "zone-a", "--accord", accord, "--dossier", z.z, "--voir")
    assert brouillon["commande"] == "remplacer"
    assert brouillon["genre"] == "brouillon"
    assert brouillon["fichier"] == "a-confirmer/identifiants.json"
    assert HEX64.fullmatch(brouillon["empreinte"])
    assert brouillon["accord_requis"] is False
    assert brouillon["peremption"] is not None
    assert any("mobile-m.r2" in d for d in brouillon["differences"])


def test_voir_etat_configuration(z, capsys):  # noqa: F811
    f = table(z, CONNECTEUR)
    data, _ = _lancer_etat(capsys, "configuration", "zone-a", "passerelle-1", "--dossier", z.z, "--table", f, "--voir")
    assert data["commande"] == "configuration"
    assert data["genre"] == "brouillon"
    assert data["fichier"] == "a-confirmer/configuration-passerelle-1.json"
    assert HEX64.fullmatch(data["empreinte"])
    assert any("connecteur-zone-a" in d for d in data["differences"])
    assert data["peremption"] is not None
    assert data["avertissements"]


def test_voir_etat_attribuer(b, capsys):  # noqa: F811
    b.terminal = False
    data, _ = _lancer_etat(
        capsys, "attribuer", "zone-a", "serveur-g",
        "--telephone", "mobile-n1", "--agent", "ia-n1",
        "--dossier", b.tmp / "zone", "--voir",
    )
    assert data["commande"] == "attribuer"
    assert data["genre"] == "brouillon"
    assert data["fichier"] == "a-confirmer/attributions-serveur-g.json"
    assert HEX64.fullmatch(data["empreinte"])
    assert any("mobile-n1" in d for d in data["differences"])
    assert data["peremption"] is not None


def test_voir_etat_nommer_successeur(z, capsys):  # noqa: F811
    data, _ = _lancer_etat(
        capsys, "nommer-successeur", "zone-a", "--dossier", z.z,
        "--primaire", SUCC_G, "--secondaire", SUCC_H, "--voir",
    )
    assert data["commande"] == "nommer-successeur"
    assert data["genre"] == "brouillon"
    assert data["fichier"] == "a-confirmer/succession.json"
    assert HEX64.fullmatch(data["empreinte"])
    assert any("serveur-g" in d for d in data["differences"])
    assert data["accord_requis"] is True
    assert data["peremption"] is not None


def test_voir_etat_retenir_et_cle_absente(r, capsys):  # noqa: F811
    code_inv, _ = inscrire(r, capsys)
    data, _ = _lancer_etat(
        capsys, "retenir", "zone-a", code_inv,
        "--dossier", r.tmp / "zone", "--identite", r.tmp / "principal", "--par", r.ici,
        "--racines", r.tmp / "racines.pem", "--application", f"{o.PAQUET}={o.EMPREINTE}",
        "--voir",
    )
    assert data["commande"] == "retenir"
    assert data["genre"] == "demande"
    assert data["fichier"].startswith("a-confirmer/cles-")
    assert data["accord_requis"] is True
    assert data["empreinte"] is None

    # Après accord : retenir --voir --accord --etat rend un brouillon confirmable.
    capsys.readouterr()
    assert admin("accorder", r.tmp / "zone" / data["fichier"], "--cle", r.tmp / "bureau.cle", "--dossier", r.tmp / "zone") == 0
    [accord] = (r.tmp / "zone" / "a-confirmer").glob("accord-*.json")
    brouillon, _ = _lancer_etat(
        capsys, "retenir", "zone-a", "--accord", accord,
        "--dossier", r.tmp / "zone", "--identite", r.tmp / "principal", "--par", r.ici,
        "--voir",
    )
    assert brouillon["commande"] == "retenir"
    assert brouillon["genre"] == "brouillon"
    assert brouillon["fichier"] == "a-confirmer/cles_ordres-a-voir.json"
    assert HEX64.fullmatch(brouillon["empreinte"])
    assert brouillon["peremption"] is not None
    assert brouillon["accord_requis"] is False
    assert any("mobile-a1" in d for d in brouillon["differences"])

    # Clé absente : refus 78, stdout vide, aucun chemin de clé sur stderr.
    cle_dir = r.tmp / "sans-cle-ctrl"
    cle_dir.mkdir()
    (cle_dir / "invitations").mkdir()
    code_inv2, _ = inscrire(r, capsys, machine="mobile-a2")
    for p in (r.tmp / "principal" / "invitations").glob("*.json"):
        (cle_dir / "invitations" / p.name).write_text(p.read_text())
    for p in (r.tmp / "principal").glob("*.crt"):
        (cle_dir / p.name).write_text(p.read_text())
    capsys.readouterr()
    assert admin(
        "retenir", "zone-a", code_inv2,
        "--dossier", r.tmp / "zone", "--identite", cle_dir, "--par", r.ici,
        "--racines", r.tmp / "racines.pem", "--application", f"{o.PAQUET}={o.EMPREINTE}",
        "--voir", "--etat",
    ) == 78
    cap = capsys.readouterr()
    assert not cap.out
    assert re.match(r"^[a-z_]+ : ", cap.err)
    _sans_chemin_de_cle(cap.err, str(cle_dir))


# --- refus --etat avec --confirmer et texte piégé en erreur -----------------------------------------------------------

@pytest.mark.parametrize("args_cmd", [
    ("droits", "zone-a", "--avec", "zone-b"),
    ("bloquer", "zone-a"),
    ("remplacer", "zone-a"),
    ("configuration", "zone-a", "passerelle-1"),
    ("attribuer", "zone-a", "serveur-g"),
    ("nommer-successeur", "zone-a"),
    ("retenir", "zone-a"),
])
def test_etat_avec_confirmer_refuse(z, capsys, args_cmd):  # noqa: F811
    faux_emp = hashlib.sha256(b"test").hexdigest()
    id_dir = z.racine / "identite-absente"
    avant = photo(z.racine)
    capsys.readouterr()
    assert admin(*args_cmd, "--dossier", z.z, "--identite", id_dir, "--confirmer", faux_emp, "--etat") == 78
    cap = capsys.readouterr()
    assert not cap.out
    assert cap.err.startswith("champ_invalide : ")
    _sans_chemin_de_cle(cap.err, str(id_dir))
    assert photo(z.racine) == avant


def test_erreur_texte_piege_et_chemin_cle_masque(z, capsys):  # noqa: F811
    id_piege = z.racine / "dir-avec-cle.cle\n\x1b[31m"
    capsys.readouterr()
    assert admin("droits", "zone-a", "--avec", "zone-b", "--dossier", z.z, "--identite", id_piege, "--voir", "--etat") == 78
    cap = capsys.readouterr()
    assert not cap.out
    assert cap.err.startswith("champ_invalide : ")
    assert cap.err.count("\n") == 1
    for car in ECHAPPEMENTS:
        assert car not in cap.err
    _sans_chemin_de_cle(cap.err, str(id_piege), "dir-avec-cle")


def test_sortie_etat_preserve_francais_multiligne_et_masque_cle_tronquee():
    from mqtt_agent_bus.federation import sortie_etat as se

    # Texte français multiligne (ex. retenir / dire_a_relire) : accents gardés, jamais entouré d'apostrophes ascii().
    multiligne = "RETENUE mobile-1 : clé d'ordres abcd\n      propriétaire : « Camille »"
    propre = se.nettoyer_texte(multiligne)
    assert "clé" in propre and "propriétaire" in propre and "« Camille »" in propre
    assert "\n" in propre and not propre.startswith("'")
    ligne_json = se.json_ligne({"v": 1, "msg": multiligne})
    assert ligne_json.count("\n") == 0
    assert json.loads(ligne_json)["msg"] == multiligne

    # Mode une ligne (stderr) : aucun saut de ligne, aucun caractère de commande, français conservé.
    une_ligne = se.nettoyer_texte("clé refusée\n\x1b[31m\u202e\u2028\rsuite", une_ligne=True)
    assert "\n" not in une_ligne and "clé refusée" in une_ligne
    for car in ECHAPPEMENTS:
        assert car not in une_ligne

    # Bloc de clé privée tronqué (sans ligne END) : masqué aussi.
    tronque = "début -----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIFAUXSECRET"
    net = se.nettoyer_texte(tronque)
    assert "PRIVATE KEY" not in net and "MHcCAQEEIFAUXSECRET" not in net


def test_verifier_etat_cle_en_pem_et_copie(tmp_path, capsys):
    d = tmp_path / "zone-pem"
    d.mkdir()
    _creer_cert_sans_cle(d)
    cle_pem = d / "controleur-secret.pem"
    cle_pem.write_text("-----BEGIN PRIVATE KEY-----\nFICTIVE\n-----END PRIVATE KEY-----\n")
    cle_pem.chmod(0o644)

    capsys.readouterr()
    assert admin("verifier", d, "--etat") == 3
    cap = capsys.readouterr()
    data = _une_ligne_json(cap.out)
    _sans_chemin_de_cle(cap.out, str(cle_pem), cle_pem.name, "FICTIVE")
    _sans_chemin_de_cle(cap.err, str(cle_pem), cle_pem.name, "FICTIVE")
    assert any(c["niveau"] == "grave" and c["chemin"] is None for c in data["constats"])

    # Comparaison avec --copie : aucun chemin absolu ni chemin de clé ne fuite.
    copie = tmp_path / "copie-zone"
    copie.mkdir()
    _creer_cert_sans_cle(copie)
    capsys.readouterr()
    assert admin("verifier", d, "--copie", copie, "--etat") == 3
    cap2 = capsys.readouterr()
    _une_ligne_json(cap2.out)
    _sans_chemin_de_cle(cap2.out, str(cle_pem), cle_pem.name, str(copie))


def test_montrer_etat_brouillons_hostiles_et_lecture_seule(zone, capsys):  # noqa: F811
    # Sans a-confirmer/ : ne le crée pas.
    assert not (zone.z / "a-confirmer").exists()
    data_vide, _ = _lancer_etat(capsys, "montrer", zone.z)
    assert data_vide["brouillons"] == []
    assert not (zone.z / "a-confirmer").exists()

    # Brouillon contenant un bloc de clé privée tronqué + lien symbolique + fichier nommé *.cle.json.
    rep = zone.z / "a-confirmer"
    rep.mkdir(mode=0o700)
    (rep / "droits-fuite.json").write_text(json.dumps({
        "base": None,
        "corps": l.ecrire_json({
            "emis": l.ecrire_date(maintenant_utc()),
            "note": "-----BEGIN PRIVATE KEY-----\nSECRET_TRONQUE",
        }),
    }))
    (rep / "secret.cle.json").write_text('{"x":1}')
    cible = zone.racine / "dehors.json"
    cible.write_text('{"dehors": true}')
    (rep / "lien.json").symlink_to(cible)

    data, _ = _lancer_etat(capsys, "montrer", zone.z)
    noms = [b["fichier"] for b in data["brouillons"]]
    assert "droits-fuite.json" in noms
    assert "secret.cle.json" not in noms
    assert "lien.json" not in noms
    texte_json = json.dumps(data, ensure_ascii=False)
    assert "SECRET_TRONQUE" not in texte_json and "PRIVATE KEY" not in texte_json


def test_voir_etat_retenir_information_agent(r, capsys):  # noqa: F811
    code_inv, _ = inscrire(r, capsys, "--type", "agent", agent=True, machine="poste-info")
    data, _ = _lancer_etat(
        capsys, "retenir", "zone-a", code_inv,
        "--dossier", r.tmp / "zone", "--identite", r.tmp / "principal", "--par", r.ici,
        "--voir",
    )
    assert data["commande"] == "retenir"
    assert data["genre"] == "information"
    assert data["fichier"] is None
    assert data["empreinte"] is None
    assert data["accord_requis"] is False
    assert any("poste-info" in d for d in data["differences"])


def test_montrer_etat_brouillon_base_invalide_et_dossier_illisible(zone, capsys):  # noqa: F811
    rep = zone.z / "a-confirmer"
    rep.mkdir(mode=0o700)
    # Une vue avec un champ "base" qui n'est pas un SHA-256 : --confirmer la refuserait, montrer --etat doit la dire illisible.
    (rep / "droits-fausse-base.json").write_text(json.dumps({
        "base": "pas-un-sha256",
        "corps": l.ecrire_json({"emis": l.ecrire_date(maintenant_utc()), "zone": "zone-a"}),
    }))
    data, _ = _lancer_etat(capsys, "montrer", zone.z)
    par_nom = {b["fichier"]: b for b in data["brouillons"]}
    assert par_nom["droits-fausse-base.json"]["etat"] == "illisible"
    assert par_nom["droits-fausse-base.json"]["avertissements"]

    # Dossier a-confirmer/ illisible (chmod 0000) : ne plante pas, avertissement dans la sortie JSON.
    rep.chmod(0o000)
    try:
        data_err, _ = _lancer_etat(capsys, "montrer", zone.z)
        assert data_err["brouillons"] == []
        assert any("a-confirmer" in a for a in data_err["avertissements"])
    finally:
        rep.chmod(0o700)


def test_verifier_etat_prefixes_voisins_et_espaces_dans_chemin_cle(tmp_path, capsys):
    d1 = tmp_path / "d"
    d2 = tmp_path / "d-autre"
    d1.mkdir()
    d2.mkdir()
    _creer_cert_sans_cle(d1)
    _creer_cert_sans_cle(d2)
    # Chemin avec espaces contenant une clé exposée : rien ne fuite.
    d_esp = tmp_path / "mon dossier secret"
    d_esp.mkdir()
    _creer_cert_sans_cle(d_esp)
    cle = d_esp / "controleur zone.cle"
    cle.write_text("-----BEGIN PRIVATE KEY-----\nFICTIVE\n-----END PRIVATE KEY-----\n")
    cle.chmod(0o644)

    capsys.readouterr()
    assert admin("verifier", d1, d2, d_esp, "--etat") == 3
    cap = capsys.readouterr()
    data = _une_ligne_json(cap.out)
    _sans_chemin_de_cle(cap.out, str(cle), cle.name, "mon dossier secret", "FICTIVE")
    assert any(c["niveau"] == "grave" and c["chemin"] is None for c in data["constats"])

    # Comparaison --copie quand le chemin racine est préfixe de la copie : aucune fuite de chemin absolu.
    capsys.readouterr()
    assert admin("verifier", d1, "--copie", d2, "--etat") in (0, 1, 3)
    cap2 = capsys.readouterr()
    _une_ligne_json(cap2.out)
    assert str(d1) not in cap2.out and str(d2) not in cap2.out


def test_montrer_et_voir_etat_confiance_tronquee_et_zone_inconnue(z, capsys):  # noqa: F811
    # Zone inconnue : refus 78, stdout vide, stderr une ligne.
    capsys.readouterr()
    assert admin("montrer", z.z, "--zone", "zone-inconnue", "--etat") == 78
    cap = capsys.readouterr()
    assert not cap.out and cap.err.startswith("zone_inconnue : ") and cap.err.count("\n") == 1

    # bloquer --voir --etat sur une nouvelle machine, puis sur un nom déjà bloqué (rien sur stdout en erreur).
    publier_blocages(z, 1, {"mobile-deja": 1})
    data_b, _ = _lancer_etat(capsys, "bloquer", "zone-a", "mobile-nouveau", "--dossier", z.z, "--voir")
    assert data_b["commande"] == "bloquer" and any("mobile-nouveau" in d for d in data_b["differences"])
    capsys.readouterr()
    assert admin("bloquer", "zone-a", "mobile-deja", "--dossier", z.z, "--voir", "--etat") == 78
    cap_deja = capsys.readouterr()
    assert not cap_deja.out and cap_deja.err.startswith("rien_a_changer : ") and cap_deja.err.count("\n") == 1

    # confiance.json tronqué : refus propre 78, stdout vide, aucun chemin --identite divulgué.
    (z.z / "confiance.json").write_text('{"v": 1, "organisations":')
    id_secret = z.racine / "identite-secrete.cle"
    for cmd in (
        ("montrer", z.z),
        ("droits", "zone-a", "--avec", "zone-b", "--dossier", z.z, "--regles", z.regles, "--identite", id_secret, "--voir"),
        ("bloquer", "zone-a", "mobile-x", "--dossier", z.z, "--identite", id_secret, "--voir"),
    ):
        capsys.readouterr()
        assert admin(*cmd, "--etat") == 78
        cap_tr = capsys.readouterr()
        assert not cap_tr.out and cap_tr.err.count("\n") == 1
        _sans_chemin_de_cle(cap_tr.err, str(id_secret), "identite-secrete")


def test_montrer_etat_ignore_coffre_chiffre_et_cle_en_json_dans_a_confirmer(z, capsys):  # noqa: F811
    """Un coffre de clé privée chiffré (``phrase.fermer``) égaré en ``.json`` dans ``a-confirmer/`` ne doit jamais sortir."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from mqtt_agent_bus.federation import phrase as ph

    rep = z.z / "a-confirmer"
    rep.mkdir(exist_ok=True)
    coffre = ph.fermer(ec.generate_private_key(ec.SECP256R1()), " ".join(ph.tirer()))
    (rep / "secours-egare.json").write_text(coffre)
    (rep / "cle-en-json.json").write_text('{"note": "-----BEGIN PRIVATE KEY-----\\nAAAA"}')

    data, brut = _lancer_etat(capsys, "montrer", z.z)
    noms = [b["fichier"] for b in data["brouillons"]]
    assert "secours-egare.json" not in noms and "cle-en-json.json" not in noms
    assert "secours-egare" not in brut and "cle-en-json" not in brut and "PRIVATE KEY" not in brut and '"chiffre"' not in brut


def test_verifier_etat_copie_prefixe_dossier_et_cle_pem_dans_copie(tmp_path, capsys):
    """``--copie`` préfixe de ``dossier`` ne corrompt pas le chemin, et une clé ``.pem`` dans ``copie`` reste masquée."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from test_inscription_attestation import _racine_mldsa87_pem

    copie = tmp_path / "zone"
    dossier = tmp_path / "zone-principale"
    copie.mkdir(mode=0o700)
    dossier.mkdir(mode=0o700)

    cle1 = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )
    cle2 = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )
    (dossier / "cle-interne.pem").write_bytes(cle1)
    (dossier / "cle-interne.pem").chmod(0o600)
    (copie / "cle-interne.pem").write_bytes(cle2)
    (copie / "cle-interne.pem").chmod(0o600)
    (copie / "cle-seule-copie.pem").write_bytes(cle2)
    (copie / "cle-seule-copie.pem").chmod(0o600)
    # Fichier ordinaire différent + racine ML-DSA-87 tolérée par verifier.
    (dossier / "notes.json").write_text('{"a": 1}')
    (dossier / "notes.json").chmod(0o600)
    (copie / "notes.json").write_text('{"a": 2}')
    (copie / "notes.json").chmod(0o600)
    (dossier / "racines.pem").write_bytes(_racine_mldsa87_pem())
    (dossier / "racines.pem").chmod(0o600)
    (copie / "racines.pem").write_bytes(_racine_mldsa87_pem())
    (copie / "racines.pem").chmod(0o600)

    capsys.readouterr()
    code = admin("verifier", dossier, "--copie", copie, "--etat")
    assert code in (0, 1, 3)
    cap = capsys.readouterr()
    data = _une_ligne_json(cap.out)
    assert not cap.err
    # Le chemin de dossier ne doit jamais être mutilé en « copie-principale ».
    assert "copie-principale" not in cap.out and str(dossier) not in cap.out and str(copie) not in cap.out
    # Aucune clé .pem (ni dans dossier ni dans copie) ne doit divulguer son nom.
    assert "cle-interne" not in cap.out and "cle-seule-copie" not in cap.out
    assert any(c["chemin"] == "copie/notes.json" and "dossier/notes.json" in c["texte"] for c in data["constats"])
