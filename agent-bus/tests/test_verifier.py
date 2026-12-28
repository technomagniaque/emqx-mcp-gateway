"""``verifier`` : chaque défaut est dit une fois, au bon niveau, et rien n'est changé sur le disque."""
from __future__ import annotations

import json
import os
import shutil
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from federation_outils import DEBUT, Autorite, pem_cle
from test_demandes import PHRASE, admin, lieu, modele  # noqa: F401
from test_documents_admin import PREMIER, regler, zone  # noqa: F401
from test_liens_admin import P1, certifier, demander, l2, paire  # noqa: F401
from test_preparer import connecteur, passerelle, preparer, pret  # noqa: F401

from mqtt_agent_bus.federation import verifier as v
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.inscription.autorite import signer_feuille

J = timedelta(days=1)


def ecrire(chemin, texte, mode=0o600):
    chemin.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    chemin.write_text(texte)
    chemin.chmod(mode)


@pytest.fixture
def ici(tmp_path):
    """Une identité de machine en règle, d'une vie de 100 jours."""
    ac, d = Autorite("organisation-a"), tmp_path / "ici"
    pem, cle = ac.emettre("agent-serveur-a", duree=100 * J)
    ecrire(d / "agent-serveur-a.crt", pem)
    ecrire(d / "agent-serveur-a.cle", pem_cle(cle))
    ecrire(d / "organisation.crt", ac.pem)
    return SimpleNamespace(d=d, ac=ac, cle=cle, racine=tmp_path)


def dits(constats):
    return [(c.niveau, c.chemin.name) for c in constats]


def examiner(x, jour=1, **mots):
    return v.examiner([x.d], DEBUT + jour * J, **mots)


# --- dates --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("jour, attendu", [(1, []), (39, []), (41, [(v.BIENTOT, "agent-serveur-a.crt")]), (99, [(v.BIENTOT, "agent-serveur-a.crt")]),
                                           (101, [(v.GRAVE, "agent-serveur-a.crt")]), (-1, [(v.GRAVE, "agent-serveur-a.crt"), (v.GRAVE, "organisation.crt")])])
def test_certificat(ici, jour, attendu):
    assert dits(examiner(ici, jour)) == attendu


def test_delai_choisi_et_date_dite(ici):
    assert not examiner(ici, 41, jours=30)
    (c,) = examiner(ici, 90)
    assert "10 jour" in c.texte and f"{DEBUT + 100 * J:%Y-%m-%d}" in c.texte and "agent-serveur-a" in c.texte


def test_une_autorite_se_dit_un_an_avant(ici):
    """Elle se change partout à la fois : 60 jours ne suffiraient pas. L'autorité d'essai vit 3650 jours."""
    (ici.d / "agent-serveur-a.crt").rename(ici.racine / "ailleurs")
    assert not examiner(ici, 3650 - 366) and dits(examiner(ici, 3650 - 364)) == [(v.BIENTOT, "organisation.crt")]


def liste(ac, fin):
    c = x509.CertificateRevocationListBuilder().issuer_name(ac.cert.subject).last_update(DEBUT).next_update(fin).sign(ac.cle, hashes.SHA384())
    return c.public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.parametrize("vie, jour, attendu", [(3650, 3650 - 366, None), (3650, 3650 - 364, v.BIENTOT), (30, 1, None), (30, 28, v.BIENTOT), (30, 31, v.GRAVE)])
def test_liste_de_revocation(ici, vie, jour, attendu):
    """Un dixième de sa vie avant la fin, un an au plus : une liste courte ne crie pas dès sa naissance."""
    ecrire(ici.racine / "l" / "revoques.crl", liste(ici.ac, DEBUT + vie * J))
    constats = v.examiner([ici.racine / "l"], DEBUT + jour * J)
    assert dits(constats) == ([(attendu, "revoques.crl")] if attendu else [])
    assert attendu != v.GRAVE or "tout le monde" in constats[0].texte


def test_plusieurs_autorites_dans_un_fichier(ici):
    """Celles qu'admet un serveur de zone : la seconde compte autant que la première."""
    court, _ = ici.ac.emettre("agent-b", duree=10 * J)
    ecrire(ici.d / "ac.pem", ici.ac.pem + court)
    (c,) = examiner(ici, 5)
    assert c.chemin.name == "ac.pem" and "agent-b" in c.texte


def test_autorites_reconnues_par_confiance(ici):
    """Celle d'un partenaire expire sans bruit ailleurs. Le certificat gardé dans un document signé, lui, a le droit d'être ancien."""
    ecrire(ici.d / "confiance.json", json.dumps({"organisations": [{"ac": [ici.ac.pem, Autorite("organisation-b").pem]}]}))
    ecrire(ici.d / "documents" / "droits-1.json", json.dumps({"cert_pem": ici.ac.pem}))
    assert not examiner(ici)
    constats = [c for c in examiner(ici, 3300) if c.niveau == v.BIENTOT]
    assert dits(constats) == [(v.BIENTOT, "confiance.json")] * 2 + [(v.BIENTOT, "organisation.crt")] and "organisation-b" in constats[1].texte


@pytest.mark.parametrize("ordre", [(0, 1), (1, 0)])
def test_deux_certificats_de_la_meme_seconde(ici, ordre):
    """Leurs dates ne les départagent pas : celui que l'identité a en service fait foi, quel que soit l'ordre des dossiers."""
    neuf, prepare = ici.racine / "identite" / "liens" / "x" / "k" / "lien.crt", ici.racine / "prepare" / "vers-p.crt"
    for p in (neuf, prepare):
        ecrire(p, ici.ac.emettre("connecteur-zone-a")[0])
    os.symlink("k", neuf.parent.parent / "actuel")
    dossiers = [ici.racine / "identite", ici.racine / "prepare"]
    assert dits(v.examiner([dossiers[i] for i in ordre], DEBUT + J)) == [(v.BIENTOT, "vers-p.crt")]


def test_ce_qui_ne_se_remplace_pas(ici):
    """Deux liens du même connecteur portent le même nom : le plus récent ne périme pas l'autre. Un serveur renouvelé avec une autre adresse, si."""
    vieux, neuf = (ici.ac.lien("organisation-a/connecteur-zone-a", f"organisation-a/passerelle-p{n}", DEBUT + n * J) for n in (1, 2))
    ecrire(ici.d / "vers-p1.crt", vieux.cert_pem)
    ecrire(ici.d / "vers-p2.crt", neuf.cert_pem)
    assert not examiner(ici, 3)
    encore = ici.ac.lien("organisation-a/connecteur-zone-a", "organisation-a/passerelle-p1", DEBUT + 2 * J)
    ecrire(ici.d / "z.crt", encore.cert_pem)
    assert dits(examiner(ici, 3)) == [(v.BIENTOT, "vers-p1.crt")]


def test_serveur_renouvele_avec_une_autre_adresse(ici):
    for n, adresse in enumerate(("a.exemple", "b.exemple")):
        cle = ec.generate_private_key(ec.SECP256R1())
        nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "serveur-zone-a")])
        ecrire(ici.d / f"s{n}.crt", signer_feuille(ici.ac.cert, ici.ac.cle, cle.public_key(), nom, ExtendedKeyUsageOID.SERVER_AUTH, DEBUT + n * J, 100 * J, x509.SubjectAlternativeName([x509.DNSName(adresse)])))
    assert dits(examiner(ici, 3)) == [(v.BIENTOT, "s0.crt")]


# --- droits et clés -----------------------------------------------------------------------------------
@pytest.mark.parametrize("nom, mode, niveau", [("agent-serveur-a.cle", 0o640, v.GRAVE), ("agent-serveur-a.cle", 0o604, v.GRAVE), ("agent-serveur-a.cle", 0o400, None),
                                               ("agent-serveur-a.crt", 0o644, None), ("agent-serveur-a.crt", 0o664, v.GRAVE), ("organisation.crt", 0o646, v.GRAVE), (".", 0o755, None), (".", 0o770, v.GRAVE)])
def test_droits(ici, nom, mode, niveau):
    (ici.d / nom).chmod(mode)
    assert [c.niveau for c in examiner(ici)] == ([niveau] if niveau else [])


def test_cle_reconnue_a_son_contenu(ici):
    """Un autre nom ne la cache pas. Chiffrée par une phrase, elle reste protégée : à regarder, sans plus."""
    ecrire(ici.d / "serveur.key", pem_cle(ici.cle), 0o644)
    assert dits(examiner(ici)) == [(v.GRAVE, "serveur.key")]
    fermee = ici.cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"x")).decode()
    ecrire(ici.d / "serveur.key", fermee, 0o644)
    assert dits(examiner(ici)) == [(v.BIENTOT, "serveur.key")]


def test_cle_rangee_autrement(ici):
    """Sous un nom quelconque, ou dans le même fichier que son certificat ; et ce qui se dit clé doit en être une."""
    ecrire(ici.d / "notes.txt", pem_cle(ici.cle), 0o644)
    ecrire(ici.d / "ensemble.pem", ici.ac.emettre("agent-b")[0] + pem_cle(ici.cle))
    ecrire(ici.d / "faux.key", "rien")
    ecrire(ici.d / "faux.crl", "rien")
    ecrire(ici.d / "journal.txt", "rien", 0o644)
    constats = examiner(ici)
    assert sorted(dits(constats)) == [(v.GRAVE, "faux.crl"), (v.GRAVE, "faux.key"), (v.GRAVE, "notes.txt")]
    assert "chmod 600" in next(c.texte for c in constats if c.chemin.name == "notes.txt")


def test_un_nom_hostile_ne_commande_pas_le_terminal(ici, capsys):
    ecrire(ici.d / "x\x1b[2J.crt", ici.ac.emettre("agent-\x1b[2J", duree=J)[0])
    assert admin("verifier", ici.d) == 3
    assert "\x1b" not in capsys.readouterr().out


def test_cle_d_un_autre_certificat(ici):
    ecrire(ici.d / "agent-serveur-a.cle", pem_cle(ici.ac.emettre("agent-b")[1]))
    assert dits(examiner(ici)) == [(v.GRAVE, "agent-serveur-a.cle")]


def test_illisible_ou_absent(ici):
    ecrire(ici.d / "agent-serveur-a.crt", "rien")
    assert dits(examiner(ici)) == [(v.GRAVE, "agent-serveur-a.crt")]
    assert dits(v.examiner([ici.racine / "absent"], DEBUT + J)) == [(v.GRAVE, "absent")]
    (ici.racine / "vide").mkdir()
    assert dits(v.examiner([ici.racine / "vide"], DEBUT + J)) == [(v.GRAVE, "vide")]     # un mauvais chemin ne doit pas dire que tout va bien


def test_controleur_se_vole_avec_sa_machine(ici):
    pem, cle = ici.ac.emettre("controleur-zone-a")
    ecrire(ici.d / "controleur-zone-a.crt", pem)
    ecrire(ici.d / "controleur-zone-a.cle", pem_cle(cle))
    (c,) = examiner(ici)
    assert c.niveau == v.RAPPEL and "se vole avec" in c.texte


# --- versions signées ---------------------------------------------------------------------------------
def test_versions_manquantes(ici):
    for n in (1, 2, 5, 999999999):
        ecrire(ici.d / "documents" / f"identifiants-{n}.json", "{}")
    ecrire(ici.d / "documents" / "droits-organisation-b-zone-9-1.json", "{}")
    ecrire(ici.d / "a-confirmer" / "remplacement-1234567812345678.json", "{}")
    (c,) = examiner(ici)
    assert c.niveau == v.GRAVE and "identifiants" in c.texte and "3 à 4" in c.texte and "documents" == c.chemin.name and "6 à 999999998" in c.texte


def test_une_seule_version_manque(ici):
    for n in (1, 3):
        ecrire(ici.d / "documents" / f"droits-{n}.json", "{}")
    (c,) = examiner(ici)
    assert "absente(s) : 2." in c.texte


# --- copies -------------------------------------------------------------------------------------------
def test_copie(ici):
    autre = ici.racine / "copie"
    shutil.copytree(ici.d, autre)
    assert not examiner(ici, copie=autre)
    ecrire(ici.d / "documents" / "droits-1.json", "{}")
    ecrire(autre / "organisation.crt", ici.ac.pem + "\n")
    ecrire(autre / "de-trop.json", "{}")
    ecrire(autre / "._organisation.crt", "laissé par un Mac")
    constats = examiner(ici, copie=autre)
    assert sorted(dits(constats)) == [(v.BIENTOT, "de-trop.json"), (v.BIENTOT, "droits-1.json"), (v.BIENTOT, "organisation.crt")]
    par = {c.chemin: c.texte for c in constats}
    assert par[autre / "de-trop.json"] == f"absent de {ici.d}" and par[ici.d / "documents" / "droits-1.json"] == f"absent de {autre}"
    assert dits(examiner(ici, copie=ici.racine / "absente")) == [(v.GRAVE, "absente")]
    assert dits(examiner(ici, copie=ici.d)) == [(v.GRAVE, "ici")]


# --- avec ce que l'outil écrit vraiment ---------------------------------------------------------------
def photo(racine):
    return {str(p): (p.lstat().st_mode, p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else b"") for p in racine.rglob("*")}


def test_sur_les_dossiers_de_l_outil(pret, capsys):  # noqa: F811
    d = pret.racine
    assert passerelle(pret) == 0 and connecteur(pret) == 0 and preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-z", "--port", 8884) == 0
    tout = [d / n for n in ("connecteur", "p1", "zone", "z", "s-p1", "s-c", "s-z")]
    avant = photo(d)
    capsys.readouterr()
    code, dit = admin("verifier", *tout), capsys.readouterr().out
    assert code == 0 and "Rien à signaler" in dit, dit
    assert admin("verifier", pret.org, "--copie", pret.copie) == 0
    assert photo(d) == avant
    dans = lambda n: v.examiner(tout, maintenant_utc() + n * J)                # un lien vit un an, un certificat de membre deux
    un_an, deux_ans = dans(320), dans(700)
    assert dits(un_an) == [(v.BIENTOT, n) for n in ("lien.crt", "lien.crt", f"vers-{P1.replace('/', '+')}.crt", "service.crt")]
    assert {c.chemin.name for c in deux_ans if c.niveau == v.GRAVE} == {c.chemin.name for c in un_an}
    assert {"connecteur-zone-a.crt", "identite.crt", "serveur.pem"} <= {c.chemin.name for c in deux_ans if c.niveau == v.BIENTOT}

    # Lien renouvelé : l'ancienne clé, gardée à côté, ne compte plus ; mais le service préparé avant s'en sert encore.
    assert admin("demander-lien", "organisation-a/passerelle-p1", "--dossier", d / "connecteur", "--refaire") == 0
    for p in (d / "connecteur" / "liens-a-certifier").iterdir():
        shutil.copy(p, pret.liens)
    pret.phrases = [PHRASE]
    assert certifier(pret) == 0 and admin("installer-lien", pret.liens, "--dossier", d / "connecteur") == 0
    assert not v.examiner([d / "connecteur"], maintenant_utc())
    (c,) = v.examiner([d / "connecteur", d / "s-c"], maintenant_utc())
    assert c.niveau == v.BIENTOT and "s-c" in str(c.chemin) and "préparer" in c.texte


def test_codes_de_sortie(ici, capsys):
    """0 rien, 1 à prévoir, 3 à corriger maintenant, jamais 2, le code d'une commande mal tapée ; un simple rappel ne réveille personne."""
    (ici.d / "agent-serveur-a.cle").chmod(0o644)
    assert admin("verifier", ici.d) == 3
    dit = capsys.readouterr().out
    assert dit.splitlines()[0].startswith("À CORRIGER") and "PRIVATE" not in dit
    pour = {(): 0, (v.RAPPEL,): 0, (v.BIENTOT, v.RAPPEL): 1, (v.RAPPEL, v.GRAVE, v.BIENTOT): 3}
    assert {k: v.code_de_sortie([v.Constat(n, ici.d, "x") for n in k]) for k in pour} == pour


def test_mauvaises_options(ici, capsys):
    for mots in (("--jours", 0), (ici.d, "--copie", ici.racine)):
        assert admin("verifier", ici.d, *mots) == 78 and "champ_invalide" in capsys.readouterr().err


def test_lien_symbolique_ne_fait_pas_tourner_en_rond(ici):
    os.symlink("..", ici.d / "boucle")
    assert not examiner(ici)
    (ici.d / "x.json").write_text(json.dumps({}))
    (ici.d / "x.json").chmod(0o666)
    assert dits(examiner(ici)) == [(v.GRAVE, "x.json")]


# --- administrateurs ----------------------------------------------------------------------------------
def des_reglages(x):
    return [c for c in v.examiner([x.z], maintenant_utc()) if c.chemin.name.startswith("reglages-")]


def test_une_zone_sans_administrateur_se_dit(zone, capsys):  # noqa: F811
    assert des_reglages(zone) == []                                                 # pas encore de réglages : rien à en dire
    assert regler(zone, *PREMIER) == 0
    (c,) = des_reglages(zone)
    assert c.niveau == v.BIENTOT and "aucun administrateur" in c.texte and "zone-a" in c.texte and "signature" in c.texte
    assert regler(zone, "--administrateur", zone.fiche[0]) == 0
    assert des_reglages(zone) == []                                                 # seule la dernière version compte
    capsys.readouterr()


def test_un_administrateur_qui_ne_compte_pas_ne_rassure_pas(zone, capsys):  # noqa: F811
    fiche = json.loads(zone.fiche[0].read_text())
    fiche["admin-1"]["groupe"] = "serveur-b"
    zone.fiche[0].write_text(json.dumps(fiche))
    assert regler(zone, *PREMIER, "--administrateur", zone.fiche[0]) == 0
    (c,) = des_reglages(zone)
    assert c.niveau == v.BIENTOT and "genres" in c.texte
    capsys.readouterr()


def test_reglages_illisibles(zone):  # noqa: F811
    ecrire(zone.z / "documents" / "reglages-1.json", "{}")
    (c,) = des_reglages(zone)
    assert c.niveau == v.GRAVE


def test_la_cle_d_un_administrateur_sans_le_dossier_de_la_zone(zone, capsys):  # noqa: F811
    def rappels(*dossiers):
        return [c for c in v.examiner(list(dossiers), maintenant_utc()) if "déclarer un vol" in c.texte]
    adm = zone.cle[0].parent
    (c,) = rappels(adm)
    assert c.niveau == v.RAPPEL and c.chemin == zone.cle[0]
    assert rappels(adm, zone.z)                                                     # sans réglages, ce dossier ne suffit pas
    assert regler(zone, *PREMIER, "--administrateur", zone.fiche[0]) == 0
    assert not rappels(adm, zone.z) and not rappels(zone.z)
    capsys.readouterr()
