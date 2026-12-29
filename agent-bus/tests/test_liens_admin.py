"""Demander, certifier, installer et révoquer un lien : la clé ne quitte pas sa machine, et rien n'est rendu qui ne soit d'abord inscrit dans les deux copies."""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
from cryptography.x509.oid import NameOID
from test_demandes import PHRASE, admin, code, lieu, modele, noms, porter  # noqa: F401
from test_reseau import Serveur, attendre

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import lancement as la
from mqtt_agent_bus.federation import liens as li
from mqtt_agent_bus.federation import liens_admin as la_
from mqtt_agent_bus.federation import mosquitto
from mqtt_agent_bus.federation.certificats import empreinte_montree, lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.reseau import maintenant_utc

P1, P2 = "organisation-a/passerelle-p1", "organisation-a/passerelle-p2"
CONNECTEUR = "organisation-a/connecteur-zone-a"


@pytest.fixture(scope="module")
def paire(tmp_path_factory):
    """Une seconde organisation (même phrase, pour l'essai)."""
    d = tmp_path_factory.mktemp("org-b")
    ad.creer_organisation([d / "org", d / "copie"], "organisation-b", PHRASE)
    return d / "org"


@pytest.fixture
def l2(lieu, paire):  # noqa: F811
    """Deux copies d'``organisation-a``, un connecteur, une passerelle p1, et la passerelle p1 d'``organisation-b``."""
    shutil.copytree(lieu.org, lieu.racine / "copie")
    lieu.copie, lieu.org_b, lieu.liens = lieu.racine / "copie", lieu.racine / "org-b", lieu.racine / "usb-liens"
    shutil.copytree(paire, lieu.org_b)
    lieu.liens.mkdir()
    for machine, org, role in (("connecteur", lieu.org, ("connecteur", "zone-a")), ("p1", lieu.org, ("passerelle", "p1", "--adresse", "127.0.0.1")),
                               ("voisine", lieu.org_b, ("passerelle", "p1", "--adresse", "q.exemple"))):
        usb = lieu.racine / f"usb-{machine}"
        assert admin("demander", *role, "--dossier", lieu.racine / machine) == 0
        shutil.copytree(lieu.racine / machine / "a-certifier", usb)
        lieu.phrases = [PHRASE]
        assert admin("certifier", usb, "--autorites", org) == 0 and admin("installer", usb, "--dossier", lieu.racine / machine) == 0
    lieu.phrases = [PHRASE]
    return lieu


def demander(x, machine, passerelle=P1):
    assert admin("demander-lien", passerelle, "--dossier", x.racine / machine) == 0
    for p in (x.racine / machine / la_.A_CERTIFIER).iterdir():
        if not (x.liens / p.name).exists():
            shutil.copy(p, x.liens)


def rangement(x, machine, membre, passerelle=P1):
    return x.racine / machine / "liens" / f"{membre}+vers+{passerelle}".replace("/", "+")


def cles(x, machine="connecteur"):
    return sorted(c for c in (x.racine / machine / "liens").glob("*/*/lien.cle") if not c.parent.is_symlink())


def installer(x, machine="connecteur", *mots):
    return admin("installer-lien", x.liens, "--dossier", x.racine / machine, *mots)


def certifier(x, *mots):
    return admin("certifier-liens", x.liens, "--autorites", x.org, "--copie", x.copie, *mots)


def registres(x):
    return [json.loads((d / "liens.json").read_text())["liens"] for d in (x.org, x.copie)]


def test_du_membre_au_membre(l2, capsys):
    """Un connecteur, le service de la passerelle et une voisine de même nom : un voyage, une phrase, et le démarrage accepte ce qui revient."""
    for machine in ("connecteur", "p1", "voisine"):
        demander(l2, machine)
    vues = [ligne.split(" : ")[1] for ligne in capsys.readouterr().out.splitlines() if "empreinte" in ligne]
    assert len(vues) == 3 and not [n for n in noms(l2.liens) if n.endswith(".cle")]
    assert certifier(l2) == 0
    dit = capsys.readouterr().out
    assert all(v in dit for v in vues) and "voit passer le courrier de tous" in dit and "PRIVATE" not in dit and PHRASE not in dit
    un, deux = registres(l2)
    assert un == deux and set(un) == {CONNECTEUR, P1 + "+service", "organisation-b/passerelle-p1"}
    for machine, membre in (("connecteur", CONNECTEUR), ("p1", P1 + "+service"), ("voisine", "organisation-b/passerelle-p1")):
        assert installer(l2, machine) == 0
        d = rangement(l2, machine, membre)
        assert {p.stat().st_mode & 0o777 for p in (d / "actuel").iterdir()} == {0o600}
        assert noms(d / "actuel") == ["lien.cle", "lien.crt", *(["membres-ac.crt"] if membre.endswith("+service") else []), "serveur-ac.crt"]
        dossier = la._Dossier(d / "actuel")
        li.juger_sans_autorite(dossier.lire("lien.crt"), membre, P1, maintenant_utc())
        assert dossier.liaison({"hote": "p.exemple", "port": 8883, "ac": "serveur-ac.crt", "certificat": "lien.crt", "cle": "lien.cle"}, membre.partition("/")[2])
    assert not l2.phrases


def test_rien_n_est_rendu_avant_l_inscription_dans_les_deux_copies(l2, monkeypatch, capsys):
    demander(l2, "connecteur")
    avant, vrai = noms(l2.liens), ad._synchroniser

    def panne(dossier):
        if dossier == l2.copie:
            raise OSError(5, "panne")
        vrai(dossier)
    monkeypatch.setattr(ad, "_synchroniser", panne)
    vieux = os.replace
    monkeypatch.setattr(la_.os, "replace", lambda a, b: (_ for _ in ()).throw(OSError(28, "plein")) if str(b).startswith(str(l2.copie)) else vieux(a, b))
    assert certifier(l2) == 78 and "ecriture_impossible" in capsys.readouterr().err
    assert noms(l2.liens) == avant and not [n for n in noms(l2.copie) + noms(l2.org) if n.startswith(".")]
    monkeypatch.undo()


def test_une_copie_en_retard_est_completee(l2, capsys):
    """Arrêt au milieu : ce que sait une seule des deux copies n'est pas perdu, révocation comprise."""
    vide = (l2.copie / "liens.json").read_text()
    demander(l2, "connecteur")
    assert certifier(l2) == 0
    (l2.copie / "liens.json").write_text(vide)
    demander(l2, "connecteur", P2)
    l2.phrases = [PHRASE]
    capsys.readouterr()
    assert certifier(l2) == 0 and "différaient" in capsys.readouterr().out
    un, deux = registres(l2)
    assert un == deux and [e["passerelle"] for e in un[CONNECTEUR]] == [P1, P2]


def test_reunir_garde_tout_et_refuse_la_contradiction():
    t = maintenant_utc().replace(microsecond=0)
    e = li.Emis(P1, 5, t)
    revoque = li.Emis(P1, 5, t, t)
    assert li.reunir({CONNECTEUR: (e,)}, {CONNECTEUR: (revoque,)}) == li.reunir({CONNECTEUR: (revoque,)}, {CONNECTEUR: (e,)}) == {CONNECTEUR: (revoque,)}
    autre = "organisation-b/connecteur-zone-a"
    for a, b in (({CONNECTEUR: (e,)}, {CONNECTEUR: (li.Emis(P2, 5, t),)}), ({CONNECTEUR: (e,)}, {autre: (li.Emis(P1, 6, t),)}), ({CONNECTEUR: (e,)}, {"organisation-a/connecteur-z": (e,)})):
        assert code(lambda: li.reunir(a, b)) == "registre_abime"


@pytest.mark.parametrize("cas,dit", [("pas_de_terminal", "terminal_requis"), ("meme_dossier", "meme_dossier"), ("autre_organisation", "copies_differentes"), ("non", "refuse"),
                                     ("registre_perdu", "copie_illisible"), ("cle_deplacee", "cle_deplacee"), ("etrangere", "passerelle_etrangere"), ("nom_pris", "nom_deja_donne")])
def test_certifier_refuse_sans_rien_ecrire(l2, capsys, cas, dit):
    demander(l2, "connecteur")
    copie = l2.copie
    if cas == "pas_de_terminal":
        l2.terminal = False
    elif cas == "meme_dossier":
        copie = l2.org
    elif cas == "autre_organisation":
        copie = l2.org_b
    elif cas == "non":
        l2.oui = "non"
    elif cas == "registre_perdu":
        (l2.copie / "liens.json").rename(l2.racine / "ailleurs.json")
    elif cas == "cle_deplacee":
        shutil.copy(cles(l2)[0], l2.liens)
    elif cas == "etrangere":
        demander(l2, "connecteur", "organisation-b/passerelle-p1")
    elif cas == "nom_pris":
        texte = li.ecrire_registre({"organisation-c/connecteur-zone-a": (li.Emis(P1, 5, maintenant_utc()),)})
        for d in (l2.org, l2.copie):
            (d / "liens.json").write_text(texte)
    avant, registre = noms(l2.liens), (l2.org / "liens.json").read_text()
    capsys.readouterr()
    assert admin("certifier-liens", l2.liens, "--autorites", l2.org, "--copie", copie) == 78
    assert dit in capsys.readouterr().err and noms(l2.liens) == avant and (l2.org / "liens.json").read_text() == registre and l2.phrases


def demande(champ, cn="connecteur-zone-a", usage=(Usage.CLIENT_AUTH,), plus=None, ou=None):
    sujet = [x509.NameAttribute(NameOID.COMMON_NAME, cn)] + ([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)] if ou else [])
    c = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(sujet)).add_extension(x509.ExtendedKeyUsage(list(usage)), critical=False)
    if champ:
        c = c.add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(x) for x in champ]), critical=False)
    if plus:
        c = c.add_extension(plus, critical=False)
    return c.sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


BON = f"agentbus-lien:v1:{CONNECTEUR}:{P1}"


@pytest.mark.parametrize("args", [
    dict(champ=[]), dict(champ=[BON, BON]), dict(champ=[BON], cn="connecteur-zone-b"), dict(champ=[BON], usage=(Usage.CLIENT_AUTH, Usage.SERVER_AUTH)),
    dict(champ=[BON], ou="principal"), dict(champ=[BON], plus=x509.BasicConstraints(ca=True, path_length=None)), dict(champ=[f"agentbus-service:v1:{P1}"], cn="passerelle-p1"),
    dict(champ=[f"agentbus-lien:v1:organisation-a/agent-x:{P1}"], cn="agent-x")])
def test_demande_hostile(args):
    assert la_.lire_demande(demande([BON]))[0] == li.Lien(CONNECTEUR, P1)
    assert code(lambda: la_.lire_demande(demande(**args))) in ("demande_refusee", "lien_refuse")


def test_une_cle_n_est_jamais_ecrasee_et_un_agent_n_a_pas_de_lien(l2, capsys):
    demander(l2, "connecteur")
    cle = cles(l2)[0]
    avant = cle.read_text()
    assert admin("demander-lien", P1, "--dossier", l2.racine / "connecteur") == 78 and "demande_en_attente" in capsys.readouterr().err and cle.read_text() == avant and cles(l2) == [cle]
    assert admin("demander-lien", P1, "--dossier", l2.racine / "personne") == 78
    assert admin("demander-lien", CONNECTEUR, "--dossier", l2.racine / "connecteur") == 78


def test_installer_refuse_ce_qui_n_est_pas_a_elle(l2, capsys):
    demander(l2, "connecteur")
    assert certifier(l2) == 0
    crt = next(l2.liens.glob("*zone-a+vers*.crt"))
    bon = crt.read_text()
    assert admin("installer-lien", l2.liens, "--dossier", l2.racine / "voisine") == 78 and "rien_a_installer" in capsys.readouterr().err
    cert, cle = ad.ouvrir_autorite(l2.org, "liens", PHRASE)
    ailleurs = ec.generate_private_key(ec.SECP256R1()).public_key()
    for lien, dit in ((li.Lien(CONNECTEUR, P1), "cle_refusee"), (li.Lien("organisation-b/connecteur-zone-a", P1), "lien_d_un_autre_membre"), (li.Lien(CONNECTEUR, P2), "cle_refusee")):
        crt.write_text(li.emettre(cert, cle, lien, ailleurs, maintenant_utc()))
        assert admin("installer-lien", l2.liens, "--dossier", l2.racine / "connecteur") == 78 and dit in capsys.readouterr().err
    crt.write_text(bon)
    juste = (l2.liens / "organisation.crt").read_text()
    (l2.liens / "organisation.crt").write_text((l2.org_b / "ac" / "organisation.crt").read_text())
    assert admin("installer-lien", l2.liens, "--dossier", l2.racine / "connecteur") == 78 and "autorite_changee" in capsys.readouterr().err
    assert [noms(c.parent) for c in cles(l2)] == [["lien.cle"]] and not (cles(l2)[0].parent.parent / "actuel").exists()
    (l2.liens / "organisation.crt").write_text(juste)
    assert admin("installer-lien", l2.liens, "--dossier", l2.racine / "connecteur") == 0


def revoquer(x, sortie, membre=CONNECTEUR, *mots):
    x.phrases = [PHRASE]
    return admin("revoquer-lien", membre, "--sortie", x.racine / sortie, "--autorites", x.org, "--copie", x.copie, *mots)


def test_revoquer(l2, capsys):
    demander(l2, "connecteur")
    demander(l2, "connecteur", P2)
    demander(l2, "voisine")
    assert certifier(l2) == 0
    series = {p.stem.partition("+vers+")[0] + p.stem.rpartition("+")[0][-3:]: lire_certificat(p.read_text()).serial_number for p in l2.liens.glob("*+vers+*.crt")}

    def dans(nom):
        crl = x509.load_pem_x509_crl((l2.racine / nom).read_bytes())
        assert crl.is_signature_valid(ad.lire_autorite(l2.org, "liens")[0].public_key())
        return {k for k, v in series.items() if crl.get_revoked_certificate_by_serial_number(v)}
    assert revoquer(l2, "un.crl", CONNECTEUR, "--passerelle", P2) == 0 and dans("un.crl") == {"organisation-a+connecteur-zone-a-p2"}
    assert "Rien n'est encore fermé" in capsys.readouterr().out
    assert revoquer(l2, "deux.crl") == 0 and dans("deux.crl") == {"organisation-a+connecteur-zone-a-p2", "organisation-a+connecteur-zone-a-p1"}
    un, deux = registres(l2)
    assert un == deux and all(e["revoque"] for e in un[CONNECTEUR]) and not un["organisation-b/passerelle-p1"][0]["revoque"]
    assert revoquer(l2, "trois.crl") == 0 and dans("trois.crl") == dans("deux.crl") and registres(l2) == [un, un]        # liste perdue : elle se refait
    capsys.readouterr()
    assert revoquer(l2, "trois.crl") == 78 and "deja_present" in capsys.readouterr().err
    assert revoquer(l2, "quatre.crl", "organisation-c/connecteur-x") == 78 and "lien_inconnu" in capsys.readouterr().err
    l2.oui = "non"
    assert revoquer(l2, "cinq.crl", "organisation-b/passerelle-p1") == 78 and not (l2.racine / "cinq.crl").exists() and registres(l2) == [un, un]
    l2.terminal = False
    assert revoquer(l2, "six.crl", "organisation-b/passerelle-p1") == 78 and "terminal_requis" in capsys.readouterr().err


def test_le_serveur_d_une_zone_n_admet_qu_une_organisation(l2):
    assert admin("creer-zone", "zone-a", "--autorites", l2.org, "--criticite", "standard", "--controleur", "claude@serveur-a", "--dossier", l2.racine / "z") == 0
    texte = json.loads((l2.racine / "z" / "confiance.json").read_text())
    b = (l2.org_b / "ac" / "organisation.crt").read_text()
    appareils_b = (l2.org_b / "ac" / "appareils-1.crt").read_text()
    texte["organisations"]["organisation-b"] = {"ac_pem": b, "ac_appareils_pem": appareils_b, "revoquee": False}
    texte["zones"]["zone-a"] = {**texte["zones"]["zone-a"], "organisations": ["organisation-a", "organisation-b"],
                                "controleurs": {"organisation-a": "claude@serveur-a", "organisation-b": "claude@serveur-b"}}
    c = Confiance.lire(json.dumps(texte))          # le protocole, lui, permet deux organisations dans une zone
    # Une écoute par autorité, et sur aucune des deux celle de l'autre organisation.
    hors_ligne, en_ligne = (x509.load_pem_x509_certificates(pem.encode()) for pem in (mosquitto.autorites_zone(c.organisations["organisation-a"]), c.pem_des_appareils("organisation-a")))
    assert hors_ligne == [ad.lire_autorite(l2.org, "organisation")[0]] and en_ligne == [ad.lire_autorite(l2.org, n)[0] for n in ("appareils-1", "appareils-2")]
    assert not {lire_certificat(x) for x in (b, appareils_b)} & {*hors_ligne, *en_ligne}


def test_une_organisation_neuve_a_un_registre_vide_dans_ses_deux_copies(l2, capsys):
    assert registres(l2) == [{}, {}]
    assert admin("verifier-copie", l2.copie) == 0 and "registre des liens : 0 émis" in capsys.readouterr().out
    (l2.copie / "liens.json").write_text("{}")
    l2.phrases = [PHRASE]
    assert admin("verifier-copie", l2.copie) == 78


def serveur(dossier, autorites, certificat, acl):
    """Mosquitto bavard, avec les seuls fichiers que l'outil a rendus."""
    s = Serveur(dossier, SimpleNamespace(pem=autorites), SimpleNamespace(cert_pem=certificat.with_suffix(".crt").read_text(), cle_pem=certificat.with_suffix(".cle").read_text()), acl)
    s.eteindre()
    with (dossier / "mosquitto.conf").open("a") as f:
        f.write("log_type all\n")
    s.allumer()
    return s


@pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")
def test_les_vrais_programmes_avec_les_seuls_certificats_de_l_outil(l2):
    """Rien n'est fabriqué ici : autorités, identités, lien, service, zone et liste viennent des commandes. La passerelle répond au connecteur ; son service révoqué, elle n'entre plus."""
    usb, d = l2.racine / "usb-zone", l2.racine
    assert admin("demander", "serveur-de-zone", "zone-a", "--adresse", "127.0.0.1", "--dossier", d / "zone") == 0
    shutil.copytree(d / "zone" / "a-certifier", usb)
    assert admin("certifier", usb, "--autorites", l2.org) == 0 and admin("installer", usb, "--dossier", d / "zone") == 0
    assert admin("creer-zone", "zone-a", "--autorites", l2.org, "--criticite", "standard", "--controleur", "claude@serveur-a", "--dossier", d / "z") == 0
    demander(l2, "connecteur")
    demander(l2, "p1")
    l2.phrases = [PHRASE]
    assert certifier(l2) == 0
    for machine in ("connecteur", "p1"):
        assert admin("installer-lien", l2.liens, "--dossier", d / machine) == 0
    ac = {n: (l2.org / "ac" / f"{n}.crt").read_text() for n in ad.AUTORITES}
    s = serveur(d / "mosquitto-p1", ac["liens"], d / "p1" / "passerelle-p1+serveur", mosquitto.acl_passerelle("passerelle-p1"))
    z = serveur(d / "mosquitto-zone", mosquitto.autorites_zone(Confiance.charger(d / "z" / "confiance.json").organisations["organisation-a"]), d / "zone" / "serveur-zone-a", mosquitto.acl_zone("connecteur-zone-a"))

    def liaison(port, certificat, autorite):
        return {"hote": "127.0.0.1", "port": port, "ac": str(autorite), "certificat": f"{certificat}.crt", "cle": f"{certificat}.cle"}

    def lien(machine, membre):
        ici = rangement(l2, machine, membre) / "actuel"
        return liaison(s.port, ici / "lien", ici / "serveur-ac.crt")
    commun = {"v": 1, "organisation": "organisation-a", "confiance": str(d / "z" / "confiance.json")}
    fichiers = {
        "passerelle": {**commun, "base": str(d / "p.db"), "identite": {"certificat": str(d / "p1" / "passerelle-p1.crt"), "cle": str(d / "p1" / "passerelle-p1.cle")},
                       "serveur": lien("p1", P1 + "+service"), "membres": [{"nom": CONNECTEUR, "zones": ["zone-a"], "groupe": None, "par": None}], "gestion": ["zone-a"], "voisines": [], "inscription": None, "listes": None},
        "connecteur": {**commun, "base": str(d / "c.db"), "identite": {"certificat": str(d / "connecteur" / "connecteur-zone-a.crt"), "cle": str(d / "connecteur" / "connecteur-zone-a.cle")},
                       "zone": liaison(z.port, d / "connecteur" / "connecteur-zone-a", l2.org / "ac" / "organisation.crt"), "passerelles": [{"nom": P1, **lien("connecteur", CONNECTEUR)}],
                       "prefixe": "agents", "avis_non_lu": True, "avis_de_relais": [], "presence": "accords", "entree": None}}
    programmes = []
    try:
        for role, c in fichiers.items():
            (d / f"{role}.json").write_text(json.dumps(c))
            (d / f"{role}.json").chmod(0o600)
            programmes.append(subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", role, "--fichier", str(d / f"{role}.json")], stderr=open(d / f"{role}.journal", "a")))
        journal = s.dossier / "journal"

        def repond():
            t = journal.read_text()
            return any("Received PUBLISH from passerelle-p1+service" in x and "descente/connecteur-zone-a" in x for x in t.splitlines()) and "Sending PUBLISH to connecteur-zone-a" in t
        assert attendre(repond, 25), journal.read_text()[-3000:] + "".join((d / f"{r}.journal").read_text()[-1500:] for r in fichiers)
        assert revoquer(l2, "service.crl", P1 + "+service") == 0
        with (s.dossier / "mosquitto.conf").open("a") as f:
            f.write(f"crlfile {d / 'service.crl'}\n")
        s.eteindre()
        avant = len(journal.read_text())
        s.allumer()
        assert attendre(lambda: "certificate verify failed" in journal.read_text()[avant:] and "as connecteur-zone-a" in journal.read_text()[avant:], 25), journal.read_text()[avant:][-3000:]
        assert "as passerelle-p1+service" not in journal.read_text()[avant:]
    finally:
        for p in programmes:
            p.send_signal(signal.SIGTERM)
        for p in programmes:
            p.wait(20)
        s.eteindre()
        z.eteindre()


# --- renouveler ---------------------------------------------------------------------------------------
@pytest.fixture
def en_service(l2):
    demander(l2, "connecteur")
    assert certifier(l2) == 0 and installer(l2) == 0
    l2.ici = rangement(l2, "connecteur", CONNECTEUR)
    l2.ancien = (l2.ici / "actuel").resolve()
    return l2


def contenu(d):
    return {p.name: p.read_bytes() for p in d.iterdir()}


def paire_juste(d):
    """La clé est celle du certificat : ce que TLS exigera."""
    cle = serialization.load_pem_private_key((d / "lien.cle").read_bytes(), None)
    return cle.public_key() == lire_certificat((d / "lien.crt").read_text()).public_key()


@pytest.mark.parametrize("cas", ["avant la fin", "apres la fin", "revoque"])
def test_renouveler_sans_arreter_ni_effacer_l_ancien(en_service, monkeypatch, cas):
    """Même clé USB, où l'ancien certificat est resté : le nouveau se prépare à côté, et l'ancien sert jusqu'à la bascule."""
    x = en_service
    avant, serie = contenu(x.ancien), lire_certificat((x.ancien / "lien.crt").read_text()).serial_number
    if cas == "apres la fin":
        vrai = maintenant_utc()
        monkeypatch.setattr(la_, "maintenant_utc", lambda: vrai + li.VIE + timedelta(days=5))
    elif cas == "revoque":
        assert revoquer(x, "un.crl") == 0
    demander(x, "connecteur")
    assert (x.ici / "actuel").resolve() == x.ancien and len(cles(x)) == 2
    x.phrases = [PHRASE]
    assert certifier(x) == 0 and (x.ici / "actuel").resolve() == x.ancien
    assert installer(x) == 0
    neuf = (x.ici / "actuel").resolve()
    assert neuf != x.ancien and paire_juste(neuf) and contenu(x.ancien) == avant
    assert installer(x) == 78 and (x.ici / "actuel").resolve() == neuf          # l'ancien certificat, encore sur la clé USB, ne revient pas
    un, deux = registres(x)
    assert un == deux and len(un[CONNECTEUR]) == 2 and f"{serie:x}" in {e["serie"] for e in un[CONNECTEUR]}
    assert revoquer(x, "tous.crl") == 0
    crl = x509.load_pem_x509_crl((x.racine / "tous.crl").read_bytes())
    assert all(crl.get_revoked_certificate_by_serial_number(int(e["serie"], 16)) for e in un[CONNECTEUR])


@pytest.mark.parametrize("quand", range(1, 12))
def test_une_coupure_pendant_l_installation_laisse_une_paire_juste(en_service, monkeypatch, quand):
    """Coupure à chaque écriture, l'une après l'autre : ce qui est en service va toujours ensemble, et relancer finit le travail."""
    x = en_service
    demander(x, "connecteur")
    x.phrases = [PHRASE]
    vrai = maintenant_utc()
    monkeypatch.setattr(la_, "maintenant_utc", lambda: vrai + timedelta(days=300))
    assert certifier(x) == 0
    reste = [quand]

    class Coupure(BaseException):
        pass

    def couper(f):
        def faux(*a, **k):
            reste[0] -= 1
            if reste[0] == 0:
                raise Coupure
            return f(*a, **k)
        return faux
    with monkeypatch.context() as m:
        for module, nom in ((la_.os, "replace"), (la_.os, "symlink"), (ad, "_synchroniser"), (ad, "_sur_le_support")):
            m.setattr(module, nom, couper(getattr(module, nom)))
        try:
            installer(x)
        except Coupure:
            pass
    assert paire_juste(x.ici / "actuel") and (x.ancien / "lien.crt").exists()
    if reste[0] <= 0:
        assert installer(x) in (0, 78)
    neuf = (x.ici / "actuel").resolve()
    assert neuf != x.ancien and paire_juste(neuf) and noms(neuf) == ["lien.cle", "lien.crt", "serveur-ac.crt"]


def test_une_demande_en_attente_se_refait_si_on_le_dit(en_service, capsys):
    """Demande perdue en route : une autre clé, sans toucher à rien de ce qui existe."""
    x = en_service
    demander(x, "connecteur")
    avant = cles(x)
    assert admin("demander-lien", P1, "--dossier", x.racine / "connecteur") == 78 and "--refaire" in capsys.readouterr().err
    assert admin("demander-lien", P1, "--dossier", x.racine / "connecteur", "--refaire") == 0 and set(avant) < set(cles(x))
    demander(x, "connecteur", P2)
    x.phrases = [PHRASE]
    assert certifier(x) == 0 and installer(x) == 0 and paire_juste(x.ici / "actuel") and (x.ici / "actuel").resolve() != x.ancien


def test_le_nom_le_plus_long_tient_dans_un_fichier():
    o = "o" * 48
    lien = li.Service(f"{o}/passerelle-{'p' * 45}")
    li.exiger_nom_court(lien.cn)
    assert len(la_.nom_du_voyage(lien, "0" * 16) + ".demande") <= 255


# --- à qui la machine fera confiance ------------------------------------------------------------------
def fausse(x, organisation):
    """Une organisation du même nom, avec d'autres clés, qui a certifié la demande."""
    d = x.racine / "fausse"
    d.mkdir()
    ad.creer_organisation([d / "org", d / "copie"], organisation, PHRASE)
    vraies, x.org, x.copie = (x.org, x.copie), d / "org", d / "copie"
    x.phrases = [PHRASE]
    assert certifier(x) == 0
    x.org, x.copie = vraies


def test_une_fausse_autorite_de_ma_propre_organisation_est_refusee(l2, capsys):
    demander(l2, "connecteur")
    fausse(l2, "organisation-a")
    capsys.readouterr()
    assert installer(l2) == 78 and "autorite_changee" in capsys.readouterr().err
    assert noms(cles(l2)[0].parent) == ["lien.cle"] and not (cles(l2)[0].parent.parent / "actuel").is_symlink()


def confiance(x, org):
    d = x.racine / f"confiance-{org.parent.name}-{org.name}"
    assert admin("creer-zone", "zone-b", "--autorites", org, "--criticite", "standard", "--controleur", "claude@serveur-b", "--dossier", d) == 0
    return d / "confiance.json"


def test_l_autorite_d_une_autre_organisation_se_verifie(l2, capsys):
    """Avec ``--confiance``, le fichier juge ; sans lui, une personne compare l'empreinte et dit « oui ». Jamais rien en silence."""
    demander(l2, "voisine")
    assert certifier(l2) == 0
    dit = capsys.readouterr().out
    vue = empreinte_montree(ad.lire_autorite(l2.org, "organisation")[0])
    assert vue in dit
    for change, erreur in (({"terminal": False}, "terminal_requis"), ({"oui": "non"}, "refuse")):
        for k, v in change.items():
            setattr(l2, k, v)
        assert installer(l2, "voisine") == 78 and erreur in capsys.readouterr().err
        l2.terminal, l2.oui = True, "oui"
    l2.terminal = False
    assert installer(l2, "voisine", "--confiance", confiance(l2, l2.org_b)) == 78 and "organisation_inconnue" in capsys.readouterr().err
    revoquee = confiance(l2, l2.org)
    texte = json.loads(revoquee.read_text())
    texte["organisations"]["organisation-a"]["revoquee"] = True
    (l2.racine / "revoquee.json").write_text(json.dumps(texte))
    assert installer(l2, "voisine", "--confiance", l2.racine / "revoquee.json") == 78 and "organisation_revoquee" in capsys.readouterr().err
    assert not list((l2.racine / "voisine" / "liens").glob("*/actuel"))
    assert installer(l2, "voisine", "--confiance", revoquee) == 0
    assert (rangement(l2, "voisine", "organisation-b/passerelle-p1") / "actuel" / "lien.crt").exists()


def test_une_personne_accepte_l_autorite_apres_avoir_vu_son_empreinte(l2, capsys):
    demander(l2, "voisine")
    assert certifier(l2) == 0
    capsys.readouterr()
    assert installer(l2, "voisine") == 0
    dit = capsys.readouterr().out
    assert empreinte_montree(ad.lire_autorite(l2.org, "organisation")[0]) in dit and "organisation-a" in dit


def test_la_confiance_refuse_une_fausse_autorite(l2, capsys):
    demander(l2, "voisine")
    vraie = confiance(l2, l2.org)
    fausse(l2, "organisation-a")
    capsys.readouterr()
    assert installer(l2, "voisine", "--confiance", vraie) == 78 and "autorite_changee" in capsys.readouterr().err


@pytest.mark.parametrize("ordre", [False, True])
def test_de_deux_certificats_rendus_ensemble_le_plus_recent_sert(l2, monkeypatch, ordre):
    """Demande refaite, puis les deux reviennent : le choix suit la date d'émission, pas le nom des dossiers."""
    vrai, dates = maintenant_utc(), {}
    for jours in (0, 10):
        monkeypatch.setattr(la_, "maintenant_utc", lambda j=jours: vrai + timedelta(days=j))
        avant = set(cles(l2))
        assert admin("demander-lien", P1, "--dossier", l2.racine / "connecteur", "--refaire") == 0
        dates[jours] = (set(cles(l2)) - avant).pop().parent
        for p in (l2.racine / "connecteur" / la_.A_CERTIFIER).iterdir():
            shutil.copy(p, l2.liens)
        l2.phrases = [PHRASE]
        assert certifier(l2) == 0
    vraies = la_._cles
    monkeypatch.setattr(la_, "_cles", lambda ici: sorted(vraies(ici), key=lambda g: (g == dates[10]) is ordre))
    assert installer(l2) == 0 and (rangement(l2, "connecteur", CONNECTEUR) / "actuel").resolve() == dates[10]


def test_une_demande_dont_le_champ_est_d_un_autre_genre_est_refusee():
    sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "connecteur-zone-a")])
    c = x509.CertificateSigningRequestBuilder().subject_name(sujet).add_extension(x509.ExtendedKeyUsage([Usage.CLIENT_AUTH]), critical=False)
    c = c.add_extension(x509.SubjectAlternativeName([x509.DNSName(BON)]), critical=False).sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    assert code(lambda: la_.lire_demande(c.public_bytes(serialization.Encoding.PEM).decode())) == "demande_refusee"


def test_une_autorite_se_montre_partout_de_la_meme_facon(l2, capsys):
    """Comparée de vive voix entre deux organisations : deux écritures de la même autorité feraient refuser la bonne, ou accepter une ressemblance."""
    vue = empreinte_montree(ad.lire_autorite(l2.org, "organisation")[0])
    assert len(vue.replace(" ", "")) == 24

    def montre(faire):
        capsys.readouterr()
        l2.phrases = [PHRASE]
        assert faire() == 0
        lignes = [x for x in capsys.readouterr().out.splitlines() if vue[:9] in x]
        return len(lignes) == 1 and re.search(r"(?:[0-9a-f]{4} ?){2,}", lignes[0])[0].strip() == vue
    usb = l2.racine / "usb-autre"
    assert admin("demander", "connecteur", "zone-c", "--dossier", l2.racine / "autre") == 0
    shutil.copytree(l2.racine / "autre" / "a-certifier", usb)
    demander(l2, "voisine")
    assert montre(lambda: admin("certifier", usb, "--autorites", l2.org))
    assert montre(lambda: admin("installer", usb, "--dossier", l2.racine / "autre"))
    assert montre(lambda: admin("verifier-copie", l2.copie))
    assert montre(lambda: certifier(l2))
    assert montre(lambda: installer(l2, "voisine"))


@pytest.mark.parametrize("autre_lien", [False, True])
def test_une_horloge_hors_ligne_en_retard_se_dit(en_service, monkeypatch, capsys, autre_lien):
    """Le certificat neuf paraît plus ancien que celui en service : il n'est pas pris, et la raison est dite, même si un autre lien s'installe."""
    x, vrai = en_service, maintenant_utc()
    demander(x, "connecteur")
    if autre_lien:
        demander(x, "connecteur", P2)
    x.phrases = [PHRASE]
    with monkeypatch.context() as m:
        m.setattr(la_, "maintenant_utc", lambda: vrai - timedelta(minutes=2))
        assert certifier(x) == 0
    capsys.readouterr()
    assert installer(x) == (0 if autre_lien else 78)
    dit = "".join(capsys.readouterr())
    assert dit.count("l'horloge de la machine hors ligne retardait") == 1 and (x.ici / "actuel").resolve() == x.ancien
    if not autre_lien:
        assert "rien_a_installer" in dit
