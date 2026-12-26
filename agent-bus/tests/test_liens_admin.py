"""Demander, certifier, installer et révoquer un lien : la clé ne quitte pas sa machine, et rien n'est rendu qui ne soit d'abord inscrit dans les deux copies."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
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
from mqtt_agent_bus.federation.certificats import lire_certificat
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
        d = l2.racine / machine
        assert admin("installer-lien", l2.liens, "--dossier", d) == 0
        base = d / "liens" / f"{membre}+vers+{P1}".replace("/", "+")
        assert {p.stat().st_mode & 0o777 for p in (d / "liens").iterdir()} == {0o600}
        dossier = la._Dossier(d / "liens")
        li.juger_sans_autorite(dossier.lire(f"{base.name}.crt"), membre, P1, maintenant_utc())
        assert dossier.liaison({"hote": "p.exemple", "port": 8883, "ac": f"{base.name}.serveur-ac.crt", "certificat": f"{base.name}.crt", "cle": f"{base.name}.cle"},
                               membre.partition("/")[2])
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
        shutil.copy(next((l2.racine / "connecteur" / "liens").glob("*.cle")), l2.liens)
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
    cle = next((l2.racine / "connecteur" / "liens").glob("*.cle"))
    avant = cle.read_text()
    assert admin("demander-lien", P1, "--dossier", l2.racine / "connecteur") == 78 and "deja_present" in capsys.readouterr().err and cle.read_text() == avant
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
    assert noms(l2.racine / "connecteur" / "liens") == [f"{crt.stem}.cle"]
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
    series = {p.stem.partition("+vers+")[0] + p.stem[-3:]: lire_certificat(p.read_text()).serial_number for p in l2.liens.glob("*+vers+*.crt")}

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
    texte["organisations"]["organisation-b"] = {"ac_pem": b, "ac_appareils_pem": "", "revoquee": False}
    texte["zones"]["zone-a"] = {**texte["zones"]["zone-a"], "organisations": ["organisation-a", "organisation-b"],
                                "controleurs": {"organisation-a": "claude@serveur-a", "organisation-b": "claude@serveur-b"}}
    c = Confiance.lire(json.dumps(texte))          # le protocole, lui, permet deux organisations dans une zone
    admises = x509.load_pem_x509_certificates(mosquitto.autorites_zone(c.organisations["organisation-a"]).encode())
    assert admises == [ad.lire_autorite(l2.org, n)[0] for n in ("organisation", "appareils-1", "appareils-2")] and lire_certificat(b) not in admises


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
        base = f"{d / machine / 'liens'}/{membre.replace('/', '+')}+vers+{P1.replace('/', '+')}"
        return liaison(s.port, base, f"{base}.serveur-ac.crt")
    commun = {"v": 1, "organisation": "organisation-a", "confiance": str(d / "z" / "confiance.json")}
    fichiers = {
        "passerelle": {**commun, "base": str(d / "p.db"), "identite": {"certificat": str(d / "p1" / "passerelle-p1.crt"), "cle": str(d / "p1" / "passerelle-p1.cle")},
                       "serveur": lien("p1", P1 + "+service"), "membres": [{"nom": CONNECTEUR, "zones": ["zone-a"], "groupe": None, "par": None}], "gestion": ["zone-a"], "voisines": []},
        "connecteur": {**commun, "base": str(d / "c.db"), "identite": {"certificat": str(d / "connecteur" / "connecteur-zone-a.crt"), "cle": str(d / "connecteur" / "connecteur-zone-a.cle")},
                       "zone": liaison(z.port, d / "connecteur" / "connecteur-zone-a", l2.org / "ac" / "organisation.crt"), "passerelles": [{"nom": P1, **lien("connecteur", CONNECTEUR)}],
                       "prefixe": "agents", "avis_non_lu": True, "avis_de_relais": [], "presence": "accords"}}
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
