"""``preparer`` : les vrais programmes démarrent sur les seuls dossiers que l'outil écrit ; un dossier que son service refuserait n'est jamais rendu."""
from __future__ import annotations

import json
import shutil
import signal
import subprocess
import sys
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from federation_outils import DEBUT, MAINTENANT, Autorite, pem_cle
from test_demandes import PHRASE, admin, lieu, modele  # noqa: F401
from test_liens_admin import CONNECTEUR, P1, certifier, demander, l2, paire, revoquer  # noqa: F401
from test_reseau import attendre, de_serveur, port_libre

from mqtt_agent_bus.federation import mosquitto as mq
from mqtt_agent_bus.federation import preparer as pr
from mqtt_agent_bus.federation.erreurs import ErreurFederation


@pytest.fixture
def pret(l2):  # noqa: F811
    """Zone, serveur de zone, connecteur et passerelle p1 installés, liens compris."""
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
    return l2


def preparer(x, role, nom, machine, sortie, *mots):
    return admin("preparer", role, nom, "--dossier", x.racine / machine, "--confiance", x.racine / "z" / "confiance.json", "--sortie", x.racine / sortie, *mots)


def passerelle(x, sortie="s-p1", *mots, port=8883):
    return preparer(x, "passerelle", "p1", "p1", sortie, "--port", port, "--base", x.racine / "p.db", "--gestion", "zone-a", *mots)


def connecteur(x, sortie="s-c", *mots, zone=8884, port=8883):
    return preparer(x, "connecteur", "zone-a", "connecteur", sortie, "--serveur", f"127.0.0.1:{zone}", "--base", x.racine / "c.db", "--passerelle", f"{P1}=127.0.0.1:{port}", *mots)


def restes(x):
    return [p.name for p in x.racine.iterdir() if p.name.startswith(".s-")]


@pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")
def test_les_vrais_programmes_sur_les_seuls_dossiers_de_l_outil(pret, capsys):
    """La passerelle répond au connecteur. Service révoqué et liste donnée à ``--liste`` : elle n'entre plus, le connecteur si."""
    d, (a, b) = pret.racine, (port_libre(), port_libre())
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-z", "--port", b, "--machine", "serveur-a", "--machine", "poste-a.r2") == 0
    assert passerelle(pret, port=a) == 0 and connecteur(pret, zone=b, port=a) == 0
    dit = capsys.readouterr().out
    assert "rien n'est démarré" in dit and "Aucune liste de révocation" in dit and "serveur-a" in dit
    assert all(p.stat().st_mode & 0o077 == 0 for s in ("s-p1", "s-c", "s-z") for p in [d / s, *(d / s).rglob("*")])

    def lancer(commande, nom):
        ici.append(subprocess.Popen(commande, stdout=open(d / f"{nom}.journal", "a"), stderr=subprocess.STDOUT))
        return ici[-1]

    def mosquitto(sortie):
        conf = d / sortie / "mosquitto" / "mosquitto.conf"
        with conf.open("a") as f:
            f.write("log_type all\n")
        return lancer(["mosquitto", "-c", str(conf)], sortie)
    ici, lu = [], lambda nom: (d / f"{nom}.journal").read_text()
    try:
        serveur, _ = mosquitto("s-p1"), mosquitto("s-z")
        assert attendre(lambda: "running" in lu("s-p1") and "running" in lu("s-z"))
        for role, sortie in (("passerelle", "s-p1"), ("connecteur", "s-c")):
            lancer([sys.executable, "-m", "mqtt_agent_bus", role, "--fichier", str(d / sortie / role / f"{role}.json")], role)
        assert attendre(lambda: "Sending PUBLISH to connecteur-zone-a" in lu("s-p1") and "Received PUBLISH from passerelle-p1+service" in lu("s-p1"), 25), lu("s-p1")[-3000:] + lu("passerelle") + lu("connecteur")
        assert revoquer(pret, "service.crl", P1 + "+service") == 0 and passerelle(pret, "s-p1b", "--liste", d / "service.crl", port=a) == 0
        serveur.send_signal(signal.SIGTERM)
        serveur.wait(10)
        mosquitto("s-p1b")
        assert attendre(lambda: "certificate verify failed" in lu("s-p1b") and "as connecteur-zone-a" in lu("s-p1b"), 25), lu("s-p1b")[-3000:]
        assert "as passerelle-p1+service" not in lu("s-p1b")
    finally:
        for p in ici:
            p.send_signal(signal.SIGTERM)
        for p in ici:
            p.wait(20)


def test_ce_que_la_passerelle_recoit(pret, capsys):
    assert passerelle(pret, "s-p1", "--final", "/srv/agentbus") == 0
    c = json.loads((pret.racine / "s-p1" / "passerelle" / "passerelle.json").read_text())
    assert c["membres"] == [{"nom": CONNECTEUR, "zones": ["zone-a"], "groupe": None, "par": None}] and c["gestion"] == ["zone-a"] and c["serveur"]["hote"] == "localhost"
    conf = (pret.racine / "s-p1" / "mosquitto" / "mosquitto.conf").read_text()
    assert "/srv/agentbus/mosquitto/serveur.key" in conf and str(pret.racine) not in conf and "\ncrlfile" not in conf
    assert passerelle(pret) == 78 and "deja_present" in capsys.readouterr().err


@pytest.mark.parametrize("faire, code", [
    (lambda x: preparer(x, "passerelle", "p1", "p1", "s-x", "--port", 1, "--base", "/x.db"), "champ_invalide"),                       # sans gestion
    (lambda x: preparer(x, "passerelle", "p2", "p1", "s-x", "--port", 1, "--base", "/x.db", "--gestion", "zone-a"), "membre_inconnu"),
    (lambda x: passerelle(x, "s-x", "--base", "p.db"), "champ_invalide"),
    (lambda x: passerelle(x, "s-x", "--final", "ailleurs"), "champ_invalide"),
    (lambda x: passerelle(x, "s-x", "--final", "/srv/a\nlistener 1"), "champ_invalide"),                                              # une ligne de plus dans mosquitto.conf
    (lambda x: preparer(x, "passerelle", "p1", "p1", "s-x", "--base", "/x.db", "--gestion", "zone-a"), "champ_invalide"),
    (lambda x: preparer(x, "passerelle", "p1", "p1", "s-x", "--port", 1, "--gestion", "zone-a"), "champ_invalide"),
    (lambda x: preparer(x, "connecteur", "zone-a", "connecteur", "s-x", "--base", "/x.db", "--passerelle", f"{P1}=h.exemple:1"), "champ_invalide"),
    (lambda x: preparer(x, "connecteur", "zone-a", "connecteur", "s-x", "--serveur", "h.exemple:1", "--passerelle", f"{P1}=h.exemple:1"), "champ_invalide"),
    (lambda x: passerelle(x, "s-x", "--voisine", "organisation-b/passerelle-p1=q.exemple:8883"), "lien_absent"),
    (lambda x: passerelle(x, "s-x", "--voisine", "passerelle-p1=q.exemple:8883"), "champ_invalide"),
    (lambda x: connecteur(x, "s-x", "--passerelle", f"{P1}=127.0.0.1:1"), "identifiant_en_double"),                                   # jugé par le service lui-même
    (lambda x: preparer(x, "connecteur", "zone-a", "connecteur", "s-x", "--base", "/x.db", "--serveur", "h.exemple:1"), "champ_invalide"),
    (lambda x: preparer(x, "connecteur", "zone-b", "connecteur", "s-x", "--base", "/x.db", "--serveur", "h.exemple:1", "--passerelle", f"{P1}=h.exemple:1"), "membre_inconnu"),
    (lambda x: preparer(x, "serveur-de-zone", "zone-a", "zone", "s-x"), "champ_invalide")])
def test_refus_sans_rien_laisser(pret, capsys, faire, code):
    assert faire(pret) == 78
    assert code in capsys.readouterr().err and not (pret.racine / "s-x").exists() and not restes(pret)


def test_liste_fausse_ou_d_ailleurs(pret, capsys):
    """Une mauvaise liste fermerait la porte à tous : elle ne va pas jusqu'au serveur."""
    assert revoquer(pret, "bonne.crl") == 0
    bonne = (pret.racine / "bonne.crl").read_text()
    (pret.racine / "fausse.crl").write_text("rien")
    (pret.racine / "abimee.crl").write_text(bonne[:200] + ("A" if bonne[200] != "A" else "B") + bonne[201:])
    for nom in ("fausse", "abimee"):
        assert passerelle(pret, "s-x", "--liste", pret.racine / f"{nom}.crl") == 78 and "liste_refusee" in capsys.readouterr().err
    assert passerelle(pret, "s-ok", "--liste", pret.racine / "bonne.crl") == 0 and (pret.racine / "s-ok" / "mosquitto" / "revoques.crl").exists()


@pytest.mark.parametrize("nom, fin", [("organisation-a liens", 1), ("organisation-a liens", -1), ("autre", 1)])
def test_liste_expiree_ou_d_une_autre_autorite(nom, fin):
    """Le même nom ne suffit pas : c'est la signature qui prouve. Une liste expirée ferme la porte à tous."""
    ac, autre = Autorite("organisation-a liens"), Autorite(nom)
    for signataire, juste in ((ac, fin > 0), (autre, False)):
        c = x509.CertificateRevocationListBuilder().issuer_name(signataire.cert.subject).last_update(DEBUT).next_update(MAINTENANT + timedelta(days=fin))
        pem = c.sign(signataire.cle, hashes.SHA384()).public_bytes(serialization.Encoding.PEM).decode()
        if juste:
            pr._juger_liste(pem, ac.cert, MAINTENANT)
            continue
        with pytest.raises(ErreurFederation) as e:
            pr._juger_liste(pem, ac.cert, MAINTENANT)
        assert e.value.code == "liste_refusee"


def test_un_lien_symbolique_mort_n_est_pas_un_dossier_neuf(pret, capsys):
    (pret.racine / "s-x").symlink_to(pret.racine / "nulle-part")
    assert passerelle(pret, "s-x") == 78 and "deja_present" in capsys.readouterr().err


@pytest.mark.parametrize("texte, attendu", [("a.exemple:8883", ("a.exemple", 8883)), ("192.0.2.1:1", ("192.0.2.1", 1)), ("[2001:db8::1]:8883", ("2001:db8::1", 8883)),
                                            ("2001:db8::1:8883", None), ("a.exemple", None), ("a.exemple:0", None), ("a.exemple:65536", None), (":8883", None), ("[a.exemple]:1", None), ("a.exemple:٣", None), ("[2001:db8::1:8883", None), ("2001:db8::1]:8883", None)])
def test_adresse(texte, attendu):
    if attendu:
        assert pr.adresse(texte) == attendu
    else:
        with pytest.raises(ErreurFederation) as e:
            pr.adresse(texte)
        assert e.value.code == "champ_invalide"


def test_hote_compare_au_certificat(pret, capsys):
    assert passerelle(pret, "s-x", "--hote", "bus.exemple") == 78
    dit = capsys.readouterr().err
    assert "champ_invalide" in dit and "127.0.0.1, localhost" in dit and not (pret.racine / "s-x").exists()
    assert passerelle(pret, "s-ip", "--hote", "127.0.0.1") == 0
    assert json.loads((pret.racine / "s-ip" / "passerelle" / "passerelle.json").read_text())["serveur"]["hote"] == "127.0.0.1"


@pytest.fixture
def ailleurs(pret):
    """La zone a déjà son serveur, et une autorité étrangère à la fédération."""
    ac = Autorite("autorite-du-site")
    pret.site, (cert, cle) = ac, ac.emettre("connecteur-zone-a")
    pret.paire_zone = ("--zone-ac", pret.racine / "site.crt", "--zone-certificat", pret.racine / "site-c.crt", "--zone-cle", pret.racine / "site-c.cle")
    for nom, texte in (("site.crt", ac.pem), ("site-c.crt", cert), ("site-c.cle", pem_cle(cle))):
        (pret.racine / nom).write_text(texte)
    return pret


@pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")
def test_zone_d_une_autre_autorite(ailleurs, capsys):
    d, port = ailleurs.racine, port_libre()
    s = d / "mosquitto-site"
    s.mkdir()
    serveur = de_serveur(ailleurs.site, "bus-du-site")
    for nom, texte in (("ac.pem", ailleurs.site.pem), ("serveur.pem", serveur.cert_pem), ("serveur.key", serveur.cle_pem), ("acl", mq.acl_zone("connecteur-zone-a")),
                       ("mosquitto.conf", mq.configuration(port, str(s)) + "log_type all\n")):
        (s / nom).write_text(texte)
        (s / nom).chmod(0o600)
    assert connecteur(ailleurs, "s-c", *ailleurs.paire_zone, zone=port) == 0 and "signe aussi les messages" in capsys.readouterr().out
    assert connecteur(ailleurs, "s-sans", zone=port) == 0
    with open(d / "site.journal", "a") as j:
        ici = [subprocess.Popen(["mosquitto", "-c", str(s / "mosquitto.conf")], stdout=j, stderr=j)]
        try:
            assert attendre(lambda: "running" in (d / "site.journal").read_text())
            for sortie, attendu in (("s-sans", "OpenSSL Error"), ("s-c", "as connecteur-zone-a")):
                assert attendu not in (d / "site.journal").read_text()
                ici.append(subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", "connecteur", "--fichier", str(d / sortie / "connecteur" / "connecteur.json")], stderr=open(d / "c.journal", "a")))
                assert attendre(lambda: attendu in (d / "site.journal").read_text(), 25), (d / "site.journal").read_text()[-2000:] + (d / "c.journal").read_text()[-2000:]
                ici[-1].send_signal(signal.SIGTERM)
                ici[-1].wait(20)
        finally:
            for p in ici:
                p.send_signal(signal.SIGTERM)
            for p in ici:
                p.wait(20)


def test_paire_de_zone_refusee(ailleurs, capsys):
    """Un autre nom n'entrerait pas ; une clé seule ne veut rien dire ; une clé que le bus ne sait pas signer se refuse ici."""
    _, ac, _, cert, _, cle = ailleurs.paire_zone
    assert connecteur(ailleurs, "s-x", "--zone-ac", ac, "--zone-certificat", cert) == 78 and "champ_invalide" in capsys.readouterr().err
    pem, k = ailleurs.site.emettre("connecteur-zone-b")
    cert.write_text(pem)
    cle.write_text(pem_cle(k))
    assert connecteur(ailleurs, "s-x", *ailleurs.paire_zone) == 78 and "certificat_du_lien" in capsys.readouterr().err
    assert not (ailleurs.racine / "s-x").exists() and not restes(ailleurs)


def test_ecoute_des_telephones(pret, capsys):
    """À part, avec les seules autorités des appareils ; sans l'option, aucune."""
    partage = pret.racine / "partage"
    assert passerelle(pret, "s-p1", "--port-telephones", 8884) == 78 and "--inscription" in capsys.readouterr().err        # sans liste, aucun n'entrerait
    assert passerelle(pret, "s-p1", "--port-telephones", 8884, "--inscription", partage / "documents.json") == 0
    dit = capsys.readouterr().out
    assert "port 8884" in dit and "mqtt-agent-bus entree --fichier" in dit and f"la pose dans {partage}" in dit
    d = pret.racine / "s-p1" / "mosquitto"
    liens, telephones = (d / "mosquitto.conf").read_text().split("listener 8884")
    assert "ac-appareils.pem" in telephones and "/ac.pem" not in telephones and "use_subject_as_username true" in telephones
    assert "ac-appareils.pem" not in liens and "use_subject_as_username" not in liens
    du_support = [(pret.org / "ac" / f"appareils-{n}.crt").read_text() for n in (1, 2)]
    assert json.loads((d / "entree.json").read_text()) == {"v": 1, "depot": str(partage), "port": 8883, "telephones": 8884, "final": str(d)}
    assert "crlfile" in telephones and (d / "ac-appareils.origine.pem").read_text() == "".join(du_support)
    assert (d / "ac-appareils.pem").read_text() == "".join(du_support) and (d / "ac.pem").read_text() not in du_support
    assert passerelle(pret, "s-p2") == 0 and "ils n'entreront pas" in capsys.readouterr().out
    assert "listener 888" in (pret.racine / "s-p2" / "mosquitto" / "mosquitto.conf").read_text() and not (pret.racine / "s-p2" / "mosquitto" / "ac-appareils.pem").exists()
    assert not (pret.racine / "s-p2" / "mosquitto" / "entree.json").exists()
    assert passerelle(pret, "s-p3", "--port-telephones", 8883, "--listes", partage) == 78 and "champ_invalide" in capsys.readouterr().err
    assert passerelle(pret, "s-p4", "--listes", partage) == 0
    assert json.loads((pret.racine / "s-p4" / "mosquitto" / "entree.json").read_text())["telephones"] is None


def test_le_hub_d_une_remplacante_lit_son_courrier():
    """Son certificat est « agent-poste-a.r2 » : le serveur de zone doit pouvoir nommer cette machine-là."""
    from mqtt_agent_bus.federation import lecture as l
    from mqtt_agent_bus.federation import mosquitto
    acl = mosquitto.acl_zone("connecteur-zone-a", [l.machine("poste-a.r2", "machine")])
    assert "user agent-poste-a.r2\n" in acl and "/msg/poste-a.r2/#" in acl


def test_blocage_a_l_entree_de_la_zone(pret, capsys):
    """Le connecteur et le serveur de zone nomment le même dépôt ; sans lui, l'outil prévient."""
    f = pret.racine / "partage-zone" / "documents.json"
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-z", "--port", 8884, "--machine", "serveur-a", "--entree", f) == 0
    assert "mqtt-agent-bus entree --fichier" in capsys.readouterr().out
    d = pret.racine / "s-z" / "mosquitto"
    assert json.loads((d / "entree.json").read_text())["depot"] == str(f) and (d / "acl").read_text() == (d / "acl.origine").read_text()
    assert connecteur(pret, "s-c", "--entree", f) == 0
    assert json.loads((pret.racine / "s-c" / "connecteur" / "connecteur.json").read_text())["entree"] == str(f)
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-y", "--port", 8884) == 0 and "ATTENTION : sans --entree" in capsys.readouterr().out


@pytest.mark.parametrize("mots,voulu", [((), True), (("--sans-coupure",), False)])
def test_preparer_sans_coupure(pret, capsys, mots, voulu):
    f = pret.racine / "partage-zone" / "documents.json"
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-z", "--port", 8884, "--machine", "serveur-a", "--entree", f, *mots) == 0
    assert json.loads((pret.racine / "s-z" / "mosquitto" / "entree.json").read_text())["coupure"] is voulu
    assert ("ce qui l'attendait déjà" in capsys.readouterr().out) is not voulu


def test_machines_invitees_a_part(pret, capsys):
    """Deux autorités, deux écoutes ; une machine n'est que d'un côté."""
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-z", "--port", 8884, "--machine", "serveur-a", "--machine-invitee", "ia-1", "--machine-invitee", "ia-2=serveur-g", "--port-appareils", 8885) == 0
    assert "invitées, par le port 8885 : ia-1, ia-2=serveur-g" in capsys.readouterr().out
    d = pret.racine / "s-z" / "mosquitto"
    liens, appareils = (d / "mosquitto.conf").read_text().split("listener 8885")
    assert "ac-appareils.pem" in appareils and "ac-appareils.pem" not in liens and "\ncrlfile" not in liens + appareils
    regles, hors_ligne = (d / "acl").read_text(), (pret.org / "ac" / "organisation.crt").read_text()
    assert "user OU=serveur-g,CN=agent-ia-2\n" in regles and "user agent-ia-1\n" not in regles and (d / "ac.pem").read_text() == hors_ligne
    for mots in (["--machine-invitee", "ia-1"], ["--port-appareils", 8885], ["--machine-invitee", "ia-1", "--port-appareils", 8884],
                 ["--machine", "ia-1", "--machine-invitee", "ia-1", "--port-appareils", 8885]):
        assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-x", "--port", 8884, *mots) == 78


def test_groupe_de_chaque_machine(pret, capsys):
    """Le serveur de zone sait à quel groupe appartient chaque machine ; celles d'un groupe attendent leur liste."""
    f = pret.racine / "partage-zone" / "documents.json"
    mots = ("--port", 8884, "--port-appareils", 8885, "--entree", f)
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-z", *mots, "--machine", "serveur-a", "--machine", "poste-g.r2=serveur-g", "--machine-invitee", "ia-1", "--machine-invitee", "ia-2=serveur-g") == 0
    assert "la liste de ce groupe signée et arrivée" in capsys.readouterr().out
    d = pret.racine / "s-z" / "mosquitto"
    assert json.loads((d / "entree.json").read_text())["machines"] == {"serveur-a": "principal", "poste-g.r2": "serveur-g", "ia-1": "principal", "ia-2": "serveur-g"}
    fermees = "".join(f"user {u}\ntopic deny #\n\n" for u in ("OU=serveur-g,CN=agent-ia-2", "agent-ia-2", "agent-poste-g.r2"))
    assert (d / "acl").read_text() == fermees + (d / "acl.origine").read_text()
    assert preparer(pret, "serveur-de-zone", "zone-a", "zone", "s-x", *mots, "--machine", "ia-3=serveur-g", "--machine", "ia-3", "--machine-invitee", "ia-1") == 78
    assert "deux groupes" in capsys.readouterr().err
