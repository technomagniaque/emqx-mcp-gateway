"""Demander, certifier, installer : la clé ne quitte pas sa machine, et ce qui revient passe les contrôles des services."""
from __future__ import annotations

import os
import shutil
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
from cryptography.x509.oid import NameOID

from mqtt_agent_bus.__main__ import main
from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import demandes as dm
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation.certificats import Signataire, lire_certificat, verifier_feuille
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.reseau import maintenant_utc

PHRASE = "baki-dofu-jela-mino-pure-tabu-vobe-luda"


def code(action):
    with pytest.raises(ErreurFederation) as refus:
        action()
    return refus.value.code


@pytest.fixture(scope="module")
def modele(tmp_path_factory):
    d = tmp_path_factory.mktemp("org")
    ad.creer_organisation([d / "org", d / "copie"], "organisation-a", PHRASE)
    return d / "org"


@pytest.fixture
def lieu(tmp_path, modele, monkeypatch):
    """Un terminal simulé, une organisation hors ligne et une clé USB vide."""
    shutil.copytree(modele, tmp_path / "org")
    (tmp_path / "usb").mkdir()
    t = SimpleNamespace(racine=tmp_path, org=tmp_path / "org", usb=tmp_path / "usb", oui="oui", phrases=[PHRASE], terminal=True)
    monkeypatch.setattr(ad, "sys", SimpleNamespace(stdin=SimpleNamespace(isatty=lambda: t.terminal), stdout=SimpleNamespace(isatty=lambda: t.terminal)))
    monkeypatch.setattr("builtins.input", lambda invite: t.oui)
    monkeypatch.setattr(ad.getpass, "getpass", lambda invite: t.phrases.pop(0))
    monkeypatch.setattr(ph, "tirer", lambda: PHRASE.split("-"))
    return t


def admin(*mots):
    return main(["admin", *map(str, mots)])


def noms(d):
    return sorted(p.name for p in d.iterdir())


def porter(lieu, machine):
    """Ce qu'une personne copie sur sa clé USB : le dossier des demandes, et rien d'autre."""
    for p in (machine / "a-certifier").iterdir():
        shutil.copy(p, lieu.usb)


def csr(cn="agent-serveur-a", ou=(), autre=(), usage=(Usage.CLIENT_AUTH,), noms_serveur=None, cle=None, plus=None):
    sujet = [x509.NameAttribute(NameOID.COMMON_NAME, c) for c in ([cn] if isinstance(cn, str) else cn)]
    c = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(sujet + [x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, o) for o in ou]
                                                                          + [x509.NameAttribute(NameOID.ORGANIZATION_NAME, o) for o in autre]))
    if usage:
        c = c.add_extension(x509.ExtendedKeyUsage(list(usage)), critical=False)
    if noms_serveur is not None:
        c = c.add_extension(x509.SubjectAlternativeName(noms_serveur), critical=False)
    if plus is not None:
        c = c.add_extension(plus, critical=False)
    return c.sign(cle or ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


def test_un_seul_voyage_pour_toute_la_zone(lieu, capsys):
    """Sept demandes de plusieurs machines, une phrase tapée une fois, et chaque machine ne prend que ce qui est à elle."""
    roles = {"principal": [("controleur", "zone-a"), ("connecteur", "zone-a"), ("serveur-de-zone", "zone-a", "--adresse", "bus.exemple", "--adresse", "fd00::1")],
             "passerelle": [("passerelle", "1", "--adresse", "192.0.2.1")],
             "second": [("souscontroleur", "serveur-b"), ("agent", "serveur-b", "--groupe", "serveur-b")]}
    vues = []
    for machine, demandes in roles.items():
        for role in demandes:
            assert admin("demander", *role, "--dossier", lieu.racine / machine) == 0
        vues += [ligne.split(" : ")[1] for ligne in capsys.readouterr().out.splitlines() if "empreinte" in ligne]
        porter(lieu, lieu.racine / machine)
    assert noms(lieu.usb) == sorted(f"{n}.demande" for n in ("controleur-zone-a", "connecteur-zone-a", "serveur-zone-a", "passerelle-1", "passerelle-1+serveur",
                                                             "souscontroleur-serveur-b", "agent-serveur-b"))
    assert not [n for n in noms(lieu.usb) if n.endswith(".cle")] and len(vues) == 7
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0
    dit = capsys.readouterr().out
    for ce_qu_il_pourra in ("pourra changer les droits de la zone", "pourra seulement transporter", "pourra diriger son groupe", "pourra écrire des messages"):
        assert ce_qu_il_pourra in dit
    assert maintenant_utc().strftime("%Y-%m-%d") in dit
    assert all(v in dit for v in vues) and "bus.exemple, fd00::1" in dit and "groupe serveur-b" in dit and not lieu.phrases
    for machine in roles:
        assert admin("installer", lieu.usb, "--dossier", lieu.racine / machine) == 0
        d = lieu.racine / machine
        assert {p.stat().st_mode & 0o777 for p in d.glob("*.cle")} == {0o600} and d.stat().st_mode & 0o777 == 0o700
        assert {p.stem for p in d.glob("*.cle")} == {p.stem for p in d.glob("*.crt")} - {"organisation"}
    ac = (lire_certificat((lieu.racine / "principal" / "organisation.crt").read_text()),)
    d = lieu.racine / "principal"
    v = verifier_feuille((d / "controleur-zone-a.crt").read_text(), "organisation-a", ac, (), frozenset(), maintenant_utc())
    assert timedelta(days=729) < v.fin - maintenant_utc() <= timedelta(days=730)
    Signataire((d / "controleur-zone-a.crt").read_text(), (d / "controleur-zone-a.cle").read_text())
    assert verifier_feuille((lieu.racine / "second" / "agent-serveur-b.crt").read_text(), "organisation-a", ac, (), frozenset(), maintenant_utc()).ou == "serveur-b"
    p = lieu.racine / "passerelle"
    membre, serveur = (lire_certificat((p / f"passerelle-1{x}.crt").read_text()) for x in ("", "+serveur"))
    assert membre.public_key() != serveur.public_key() and membre.subject == serveur.subject
    with pytest.raises(ErreurFederation):
        Signataire((p / "passerelle-1+serveur.crt").read_text(), (p / "passerelle-1+serveur.cle").read_text())        # ne signe aucun saut


def test_secours_cle_fermee_par_une_phrase(lieu, capsys):
    d = lieu.racine / "secours"
    lieu.phrases = [PHRASE, PHRASE]
    assert admin("demander", "secours", "organisation-a", "--numero", "1", "--dossier", d) == 0
    texte = (d / "admin-organisation-a-1.cle").read_text()
    assert "PRIVATE" not in texte and ph.ouvrir(texte, PHRASE)
    porter(lieu, d)
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0
    assert admin("installer", lieu.usb, "--dossier", d) == 0 and "admin-organisation-a-1.crt" in noms(d)
    lieu.terminal = False
    capsys.readouterr()
    assert admin("demander", "secours", "organisation-a", "--dossier", lieu.racine / "x") == 78 and "terminal_requis" in capsys.readouterr().err
    assert not (lieu.racine / "x").exists()


def test_un_agent_peut_demander_et_installer_mais_pas_certifier(lieu, capsys):
    d = lieu.racine / "m"
    lieu.terminal = False
    assert admin("demander", "agent", "serveur-a", "--dossier", d) == 0
    porter(lieu, d)
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78 and "terminal_requis" in capsys.readouterr().err
    lieu.terminal = True
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0
    lieu.terminal = False
    assert admin("installer", lieu.usb, "--dossier", d) == 0


@pytest.mark.parametrize("role", [("controleur", "Zone A"), ("agent", "serveur-a", "--adresse", "bus.exemple"), ("passerelle", "p-1"), ("serveur-de-zone", "zone-a"),
                                  ("serveur-de-zone", "zone-a", "--adresse", "bus exemple"), ("controleur", "zone-a", "--groupe", "g"),
                                  ("souscontroleur", "a" * 60), ("passerelle", "passerelle-1", "--adresse", "::1"), ("controleur", "zone-a", "--numero", "2"), ("secours", "organisation-a", "--numero", "4")])
def test_demande_refusee_sans_rien_ecrire(lieu, role):
    lieu.phrases = [PHRASE]
    assert admin("demander", *role, "--dossier", lieu.racine / "m") == 78
    assert not (lieu.racine / "m").exists()


def test_une_cle_n_est_jamais_ecrasee(lieu, capsys):
    d = lieu.racine / "m"
    assert admin("demander", "passerelle", "1", "--adresse", "::1", "--dossier", d) == 0
    avant = {p.name: p.read_bytes() for p in d.glob("*.cle")}
    assert admin("demander", "passerelle", "1", "--adresse", "::1", "--dossier", d) == 78 and "deja_present" in capsys.readouterr().err
    (d / "passerelle-1.cle").rename(d / "ailleurs")
    os.symlink(d / "absent", d / "agent-serveur-a.cle")
    assert admin("demander", "agent", "serveur-a", "--dossier", d) == 78 and not (d / "absent").exists()
    assert admin("demander", "passerelle", "1", "--adresse", "::1", "--dossier", d) == 78
    assert not (d / "passerelle-1.cle").exists() and (d / "passerelle-1+serveur.cle").read_bytes() == avant["passerelle-1+serveur.cle"]


@pytest.mark.parametrize("rang", [1, 2, 3, 4])
def test_disque_plein_aucune_cle_orpheline(lieu, monkeypatch, rang):
    vrai, vus = ad._sur_le_support, []

    def panne(fd):
        vus.append(fd)
        if len(vus) == rang:
            raise OSError(28, "plus de place")
        vrai(fd)
    monkeypatch.setattr(ad, "_sur_le_support", panne)
    d = lieu.racine / "m"
    assert admin("demander", "passerelle", "1", "--adresse", "::1", "--dossier", d) == 78
    assert not [p for p in d.rglob("*") if p.is_file()]
    monkeypatch.undo()
    assert dm.demander(d, "passerelle", "1", adresses=["::1"])                              # et on peut recommencer


HOSTILES = {
    "telephone": dict(cn="telephone-pixel-a"), "type_inconnu": dict(cn="maitre-zone-a"), "deux_noms": dict(cn=["agent-a", "controleur-zone-a"]),
    "sans_usage": dict(usage=()), "deux_usages": dict(usage=(Usage.CLIENT_AUTH, Usage.SERVER_AUTH)), "autre_usage": dict(usage=(Usage.CODE_SIGNING,)),
    "agent_sans_groupe": dict(), "deux_groupes": dict(ou=["a", "b"]), "controleur_avec_groupe": dict(cn="controleur-zone-a", ou=["a"]),
    "autorite": dict(ou=["principal"], plus=x509.BasicConstraints(ca=True, path_length=None)),
    "nom_sur_un_client": dict(ou=["principal"], noms_serveur=[x509.DNSName("bus.exemple")]),
    "serveur_sans_nom": dict(cn="passerelle-1", usage=(Usage.SERVER_AUTH,)), "serveur_agent": dict(cn="agent-a", usage=(Usage.SERVER_AUTH,), noms_serveur=[x509.DNSName("bus.exemple")]),
    "serveur_courriel": dict(cn="passerelle-1", usage=(Usage.SERVER_AUTH,), noms_serveur=[x509.RFC822Name("a@bus.exemple")]),
    "joker": dict(cn="passerelle-1", usage=(Usage.SERVER_AUTH,), noms_serveur=[x509.DNSName("*.exemple")]),
    "autre_secours": dict(cn="admin-organisation-b"), "p384": dict(ou=["principal"], cle=ec.generate_private_key(ec.SECP384R1())),
    "champ_en_plus": dict(ou=["principal"], autre=["organisation-b"]), "sans_cn": dict(cn=[], autre=["agent-a"]),
    "serveur_adresse_web": dict(cn="passerelle-1", usage=(Usage.SERVER_AUTH,), noms_serveur=[x509.UniformResourceIdentifier("bus.exemple")]),
    "zone_sans_adresse": dict(cn="serveur-zone-a"), "faux_nom_de_zone": dict(cn="serveur-Zone A", usage=(Usage.SERVER_AUTH,), noms_serveur=[x509.DNSName("bus.exemple")]),
    "echappement": dict(cn="agent-\x1b[2J", ou=["principal"]),
}


@pytest.mark.parametrize("cas", HOSTILES)
def test_demande_hostile(lieu, capsys, cas):
    """Une seule mauvaise demande arrête tout : rien n'est certifié, la phrase n'est pas demandée, et rien d'hostile ne s'affiche."""
    (lieu.usb / "bonne.demande").write_text(csr("connecteur-zone-a"))
    (lieu.usb / "mauvaise.demande").write_text(csr(**HOSTILES[cas]))
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78
    dit = capsys.readouterr()
    assert "mauvaise.demande" in dit.err and "\x1b" not in dit.err + dit.out
    assert lieu.phrases == [PHRASE] and noms(lieu.usb) == ["bonne.demande", "mauvaise.demande"]


def test_dossier_de_demandes(lieu, capsys):
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78                                # rien à certifier
    (lieu.usb / "a.demande").write_text(csr("connecteur-zone-a"))
    (lieu.usb / "._a.demande").write_bytes(b"\x00\x05\x16\x07")                                        # ce qu'un Mac laisse sur une clé FAT32
    (lieu.usb / "b.demande").write_text(csr("connecteur-zone-a"))
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78 and "identifiant_en_double" in capsys.readouterr().err
    (lieu.usb / "b.demande").unlink()
    (lieu.usb / "x.cle").write_text("")
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78 and "cle_deplacee" in capsys.readouterr().err
    (lieu.usb / "x.cle").unlink()
    lieu.oui = "non"
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78 and lieu.phrases == [PHRASE] and noms(lieu.usb) == ["._a.demande", "a.demande"]
    lieu.oui = "oui"
    (lieu.usb / "b.demande").write_text(csr("connecteur-zone-b"))
    assert admin("certifier", lieu.usb / "a.demande", "--autorites", lieu.org) == 0 and "connecteur-zone-b.crt" not in noms(lieu.usb)     # un seul fichier
    (lieu.usb / "b.demande").unlink()
    avant = (lieu.usb / "connecteur-zone-a.crt").read_bytes()
    (lieu.usb / "c.demande").write_text(csr("controleur-zone-a"))
    lieu.phrases = [PHRASE]
    capsys.readouterr()
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0                                  # le reste a déjà son certificat
    assert "déjà" in capsys.readouterr().out and (lieu.usb / "connecteur-zone-a.crt").read_bytes() == avant and (lieu.usb / "controleur-zone-a.crt").exists()


def test_horloge_fausse(lieu, capsys, monkeypatch):
    """Hors ligne, une horloge revenue à son départ : refusé avant de demander la phrase, au lieu de rendre des certificats morts."""
    (lieu.usb / "a.demande").write_text(csr("connecteur-zone-a"))
    monkeypatch.setattr(dm, "maintenant_utc", lambda: maintenant_utc() - timedelta(days=400))
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 78 and "horloge_fausse" in capsys.readouterr().err
    assert lieu.phrases == [PHRASE] and noms(lieu.usb) == ["a.demande"]


def test_tout_role_dit_ce_qu_il_pourra():
    for role in dm.ROLES:
        for i in dm.identites(role, "x-1", adresses=["::1"] if role in ("passerelle", "serveur-de-zone") else ()):
            assert i.pourra.startswith("pourra ") and len(i.pourra) < 130


def test_installer_refuse_ce_qui_n_est_pas_a_elle(lieu, capsys, tmp_path):
    d, e = lieu.racine / "m", lieu.racine / "n"
    for x in (d, e):
        assert admin("demander", "connecteur", "zone-a", "--dossier", x) == 0
    porter(lieu, d)
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0
    capsys.readouterr()
    assert admin("installer", lieu.usb, "--dossier", e) == 78 and "cle_refusee" in capsys.readouterr().err    # même nom, autre clé
    assert "connecteur-zone-a.crt" not in noms(e) and "organisation.crt" not in noms(e)
    assert admin("installer", lieu.usb, "--dossier", d) == 0
    empreinte = dm.courte(lire_certificat((lieu.usb / "organisation.crt").read_text()).fingerprint(hashes.SHA256()))
    assert empreinte in capsys.readouterr().out
    assert admin("installer", lieu.usb, "--dossier", d) == 78 and "rien_a_installer" in capsys.readouterr().err
    # une autre organisation du même nom ne remplace pas l'autorité déjà rangée
    ad.creer_organisation([tmp_path / "org2", tmp_path / "org3"], "organisation-a", PHRASE)
    assert admin("demander", "controleur", "zone-a", "--dossier", d) == 0
    autre = tmp_path / "usb2"
    autre.mkdir()
    shutil.copy(d / "a-certifier" / "controleur-zone-a.demande", autre)
    lieu.phrases = [PHRASE]
    assert admin("certifier", autre, "--autorites", tmp_path / "org2") == 0
    assert admin("installer", autre, "--dossier", d) == 78 and "autorite_changee" in capsys.readouterr().err
    assert "controleur-zone-a.crt" not in noms(d)


def test_installer_juge_le_certificat(lieu, capsys):
    """Sur la clé USB, un certificat remplacé par celui d'un autre rôle, ou d'une autre autorité, n'est pas rangé."""
    d = lieu.racine / "m"
    assert admin("demander", "connecteur", "zone-a", "--dossier", d) == admin("demander", "agent", "serveur-a", "--dossier", d) == 0
    porter(lieu, d)
    assert admin("certifier", lieu.usb, "--autorites", lieu.org) == 0
    cle = serialization.load_pem_private_key((d / "connecteur-zone-a.cle").read_bytes(), None)
    ac, cle_ac = ad.ouvrir_autorite(lieu.org, "organisation", PHRASE)
    vrai = (lieu.usb / "connecteur-zone-a.crt").read_text()
    (lieu.usb / "connecteur-zone-a.crt").write_text(next(iter(dm.certifier(ac, cle_ac, [dm.lire_demande(csr("controleur-zone-a", cle=cle))], maintenant_utc()).values())))
    assert admin("installer", lieu.usb, "--dossier", d) == 78 and not list(d.glob("*.crt"))           # la bonne clé, sous un autre nom
    (lieu.usb / "connecteur-zone-a.crt").write_text(vrai)
    shutil.copy(lieu.usb / "agent-serveur-a.crt", lieu.usb / "connecteur-zone-a.crt")
    assert admin("installer", lieu.usb, "--dossier", d) == 78 and not list(d.glob("*.crt"))
    os.chmod(d / "agent-serveur-a.cle", 0o644)
    capsys.readouterr()
    (lieu.usb / "connecteur-zone-a.crt").unlink()
    assert admin("installer", lieu.usb, "--dossier", d) == 78 and "fichier_expose" in capsys.readouterr().err
