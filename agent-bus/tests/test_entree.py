"""Vrai Mosquitto, vrai ``entree`` : une révocation déposée ferme la porte, coupe ce qui est ouvert, puis se dit en service. Rien du dépôt n'est cru sans signature."""
from __future__ import annotations

import json
import shutil
import signal
import subprocess
import threading
import time
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from federation_outils import Autorite, pem_cle
from test_reseau import Fil, attendre, de_serveur, port_libre

from mqtt_agent_bus.federation import entree as en
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto as mq
from mqtt_agent_bus.federation import reseau
from mqtt_agent_bus.federation.certificats import lire_certificat
from mqtt_agent_bus.federation.erreurs import ErreurFederation

pytestmark = pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")


def liste(ac, *pems, depuis=timedelta(0), vie=timedelta(days=90)):
    t = reseau.maintenant_utc() + depuis
    c = x509.CertificateRevocationListBuilder().issuer_name(ac.cert.subject).last_update(t).next_update(t + vie)
    for p in pems:
        c = c.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(lire_certificat(p).serial_number).revocation_date(t).build())
    return c.sign(ac.cle, hashes.SHA384()).public_bytes(serialization.Encoding.PEM).decode()


class Porte:
    """Le dossier de Mosquitto, son dépôt, et un superviseur qui le relance comme systemd (``Restart=always``)."""

    def __init__(self, tmp):
        self.ici, self.depot, self.tmp = tmp / "mosquitto", tmp / "partage", tmp
        self.ici.mkdir()
        self.depot.mkdir()
        self.org, self.liens, self.une, self.deux = Autorite("org"), Autorite("liens"), Autorite("appareils 1"), Autorite("appareils 2")
        self.port, self.telephones, self.n, self.fils, self.vit = port_libre(), port_libre(), 0, [], True
        s = de_serveur(self.org, "passerelle-p1")
        fermee, vide = en.porte_fermee()
        for nom, texte in (("ac.pem", self.liens.pem), ("serveur.pem", s.cert_pem), ("serveur.key", s.cle_pem), ("acl", mq.acl_passerelle("passerelle-p1")),
                           (mq.AC_APPAREILS, self.une.pem + self.deux.pem), (en.ORIGINE, self.une.pem + self.deux.pem), (en.FERMEE, fermee), (mq.TELEPHONES, vide),
                           (mq.CONF, mq.configuration(self.port, str(self.ici), telephones=self.telephones)),
                           ("entree.json", json.dumps({"v": 1, "depot": str(self.depot), "port": self.port, "telephones": self.telephones, "final": str(self.ici)}))):
            (self.ici / nom).write_text(texte)
            (self.ici / nom).chmod(0o600)
        self.e = en.preparer(self.ici / "entree.json")
        self.departs = 0
        self.superviseur = threading.Thread(target=self._relancer, daemon=True)
        self.superviseur.start()
        assert attendre(lambda: self.e._pid())

    def _relancer(self):
        while self.vit:
            self.departs += 1
            with open(self.ici / "journal", "a") as j:
                self.p = subprocess.Popen(["mosquitto", "-c", str(self.ici / mq.CONF)], stdout=j, stderr=j)
            self.p.wait()
            time.sleep(0.1)

    def certificat(self, ac, cn, groupe=None):
        cert, cle = ac.emettre(cn, groupes=[groupe] if groupe else [])
        return cert, cle

    def client(self, cert, cle, port):
        self.n += 1
        a, b = self.tmp / f"{self.n}.pem", self.tmp / f"{self.n}.key"
        a.write_text(cert)
        b.write_text(pem_cle(cle))
        f = Fil(NS(port=port), reseau.contexte_client(self.org.pem, str(a), str(b)), f"c{self.n}")
        self.fils.append(f)
        return f

    def entre(self, paire, port=None, delai=3):
        return attendre(lambda f=self.client(*paire, port or self.telephones): any(not r.is_failure for r in f.raisons), delai)

    def deposer(self, nom, texte):
        en.ecrire(self.depot / nom, texte)

    def posee(self):
        f = self.depot / en.POSEE
        return en.series(f.read_text()) if f.exists() else None

    def tours(self, condition, delai=15):
        def essai():
            self.e.tour()
            return condition()
        return attendre(essai, delai)

    def fermer(self):
        self.vit = False
        for f in self.fils:
            f.fermer()
        self.p.terminate()
        self.superviseur.join(10)


@pytest.fixture
def p(tmp_path):
    x = Porte(tmp_path)
    yield x
    x.fermer()


def serie(paire):
    return lire_certificat(paire[0]).serial_number


def test_ferme_jusqu_a_la_premiere_liste_puis_revoque_et_coupe(p):
    a, b = p.certificat(p.une, "telephone-a", "principal"), p.certificat(p.une, "telephone-b", "principal")
    lien = p.certificat(p.liens, "connecteur-zone-a")
    p.e.tour()
    assert not p.entre(a, delai=1.5) and p.entre(lien, p.port)
    p.deposer(mq.TELEPHONES, liste(p.une))
    assert p.tours(lambda: p.posee() == set()) and p.departs == 1               # rien à couper : un simple rechargement
    fa, fb = p.client(*a, p.telephones), p.client(*b, p.telephones)
    assert attendre(lambda: fa.raisons and fb.raisons)
    p.deposer(mq.TELEPHONES, liste(p.une, a[0], depuis=timedelta(seconds=2)))
    p.e.tour()
    assert serie(a) not in p.posee()                                            # pas encore dit : fa est peut-être toujours relié
    assert p.tours(lambda: p.posee() == {serie(a)}) and p.departs == 2
    assert attendre(lambda: len([r for r in fb.raisons if not r.is_failure]) == 2) and not fa.c.is_connected()
    assert not p.entre(a, delai=1.5) and p.entre(b)
    p.e.tour()
    p.e.tour()
    assert p.departs == 2                                                       # une seule fois


def test_deux_redemarrages_sont_espaces_mais_la_porte_se_ferme_tout_de_suite(p):
    a, b = p.certificat(p.une, "telephone-a", "principal"), p.certificat(p.une, "telephone-b", "principal")
    p.deposer(mq.TELEPHONES, liste(p.une, a[0]))
    assert p.tours(lambda: p.posee() == {serie(a)}) and p.departs == 2
    p.deposer(mq.TELEPHONES, liste(p.une, a[0], b[0], depuis=timedelta(seconds=2)))
    p.e.tour()
    time.sleep(0.5)
    p.e.tour()
    assert not p.entre(b, delai=1.5) and p.departs == 2 and p.posee() == {serie(a)}
    p.e._coupe -= en.ECART
    assert p.tours(lambda: p.posee() == {serie(a), serie(b)}) and p.departs == 3


def test_reprise_apres_un_arret_au_mauvais_moment(p):
    """``entree`` tué entre la pose et le redémarrage : le suivant voit que rien n'a été coupé, et finit."""
    a = p.certificat(p.une, "telephone-a", "principal")
    p.e.tour()
    p.deposer(mq.TELEPHONES, liste(p.une))
    assert p.tours(lambda: p.posee() == set()) and p.departs == 1
    p.e._coupe = time.monotonic()
    p.deposer(mq.TELEPHONES, liste(p.une, a[0], depuis=timedelta(seconds=2)))
    p.e.tour()
    p.e = en.preparer(p.ici / "entree.json")
    assert p.tours(lambda: p.posee() == {serie(a)}) and p.departs == 2


@pytest.mark.parametrize("faire", ["autre_autorite", "meme_nom", "expiree", "future", "abimee", "vide", "ancienne", "lien", "tuyau", "dossier"])
def test_liste_deposee_qui_ne_compte_pas(p, faire):
    a = p.certificat(p.une, "telephone-a", "principal")
    p.deposer(mq.TELEPHONES, liste(p.une, a[0]))
    assert p.tours(lambda: p.posee() == {serie(a)})
    avant, f = (p.ici / mq.TELEPHONES).read_text(), p.depot / mq.TELEPHONES
    if faire in ("lien", "tuyau", "dossier"):
        f.rename(p.depot / "x")
        {"lien": lambda: f.symlink_to(p.depot / "x"), "tuyau": lambda: __import__("os").mkfifo(f), "dossier": f.mkdir}[faire]()
    else:
        p.deposer(mq.TELEPHONES, {
            "autre_autorite": liste(p.liens), "meme_nom": liste(Autorite("appareils 1"), depuis=timedelta(seconds=5)), "expiree": liste(p.une, depuis=timedelta(days=-9), vie=timedelta(days=8)),
            "future": liste(p.une, depuis=timedelta(minutes=5)), "abimee": liste(p.une)[:200], "vide": "", "ancienne": liste(p.une, depuis=timedelta(hours=-1))}[faire])
    p.e.tour()
    assert (p.ici / mq.TELEPHONES).read_text() == avant and not p.entre(a, delai=1.5) and p.departs == 2


def test_seconde_autorite_en_service(p):
    """La liste de la première reste à côté de celle de la seconde : ses appareils entrent encore, sauf les révoqués."""
    a, b, c = (p.certificat(ac, f"telephone-{n}", "principal") for ac, n in ((p.une, "a"), (p.une, "b"), (p.deux, "c")))
    p.deposer(mq.TELEPHONES, liste(p.une, a[0]))
    assert p.tours(lambda: p.posee() == {serie(a)})
    p.deposer(mq.TELEPHONES, liste(p.deux))
    assert p.tours(lambda: (p.depot / en.POSEE).read_text().count("BEGIN") == 2)
    assert p.entre(b) and p.entre(c) and not p.entre(a, delai=1.5) and p.departs == 2


def test_autorite_revoquee_quitte_l_ecoute(p):
    """Volée, elle émettrait des numéros qu'aucune liste ne connaît. Les connexions ouvertes tombent, celles des liens reviennent."""
    a, c, lien = p.certificat(p.une, "telephone-a", "principal"), p.certificat(p.deux, "telephone-c", "principal"), p.certificat(p.liens, "connecteur-zone-a")
    p.deposer(mq.TELEPHONES, liste(p.une) + liste(p.deux))
    assert p.tours(lambda: p.posee() == set()) and p.entre(a) and p.entre(c)
    p.deposer(mq.AC_APPAREILS, p.deux.pem)
    assert p.tours(lambda: p.departs == 2) and attendre(lambda: p.e._pid())
    assert p.entre(c, delai=8) and not p.entre(a, delai=1.5) and p.entre(lien, p.port)
    p.e._coupe -= en.ECART
    p.deposer(mq.AC_APPAREILS, "")                                              # plus aucune : les liens, eux, marchent encore
    assert p.tours(lambda: p.departs == 3) and p.entre(lien, p.port, 8) and not p.entre(c, delai=1.5)


def test_le_depot_n_ajoute_jamais_une_autorite(p):
    pirate = Autorite("appareils 1")
    p.deposer(mq.TELEPHONES, liste(p.une) + liste(pirate))
    for depose in (p.une.pem + p.deux.pem + pirate.pem, "n'importe quoi"):
        p.deposer(mq.AC_APPAREILS, depose)
        p.e.tour()
        assert pirate.pem not in (p.ici / mq.AC_APPAREILS).read_text() and p.une.pem in (p.ici / mq.AC_APPAREILS).read_text()
    assert not p.entre(p.certificat(pirate, "telephone-a", "principal"), delai=1.5)


def test_premiere_liste_des_liens(p):
    """Le serveur a été préparé sans liste : ses réglages changent aussi, une fois."""
    vole, bon = p.certificat(p.liens, "connecteur-zone-b"), p.certificat(p.liens, "connecteur-zone-a")
    f = p.client(*vole, p.port)
    assert p.tours(lambda: f.raisons)
    p.deposer(mq.REVOQUES, liste(p.liens, vole[0]))
    assert p.tours(lambda: p.departs == 2) and p.entre(bon, p.port, 8) and not p.entre(vole, p.port, 1.5) and not f.c.is_connected()
    assert "\ncrlfile " + str(p.ici / mq.REVOQUES) in (p.ici / mq.CONF).read_text()


def test_serveur_arrete(p):
    """Rien n'est envoyé à un processus qui n'est plus lui ; tout est lu à son retour, et seulement alors dit en service."""
    a = p.certificat(p.une, "telephone-a", "principal")
    p.vit = False
    p.p.terminate()
    p.superviseur.join(10)
    p.deposer(mq.TELEPHONES, liste(p.une, a[0]))
    p.e.tour()
    assert p.posee() is None and serie(a) in en.series((p.ici / mq.TELEPHONES).read_text())
    p.vit, p.superviseur = True, threading.Thread(target=p._relancer, daemon=True)
    p.superviseur.start()
    assert p.tours(lambda: p.posee() == {serie(a)}) and p.departs == 2


def test_programme_et_fichier(p, tmp_path):
    import sys
    def lancer(*mots):
        return subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", "entree", "--fichier", str(p.ici / "entree.json"), *mots], stderr=subprocess.PIPE)
    assert lancer("--verifier").wait(20) == 0
    p.deposer(mq.TELEPHONES, liste(p.une))
    x = lancer()
    assert attendre(lambda: p.posee() == set(), 20)
    x.send_signal(signal.SIGTERM)
    assert x.wait(20) == 0
    (p.ici / "ac.pem").chmod(0o666)
    assert lancer().wait(20) == 78 and lancer("--launchd").wait(20) == 0
    (p.ici / "ac.pem").chmod(0o600)
    (p.ici / "entree.json").write_text(l.ecrire_json({"v": 1, "depot": "absent", "port": 1, "telephones": None, "final": "/x"}))
    with pytest.raises(ErreurFederation):
        en.preparer(p.ici / "entree.json")
