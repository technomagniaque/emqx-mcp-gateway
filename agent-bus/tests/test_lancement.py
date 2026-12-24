"""Programmes ``mqtt-agent-bus passerelle`` et ``connecteur`` : fichier local jugé en entier, puis service tenu jusqu'à SIGTERM."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest
from test_relais import A, B
from test_reseau import REGLE, Hub, P, Reseau, attendre, envoyer, recus

from mqtt_agent_bus.federation import lancement as la
from mqtt_agent_bus.federation import lecture as l


class Programmes(Reseau):
    """Le même montage, mais chaque service est un vrai programme lancé depuis son fichier."""

    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.processus = {}
        self.ecrire("confiance.json", l.ecrire_json({
            "v": 1, "organisations": {o: {"ac_pem": ac.pem, "ac_appareils_pem": "", "revoquee": False} for o, ac in self.ac.items()},
            "zones": {f"zone-{x}": {"organisations": [o], "criticite": "standard", "controleurs": {o: f"claude@maitre-{x}/principal"}}
                      for x, o in (("a", A), ("b", B))}, "certificats_revoques": []}))

    def ecrire(self, nom, texte, mode=0o600):
        (self.tmp / nom).touch(mode)
        (self.tmp / nom).write_text(texte)
        (self.tmp / nom).chmod(mode)
        return nom

    def paire(self, nom, s):
        return {"certificat": self.ecrire(f"{nom}.pem", s.cert_pem), "cle": self.ecrire(f"{nom}.key", s.cle_pem)}

    def liaison(self, nom, port, ac_serveur, emetteur, cn):
        return {"hote": "127.0.0.1", "port": port, "ac": self.ecrire(f"{nom}.ac", ac_serveur.pem), **self.paire(nom, emetteur.signataire(cn))}

    def fichier_passerelle(self, **change):
        membres = [{"nom": f"{o}/connecteur-zone-{x}", "zones": [f"zone-{x}"], "groupe": None, "par": None} for x, o in (("a", A), ("b", B))]
        return self.ecrire("passerelle.json", json.dumps({
            "v": 1, "organisation": A, "confiance": "confiance.json", "base": "passerelle.db", "identite": self.paire("identite-p", self.identite_p),
            "serveur": self.liaison("lien-p", self.serveur_p.port, self.ac[A], self.lien, "passerelle-1"), "membres": membres, "gestion": ["zone-a"],
            "voisines": [], **change}))

    def fichier_connecteur(self, x, **change):
        o, cn, ac = A if x == "a" else B, f"connecteur-zone-{x}", self.zones_ac[f"zone-{x}"]
        return self.ecrire(f"connecteur-{x}.json", json.dumps({
            "v": 1, "organisation": o, "confiance": "confiance.json", "base": f"{x}.db", "identite": self.paire(f"identite-{x}", self.ac[o].signataire(cn)),
            "zone": self.liaison(f"lien-{x}", self.serveurs[x].port, ac, ac, cn),
            "passerelles": [{"nom": P, **self.liaison(f"lien-{x}-p", self.serveur_p.port, self.ac[A], self.lien, cn)}],
            "prefixe": "agents", "avis_non_lu": True, "avis_de_relais": ["administrateurs", "controleurs"], **change}))

    def lancer(self, role, fichier, *options):
        self.processus[fichier] = subprocess.Popen([sys.executable, "-m", "mqtt_agent_bus", role, "--fichier", str(self.tmp / fichier), *options],
                                                   stderr=open(self.tmp / f"{fichier}.journal", "a"), stdout=subprocess.DEVNULL)
        return self.processus[fichier]

    def fermer(self):
        for p in self.processus.values():
            if p.poll() is None:
                p.kill()
                p.wait()
        super().fermer()


@pytest.fixture
def r(tmp_path):
    if not shutil.which("mosquitto"):
        pytest.skip("mosquitto absent")
    x = Programmes(tmp_path)
    yield x
    x.fermer()


def test_trois_programmes_un_message_puis_un_arret_propre(r):
    r.droits("a", "b", sortie=[REGLE], entree=[REGLE])
    r.droits("b", "a", sortie=[REGLE], entree=[REGLE])
    r.recepteur = Hub(r, "b")
    r.fils.append(r.recepteur)
    r.emetteur = r.agent("a", "agent-serveur-a", "federation/v1/refus/agent-serveur-a")
    r.lancer("passerelle", r.fichier_passerelle())
    r.lancer("connecteur", r.fichier_connecteur("a"))
    r.lancer("connecteur", r.fichier_connecteur("b"))
    assert attendre(lambda: r.emetteur.raisons, 10)

    def arrive():
        envoyer(r, f"message-{time.monotonic_ns()}")
        return attendre(lambda: recus(r), 2)
    assert attendre(arrive, 40), {f.name: f.read_text()[-1500:] for f in r.tmp.glob("*.journal")}
    for p in r.processus.values():
        p.send_signal(signal.SIGTERM)
    assert [p.wait(20) for p in r.processus.values()] == [0, 0, 0]
    assert oct((r.tmp / "passerelle.db").stat().st_mode)[-3:] == "600"


def test_verifier_ne_touche_a_rien(r):
    for role, fichier in (("passerelle", r.fichier_passerelle()), ("connecteur", r.fichier_connecteur("a"))):
        assert r.lancer(role, fichier, "--verifier").wait(20) == 0
    assert not (r.tmp / "passerelle.db").exists() and not (r.tmp / "a.db").exists()


def code(faire):
    with pytest.raises(l.ErreurFederation) as exc:
        faire()
    return exc.value.code


@pytest.mark.parametrize("change", [
    {"v": 2}, {"inconnu": 1}, {"gestion": "zone-a"}, {"membres": [{"nom": "x"}]}, {"base": ""}, {"base": ":memory:"}, {"voisines": [{"nom": f"{B}/passerelle-2"}]}])
def test_fichier_mal_ecrit(r, change):
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(**change), essai=True)) in ("champ_invalide", "version_inconnue")


@pytest.mark.parametrize("mode, nom, attendu", [
    (0o640, "identite-p.key", "fichier_expose"), (0o604, "lien-p.key", "fichier_expose"), (0o620, "passerelle.json", "fichier_expose"),
    (0o602, "confiance.json", "fichier_expose"), (0o644, "confiance.json", None), (0o644, "identite-p.pem", None), (0o664, "lien-p.ac", "fichier_expose")])
def test_droits_des_fichiers(r, mode, nom, attendu):
    """Une clé ne se lit que par son propriétaire ; rien de ce qui décide de la confiance ne s'écrit par un autre."""
    r.fichier_passerelle()
    (r.tmp / nom).chmod(mode)
    def faire():
        return la.preparer("passerelle", r.tmp / "passerelle.json", essai=True)
    assert code(faire) == attendu if attendu else faire()


def test_certificats_qui_ne_vont_pas(r):
    mauvais = r.paire("autre", r.ac[A].signataire("connecteur-zone-a"))
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(identite=mauvais), essai=True)) == "type_refuse"
    lien = r.liaison("lien-x", 1, r.ac[A], r.lien, "passerelle-9")
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(serveur=lien), essai=True)) == "certificat_du_lien"
    croise = {**r.paire("un", r.identite_p), "cle": r.paire("deux", r.ac[A].signataire("passerelle-1"))["cle"]}
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(identite=croise), essai=True)) == "cle_refusee"
    etranger = r.paire("etranger", r.ac[B].signataire("passerelle-1"))
    assert code(lambda: la.preparer("passerelle", r.tmp / r.fichier_passerelle(identite=etranger), essai=True)) == "certificat_non_reconnu"


def test_erreur_de_configuration_dite_sans_pile_ni_secret(r):
    f = r.fichier_passerelle()
    os.unlink(r.tmp / "identite-p.key")
    assert r.lancer("passerelle", f).wait(20) == 78
    texte = (r.tmp / f"{f}.journal").read_text()
    assert "identite-p.key" in texte and "Traceback" not in texte and "PRIVATE" not in texte


def test_reglages_transmis(r):
    c = la.preparer("connecteur", r.tmp / r.fichier_connecteur("a", avis_non_lu=False, avis_de_relais=[]), essai=True)._c
    assert (c._avis_non_lu, c._avis_de_relais, c.passerelles) == (False, (), (P,))
    p = la.preparer("passerelle", r.tmp / r.fichier_passerelle(), essai=True)._p
    assert p.gestion == {"zone-a"} and {i.cn for i in p.table} == {"connecteur-zone-a", "connecteur-zone-b"}
