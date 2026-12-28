"""Un téléphone rattaché à une autre passerelle de son organisation que les connecteurs. Vrais Mosquitto."""
from __future__ import annotations

import json
import shutil
import time
from datetime import timedelta
from types import SimpleNamespace as NS

import pytest
from federation_outils import Autorite, pem_cle
from test_entree import liste
from test_reseau import A, B, REGLE, Fil, Hub, Reseau, Serveur, attendre, de_serveur, port_libre

from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import mosquitto, reseau
from mqtt_agent_bus.federation.relais import DESCENTE, MONTEE, Inscrit, Passerelle, Table

pytestmark = pytest.mark.skipif(not shutil.which("mosquitto"), reason="Mosquitto absent : à lancer dans l'image d'essai")
P1, P2, MOBILE = f"{A}/passerelle-1", f"{A}/passerelle-2", "telephone-mobile-x"
NOM = f"OU=principal,CN={MOBILE}"
REGLE_T = {**REGLE, "types": ["agent", "telephone"]}


class Monde(Reseau):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.lien2 = Autorite("AC des liens de passerelle-2")
        self.serveur_p2 = Serveur(tmp_path / "passerelle2", self.lien2, de_serveur(self.ac[A], "passerelle-2"), mosquitto.acl_passerelle("passerelle-2"))
        self.telephone, self.appareils = self.ac[A].signataire(MOBILE), Autorite("AC des appareils")
        self.port_telephones = port_libre()
        s = self.serveur_p2
        s.eteindre()
        for nom, texte in (("ac-appareils.pem", self.appareils.pem), ("telephones.crl", liste(self.appareils)), ("mosquitto.conf", mosquitto.configuration(s.port, s.dossier, telephones=self.port_telephones) + "log_type all\n")):
            (s.dossier / nom).write_text(texte)
        s.allumer()

    def appareil(self, cn, groupe="principal", suite=(DESCENTE,), ac=None, port=None, **kw):
        """Client de l'écoute des téléphones ; le certificat ne porte que ce que son autorité y a mis."""
        self.n += 1
        cert, cle = (ac or self.appareils).emettre(cn, groupes=[groupe] if groupe else [], **kw)
        base = self.tmp / f"{self.n}-appareil"
        base.with_suffix(".pem").write_text(cert)
        base.with_suffix(".key").write_text(pem_cle(cle))
        tls = reseau.contexte_client(self.ac[A].pem, str(base.with_suffix(".pem")), str(base.with_suffix(".key")))
        nom = f"OU={groupe},CN={cn}" if groupe else f"CN={cn}"
        f = Fil(NS(port=port or self.port_telephones), tls, cn, [x + nom if x == DESCENTE else x for x in suite if x != DESCENTE or not {"+", "#"} & {*nom}])
        self.fils.append(f)
        return f

    def passerelle(self):
        """Connecteurs chez passerelle-1, téléphone chez passerelle-2, qui appelle passerelle-1."""
        def servir(nom, serveur, lien, table, voisines):
            etat, cn = self.etat(nom), "passerelle-1" if nom == "passerelle" else "passerelle-2"
            p = Passerelle(self.ac[A].signataire(cn), A, etat, self.locale, Table(table), reseau.maintenant_utc())
            self.demarrer(nom, reseau.ServicePasserelle(p, etat, ("127.0.0.1", serveur.port), self.tls(self.ac[A], lien, cn + "+service"), locale=self.locale,
                                                        voisines=voisines))
        a, b, groupe = frozenset({"zone-a"}), frozenset({"zone-b"}), f"{A}/principal"
        servir("passerelle", self.serveur_p, self.lien, [
            Inscrit(f"{A}/connecteur-zone-a", a), Inscrit(f"{B}/connecteur-zone-b", b), Inscrit(P2, a), Inscrit(f"{A}/{MOBILE}", a, groupe, P2)], {})
        servir("passerelle2", self.serveur_p2, self.lien2, [Inscrit(P1, a | b), Inscrit(f"{A}/{MOBILE}", a, groupe)],
               {P1: (("127.0.0.1", self.serveur_p.port), self.tls(self.ac[A], self.lien, "passerelle-2"))})

    def prets(self):
        lus = {(q.zone, q.avec) for q in self.etats["passerelle2"].droits(self.locale, reseau.maintenant_utc())}
        return super().prets() and {("zone-a", "zone-b"), ("zone-b", "zone-a"), ("zone-a", "zone-a")} <= lus

    def fermer(self):
        super().fermer()
        self.serveur_p2.eteindre()


@pytest.fixture
def r(tmp_path):
    x = Monde(tmp_path)
    x.droits("a", "b", sortie=[REGLE_T], entree=[REGLE_T])
    x.droits("a", "a", sortie=[REGLE_T])
    x.droits("b", "a", sortie=[REGLE_T], entree=[REGLE_T])
    x.hubs = {k: Hub(x, k) for k in "ab"}
    x.fils += x.hubs.values()
    x.mobile = x.appareil(MOBILE)
    x.passerelle()
    x.connecteur("a")
    x.connecteur("b")
    assert attendre(lambda: x.mobile.raisons)
    x.mobile.c.publish(reseau.PRESENCE + NOM, "1", qos=1, retain=True)
    yield x
    x.fermer()


def enveloppes(r):
    return [json.loads(t) for _, t in r.mobile.recus if "corps" in json.loads(t)]


@pytest.mark.parametrize("x", ["a", "b"])
def test_question_au_telephone_et_sa_reponse(r, x):
    """Depuis sa propre zone, puis depuis une autre."""
    assert attendre(r.prets, 25)
    r.hubs["b"].outils["agent_send"](to="agent@mobile-x", text="d'accord ?", zone="zone-a", sujet="questions/x") if x == "b" else \
        r.hubs["a"].hub._raw_publish("federation/v1/depot/agent-serveur-a", creer(r, r.agents["a"], "claude@serveur-a", "agent@mobile-x", "zone-a"), 1, False, [])
    assert attendre(lambda: enveloppes(r)), r.hubs[x].recus
    recu = r.mobile.recus[-1][1]
    m = e.verifier(recu, r.locale, r.services["passerelle2"]._p.vigueur.identifiants, moi=f"{A}/{MOBILE}", deposant=P2,
                   maintenant=reseau.maintenant_utc(), zone="zone-a")
    assert [s.nom for s in m.chemin] == [f"{A if x == 'a' else B}/connecteur-zone-{x}", P1, P2]
    r.mobile.publier(MONTEE + NOM, creer(r, r.telephone, "agent@mobile-x", f"claude@serveur-{x}/principal", f"zone-{x}", "oui"))
    assert attendre(lambda: r.hubs[x].recus)
    z = r.hubs[x].recus[0]
    assert z["text"] == "oui" and z["zone"]["verifiee"] and z["zone"]["chemin"] == [P2, P1] and z["zone"]["signe_par"] == f"{A}/{MOBILE}"


def creer(r, signataire, de, vers, zone, texte="d'accord ?"):
    r.n += 1
    t = reseau.maintenant_utc()
    return e.creer(signataire, {
        "id": f"message-{r.n:04}", "zone_origine": "zone-a", "organisation": A, "zone_destination": zone, "nature": "donnee", "sujet": "questions/x",
        "de": de, "vers": vers, "texte": texte, "fil": None, "reponse_a": None, "donnees": None,
        "emis": l.ecrire_date(t), "expire": l.ecrire_date(t + timedelta(minutes=5))}).encode()


def lettre(r, n):
    """Une question de zone-a au téléphone inscrit."""
    r.hubs["a"].hub._raw_publish("federation/v1/depot/agent-serveur-a", creer(r, r.agents["a"], "claude@serveur-a", "agent@mobile-x", "zone-a", n), 1, False, [])


TOUT = ("federation/v1/descente/#", "federation/v1/montee/+", "#", DESCENTE)


@pytest.mark.parametrize("cn, groupe, plus", [
    ("connecteur-zone-a", "principal", {}), ("connecteur-zone-a", None, {}), ("passerelle-2+service", None, {}), ("passerelle-1", None, {}), (MOBILE, None, {}),
    (MOBILE, "serveur-g", {}), ("telephone-mobile-z", "principal", {}), (f"{MOBILE},OU=principal", None, {}), (NOM, None, {}), ("#", None, {}), ("x", None, {"noms": [MOBILE, "x"]})])
def test_autorite_des_appareils_volee(r, cn, groupe, plus):
    """Elle peut imiter un téléphone, jamais une pièce de la fédération : ni couper, ni lire, ni écrire à la place d'un connecteur, d'une voisine ou du service."""
    assert attendre(r.prets, 25)
    intrus = r.appareil(cn, groupe, TOUT, **plus)
    assert attendre(lambda: intrus.raisons)
    for nom in (NOM, MOBILE, "connecteur-zone-a", "passerelle-1", cn):
        if not {"#", "+"} & {*nom}:
            intrus.c.publish(reseau.PRESENCE + nom, "0", qos=1)
            intrus.c.publish(DESCENTE + nom, "{}", qos=1)
            intrus.c.publish(MONTEE + nom, '{"v":1,"presentes":["zone-b"]}', qos=1)
    lettre(r, "pour le vrai")
    assert attendre(lambda: enveloppes(r))
    time.sleep(0.5)
    assert not [t for _, t in intrus.recus if "corps" in t] and "connecteur-zone-a" not in str(intrus.recus)
    assert len(r.mobile.raisons) == 1                                                        # jamais coupé, donc jamais reconnecté
    p2 = r.services["passerelle2"]
    assert set(p2._presents) == {MOBILE} and all(lien.connecte for lien in p2._liens)
    assert "already connected" not in (r.serveur_p2.dossier / "journal").read_text()


def test_chaque_autorite_a_son_ecoute(r):
    """Un certificat de lien n'entre pas chez les téléphones, ni un téléphone sur l'écoute des liens ; une autre autorité, nulle part."""
    for ac, port in ((r.lien2, None), (r.appareils, r.serveur_p2.port), (Autorite("AC des appareils"), None), (r.ac[A], None)):
        f = r.appareil(MOBILE, ac=ac, port=port)
        time.sleep(1)
        assert not f.raisons


def test_un_telephone_au_nom_nu_n_est_pas_ecoute(r):
    """Un certificat de lien au nom d'un téléphone ne peut pas exister ; s'il existait, il ne serait pas ce téléphone."""
    p2 = r.services["passerelle2"]
    faux = Fil(r.serveur_p2, r.tls(r.ac[A], r.lien2, MOBILE), MOBILE, [DESCENTE + MOBILE])
    r.fils.append(faux)
    assert attendre(lambda: faux.raisons) and attendre(lambda: MOBILE in p2._presents)
    faux.c.publish(reseau.PRESENCE + MOBILE, "0", qos=1)
    time.sleep(0.5)
    assert MOBILE in p2._presents and not faux.recus


def test_sujets_du_serveur(r):
    p2 = r.services["passerelle2"]
    lus = {x: p2._du_serveur(MONTEE + x) for x in (NOM, "passerelle-1", MOBILE, f"OU=serveur-g,CN={MOBILE}", f"CN={MOBILE}", f"CN={MOBILE},OU=principal", f"{NOM}\n", f"{NOM},CN=x",
                                                   "OU=principal,CN=connecteur-zone-a", "OU=principal,CN=telephone-inconnu", "")}
    assert lus == {**dict.fromkeys(lus), NOM: MONTEE + MOBILE, "passerelle-1": MONTEE + "passerelle-1", "OU=principal,CN=telephone-inconnu": MONTEE + "telephone-inconnu"}
    assert p2._vers_le_serveur(DESCENTE + MOBILE) == DESCENTE + NOM and p2._vers_le_serveur(DESCENTE + "passerelle-1") == DESCENTE + "passerelle-1"
