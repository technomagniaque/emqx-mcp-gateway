"""T5 : configuration d'une passerelle, signée par son organisation. Qui peut la signer, ce qu'elle change, et ce qu'elle ne peut pas casser."""
import json
from datetime import timedelta

import pytest
from test_connecteur import P1, P2
from test_federation import MAINTENANT, _liste, _marque, code_de, confiance, signataire
from test_relais import A, B, CONNECTEUR_A, CONNECTEUR_B, MOBILE_G, VOISINE, Monde
from test_remise import Reseau

from mqtt_agent_bus.federation import configuration as cf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.relais import DESCENTE, Passerelle, Table

SOEUR = cf.Inscrit(f"{A}/passerelle-3", frozenset({"zone-a"}))
AILLEURS = cf.Inscrit(MOBILE_G.nom, MOBILE_G.zones, MOBILE_G.groupe, SOEUR.nom)
LIEU = f"configurations/{P1}"


def ligne(i):
    return {"nom": i.nom, "zones": sorted(i.zones), "groupe": i.groupe, "par": i.par}


def corps(version=1, membres=(CONNECTEUR_A, CONNECTEUR_B), **change):
    return l.ecrire_json({"v": 1, "organisation": A, "passerelle": "passerelle-1", "zone": "zone-a", "mandat": 1, "version": version,
                          "emis": l.ecrire_date(MAINTENANT), "membres": [ligne(m) for m in membres], "coupures": [],
                          "limites": {"reserve": 1000, "par_seconde": 30}, **change})


def signee(*a, qui="controleur_a", **kw):
    return cf.signer_configuration(corps(*a, **kw), signataire(qui))


class Gere(Monde):
    def __init__(self, *inscrits, gestion=("zone-a",)):
        super().__init__(*inscrits)
        self.gestion, self.table = gestion, self.p.table
        self.rouvrir()

    def rouvrir(self):
        self.p = Passerelle(signataire("passerelle_1"), A, self.etat, self.locale, self.table, MAINTENANT, self.gestion)

    def configurer(self, texte, cn="connecteur-zone-a"):
        r = self.p.traiter(cn, json.dumps({"v": 1, "documents": [{"genre": "configuration", "texte": texte}]}), MAINTENANT)
        self.envois = r.envois
        if r.avis:
            return json.loads(r.avis[1])["avis"]["code"]
        [reponse] = [json.loads(t)["configuration"] for s, t in r.envois if s == DESCENTE + cn and "configuration" in json.loads(t)]
        assert reponse["empreinte"] == cf.lire_configuration(texte).empreinte
        return reponse["code"]

    def membres(self):
        return {i.cn for i in self.p.table}


@pytest.mark.parametrize("qui", ["controleur_a", "admin_a"])
def test_remplace_la_table_et_survit_au_redemarrage(qui):
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, MOBILE_G)
    assert m.configurer(signee(limites={"reserve": 50, "par_seconde": 2}, qui=qui)) is None
    for _ in range(2):
        assert m.membres() == {"connecteur-zone-a", "connecteur-zone-b"} and (m.p.debit._reserve, m.p.debit._par_seconde) == (50, 2)
        m.rouvrir()


@pytest.mark.parametrize("texte, code", [
    (lambda: signee(qui="controleur_b"), "certificat_non_reconnu"), (lambda: signee(qui="serveur_a"), "configuration_non_signee"),
    (lambda: signee(organisation=B, qui="controleur_b"), "configuration_refusee"), (lambda: signee(passerelle="passerelle-2"), "configuration_refusee"),
    (lambda: signee(zone="zone-b", qui="admin_a"), "configuration_refusee"), (lambda: signee(emis="2099-01-01T00:00:00Z"), "dates_incoherentes"),
    (lambda: signee(membres=(CONNECTEUR_B,)), "passerelle_fermee"), (lambda: signee(coupures=[CONNECTEUR_A.nom]), "passerelle_fermee"),
    (lambda: signee().replace("connecteur-zone-b", "connecteur-zone-c").replace('\\"zone-b\\"', '\\"zone-c\\"'), "signature_invalide")])
def test_refusee_et_rien_ne_change(texte, code):
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, MOBILE_G)
    avant = m.membres()
    assert m.configurer(texte()) == code
    assert m.membres() == avant and m.p.configuration is None and m.etat.documents(LIEU) == [] and m.etat.journal_des_configurations(P1) == []


def test_sans_zone_de_gestion_seul_le_fichier_local_compte():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, gestion=())
    assert m.configurer(signee(qui="admin_a")) == "configuration_refusee"
    m.gestion = ("zone-a",)
    m.rouvrir()
    assert m.configurer(signee(membres=(CONNECTEUR_A,))) is None
    m.gestion = ()
    m.rouvrir()
    assert m.membres() == {"connecteur-zone-a", "connecteur-zone-b"}     # gestion fermée ensuite : retour au fichier local


def test_un_telephone_ne_configure_rien():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, MOBILE_G)
    assert m.configurer(signee(), "telephone-mobile-g") == "type_refuse" and m.p.configuration is None


def test_ni_rejeu_ni_contradiction():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B)
    premiere = signee(1)
    assert m.configurer(premiere) is None and m.configurer(signee(2, (CONNECTEUR_A,), qui="admin_a")) is None
    assert m.configurer(premiere) == "document_ancien" and m.configurer(signee(2)) == "document_contradictoire"
    assert m.membres() == {"connecteur-zone-a"}
    assert m.configurer(signee(2, (CONNECTEUR_A,), qui="admin_a")) is None                    # la même, envoyée deux fois
    assert [(x["version"], x["signataire"]) for x in m.etat.journal_des_configurations(P1)] == [(1, f"{A}/controleur-zone-a"), (2, f"{A}/admin-{A}")]


def test_journal_de_ce_qui_change():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B)
    m.configurer(signee(1, (CONNECTEUR_A, CONNECTEUR_B, VOISINE)))
    m.configurer(signee(2, (CONNECTEUR_A, SOEUR, VOISINE), coupures=[VOISINE.nom], limites={"reserve": 10, "par_seconde": 1}))
    autre = cf.Inscrit(VOISINE.nom, frozenset({"zone-b", "zone-c"}))
    m.configurer(signee(3, (CONNECTEUR_A, SOEUR, autre)))
    un, deux, trois = (x["changements"] for x in m.etat.journal_des_configurations(P1))
    assert un["ajoutes"] == sorted(x.nom for x in (CONNECTEUR_A, CONNECTEUR_B, VOISINE)) and un["nombres"]["ajoutes"] == 3
    assert (deux["ajoutes"], deux["retires"], deux["coupes"], deux["modifies"], deux["limites"]) == ([SOEUR.nom], [CONNECTEUR_B.nom], [VOISINE.nom], [], [10, 1])
    assert (trois["retablis"], trois["modifies"], trois["coupes"]) == ([VOISINE.nom], [VOISINE.nom], [])


def test_controleur_revoque_sa_configuration_reste_mais_il_n_en_signe_plus():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, MOBILE_G)
    assert m.configurer(signee(1)) is None
    m.etat.recevoir_revocations(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1], m.locale, MAINTENANT)
    m.rouvrir()
    assert m.membres() == {"connecteur-zone-a", "connecteur-zone-b"}
    assert m.configurer(signee(2, (CONNECTEUR_A,))) == "certificat_revoque"
    assert m.configurer(signee(2, (CONNECTEUR_A, MOBILE_G), qui="admin_a")) is None and "telephone-mobile-g" in m.membres()


def test_membre_coupe():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, VOISINE)
    assert m.configurer(signee(1, (CONNECTEUR_A, CONNECTEUR_B, VOISINE), coupures=[CONNECTEUR_B.nom])) is None
    assert m.deposer("connecteur-zone-b", "{}")[0] == "membre_coupe"
    assert m.deposer("connecteur-zone-a", m.message()) == ("destinataire_injoignable", "destinataire_refuse")      # ni directement, ni par la voisine
    assert code_de(lambda: m.p.accueillir("connecteur-zone-b", MAINTENANT)) == "membre_coupe"
    assert m.configurer(signee(2, (CONNECTEUR_A, CONNECTEUR_B, VOISINE), coupures=[VOISINE.nom])) is None
    assert m.deposer("connecteur-zone-a", m.message()) == (None, None)
    assert m.configurer(signee(3, (CONNECTEUR_A, SOEUR, AILLEURS, VOISINE), coupures=[SOEUR.nom])) is None
    assert m.deposer("connecteur-zone-a", m.message(vers="agent@mobile-g", zones=("zone-a", "zone-a")))[0] == "destinataire_injoignable"
    assert m.configurer(signee(4, (CONNECTEUR_A, SOEUR, VOISINE), coupures=[SOEUR.nom, VOISINE.nom])) is None
    assert m.deposer("connecteur-zone-a", m.message())[0] == "destinataire_injoignable"


@pytest.mark.parametrize("change", [
    {"membres": (CONNECTEUR_A, CONNECTEUR_A)}, {"coupures": [CONNECTEUR_A.nom, "organisation-z/connecteur-zone-z"]}, {"passerelle": "connecteur-zone-a"},
    {"limites": {"reserve": 9, "par_seconde": 30}}, {"limites": {"reserve": 100_001, "par_seconde": 30}}, {"limites": {"reserve": 10, "par_seconde": 0}},
    {"limites": {"reserve": 10, "par_seconde": 10_001}}, {"limites": {"reserve": 10}}, {"membres": (CONNECTEUR_A, cf.Inscrit(P1, frozenset({"zone-a"})))},
    {"v": 2}, {"inconnu": 1}, {"version": 0}])
def test_corps_refuse_avant_meme_la_signature(change):
    with pytest.raises(l.ErreurFederation):
        signee(**change)
    cf.lire_corps(corps(limites={"reserve": 10, "par_seconde": 1}))
    cf.lire_corps(corps(limites={"reserve": 100_000, "par_seconde": 10_000}))


def test_montree_seulement_au_gestionnaire():
    autre = cf.Inscrit(f"{B}/connecteur-zone-a", frozenset({"zone-a"}))
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, VOISINE, SOEUR)
    assert m.configurer(signee(1, (CONNECTEUR_A, CONNECTEUR_B, VOISINE, SOEUR))) is None
    vus = {i.cn: LIEU in m.p.accueillir(i.cn, MAINTENANT)[0][1] for i in m.p.table}
    assert vus == {"connecteur-zone-a": True, "connecteur-zone-b": False, "passerelle-2": False, "passerelle-3": False}
    ici = cf.Inscrit(f"{A}/connecteur-zone-c", frozenset({"zone-c"}))                 # même organisation, mais zone qui ne gère pas
    assert not m.p._gere(autre) and not m.p._gere(ici) and m.p._gere(CONNECTEUR_A)
    assert m.configurer(signee(2, (autre, CONNECTEUR_B))) == "passerelle_fermee"      # zone de gestion, mais connecteur d'une autre organisation


def test_de_la_zone_a_la_passerelle_et_retour():
    r = Reseau()
    r.m.__class__, r.m.gestion, r.m.table = Gere, ("zone-a",), Table([CONNECTEUR_A, CONNECTEUR_B, MOBILE_G])
    r.m.rouvrir()
    r.p = r.m.p
    a, b = r.connecteur("zone-a", A, (P1, P2)), r.connecteur("zone-b", B)
    r.echanger()
    assert a.publier("configuration", signee(membres=(CONNECTEUR_A,), coupures=[CONNECTEUR_A.nom]), MAINTENANT) is None
    envois = a.prendre_envois()
    assert [p for p, _ in envois] == [P1]                                                       # jamais montrée à une autre passerelle
    for _ in range(2):
        for sujet, t in r.p.traiter("connecteur-zone-a", envois[0][1], MAINTENANT).envois:
            assert sujet == DESCENTE + "connecteur-zone-a" and a.recevoir(P1, t, MAINTENANT) is None
    [alerte] = a.prendre_alertes()                                                              # une seule fois
    assert (alerte.code, alerte.motif, alerte.document) == ("configuration_refusee", "passerelle_fermee", LIEU)
    assert a.publier("configuration", signee(2), MAINTENANT) is None
    r.echanger()                                                                                # l'envoi direct a pu se perdre : la liste le rattrape
    assert [x.code for x in a.prendre_alertes()] == ["configuration_acceptee"] and r.p.configuration.version == 2
    assert LIEU not in dict((x, 1) for x, _, _ in b._etat.pieces())
    assert a.publier("configuration", signee(1), MAINTENANT) == "document_ancien"


def test_autre_connecteur_de_gestion_tenu_au_courant():
    m = Gere(CONNECTEUR_A, CONNECTEUR_B, gestion=("zone-a", "zone-b"))
    double = cf.Inscrit(f"{A}/connecteur-zone-b", frozenset({"zone-b"}))
    assert m.configurer(signee(1, (CONNECTEUR_A, double))) is None
    assert [s for s, t in m.envois if "documents" in json.loads(t)] == [DESCENTE + "connecteur-zone-b"]
    assert m.configurer(signee(1, (CONNECTEUR_A, double))) is None and len(m.envois) == 1        # déjà connue : elle ne repart pas


def test_mandat_depasse():
    etat = Etat(":memory:")
    etat._base.execute("INSERT INTO mandats VALUES (?, ?)", (f"zone-a/{A}", 2))
    assert code_de(lambda: etat.recevoir_configuration(signee(), confiance(), MAINTENANT)) == "mandat_depasse"
    assert etat.recevoir_configuration(signee(mandat=2), confiance(), MAINTENANT + timedelta(minutes=1)).mandat == 2
