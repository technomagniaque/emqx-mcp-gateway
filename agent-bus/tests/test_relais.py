"""Cœur de la passerelle, sans réseau : chemins, droits de chaque côté, avis discrets, file de sortie."""
import json
from datetime import timedelta

import pytest
from test_federation import MAINTENANT, _liste, _marque, code_de, confiance, signataire
from test_federation_vecteurs import V

from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import etat as et
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.relais import DESCENTE, Inscrit, Passerelle, Table

A, B = "organisation-a", "organisation-b"
CONNECTEUR_A = Inscrit(f"{A}/connecteur-zone-a", frozenset({"zone-a"}))
CONNECTEUR_B = Inscrit(f"{B}/connecteur-zone-b", frozenset({"zone-b"}))
MOBILE_G = Inscrit(f"{A}/telephone-mobile-g", frozenset({"zone-a"}), f"{A}/serveur-g")
VOISINE = Inscrit(f"{B}/passerelle-2", frozenset({"zone-b"}))
VOISINE_A = Inscrit(f"{A}/passerelle-1", frozenset({"zone-a"}))
SOEUR = Inscrit(f"{A}/passerelle-2", frozenset({"zone-a"}))
AILLEURS = Inscrit(MOBILE_G.nom, MOBILE_G.zones, MOBILE_G.groupe, SOEUR.nom)        # rattaché à l'autre passerelle de son organisation
TOUS = ["agent", "controleur", "souscontroleur", "telephone"]


def regle(**change):
    return {"types": TOUS, "auteurs": ["*"], "groupes": ["*"], "donnees": True, "ordres": False, "sujets": ["questions/*"],
            "signataires_ordres": [], "destinataires": ["*"], **change}


class Monde:
    def __init__(self, *inscrits, moi="passerelle_1", droits=("sortie", "entree", "interne"), attributions=True):
        self.etat, self.moi, self.version, self.n = Etat(":memory:"), moi, 10, 0
        self.locale = confiance()
        for x in V["reglages"]:
            if x["nom"] in ("ouverture_jamais", "ouverture_jamais_b"):
                self.etat.recevoir_reglages(x["document"], self.locale, MAINTENANT)
        if attributions:
            self.etat.recevoir_attribution(next(x["document"] for x in V["attributions"] if x["nom"] == "groupe_g"), self.locale, MAINTENANT)
        if "sortie" in droits:
            self.droits("zone-a", "zone-b", sortie=[regle()])
        if "entree" in droits:
            self.droits("zone-b", "zone-a", entree=[regle()])
        if "interne" in droits:
            self.droits("zone-a", "zone-a", sortie=[regle()])
        self.p = Passerelle(signataire(moi), A if moi == "passerelle_1" else B, self.etat, self.locale,
                            Table(inscrits or (CONNECTEUR_A, CONNECTEUR_B, MOBILE_G)), MAINTENANT)

    def droits(self, zone, avec, sortie=(), entree=()):
        organisation, qui = (A, "controleur_a") if zone == "zone-a" else (B, "controleur_b")
        self.version += 1
        corps = l.ecrire_json({"v": 1, "zone": zone, "avec": avec, "mandats": {organisation: 1}, "version": self.version,
                               "emis": l.ecrire_date(MAINTENANT), "sortie": list(sortie), "entree": list(entree), "ouvertures": []})
        self.etat.recevoir_droits(d.signer_droits(corps, [(organisation, signataire(qui))]), self.locale, MAINTENANT)
        if hasattr(self, "p"):
            self.p.rafraichir(MAINTENANT)

    def message(self, qui="serveur_a", de="claude@serveur-a", vers="claude@serveur-b", zones=("zone-a", "zone-b"), saut="connecteur_a",
                suivant=None, **change):
        self.n += 1
        env = e.creer(signataire(qui), {
            "id": f"message-{self.n:04}", "zone_origine": zones[0], "organisation": A if zones[0] == "zone-a" else B,
            "zone_destination": zones[1], "nature": "donnee", "sujet": "questions/materiel", "de": de, "vers": vers, "texte": "secret du message",
            "fil": None, "reponse_a": None, "donnees": None, "emis": l.ecrire_date(MAINTENANT),
            "expire": l.ecrire_date(MAINTENANT + timedelta(minutes=5)), **change})
        if saut:
            env = e.ajouter_saut(env, signataire(saut), B if saut == "connecteur_b" else A, suivant or self.p.nom, MAINTENANT)
        return env

    def file(self):
        return [(s.sujet.removeprefix(DESCENTE), s.texte) for s in self.etat.a_envoyer(MAINTENANT)]

    def deposer(self, cn, texte):
        r = self.p.traiter(cn, texte, MAINTENANT)
        assert r.avis is None or r.avis[0] == DESCENTE + cn
        assert r.avis is None or "secret" not in r.avis[1]
        return r.code, r.avis and json.loads(r.avis[1])["avis"]["code"]


def test_d_un_connecteur_a_l_autre():
    m = Monde()
    assert m.deposer("connecteur-zone-a", m.message()) == (None, None)
    [(cn, texte)] = m.file()
    assert cn == "connecteur-zone-b"
    recu = e.verifier(texte, m.locale, m.p.vigueur.identifiants, moi=CONNECTEUR_B.nom, deposant=m.p.nom, maintenant=MAINTENANT)
    assert [s.nom for s in recu.chemin] == [CONNECTEUR_A.nom, m.p.nom]


def test_telephone_vers_sa_zone_et_vers_une_autre():
    m = Monde()
    pour = {"qui": "telephone_g", "de": "agent@mobile-g", "saut": None}
    assert m.deposer("telephone-mobile-g", m.message(**pour, zones=("zone-a", "zone-a"), vers="claude@serveur-a"))[0] is None
    assert m.deposer("telephone-mobile-g", m.message(**pour))[0] is None
    assert [cn for cn, _ in m.file()] == ["connecteur-zone-a", "connecteur-zone-b"]


def test_vers_un_telephone():
    m = Monde()
    m.droits("zone-b", "zone-a", sortie=[regle()], entree=[regle()])
    m.droits("zone-a", "zone-b", sortie=[regle()], entree=[regle()])
    assert m.deposer("connecteur-zone-a", m.message(vers="agent@mobile-g", zones=("zone-a", "zone-a")))[0] is None
    de_b = m.message("serveur_b", "claude@serveur-b", "agent@mobile-g", ("zone-b", "zone-a"), "connecteur_b")
    assert m.deposer("connecteur-zone-b", de_b)[0] is None
    assert [cn for cn, _ in m.file()] == ["telephone-mobile-g"] * 2


def test_telephone_rattache_a_l_autre_passerelle_de_sa_zone():
    m = Monde(CONNECTEUR_A, CONNECTEUR_B, SOEUR, AILLEURS)
    m.droits("zone-b", "zone-a", sortie=[regle()], entree=[regle()])
    m.droits("zone-a", "zone-b", sortie=[regle()], entree=[regle()])
    assert m.deposer("connecteur-zone-a", m.message(vers="agent@mobile-g", zones=("zone-a", "zone-a")))[0] is None
    assert m.deposer("connecteur-zone-b", m.message("serveur_b", "claude@serveur-b", "agent@mobile-g", ("zone-b", "zone-a"), "connecteur_b"))[0] is None
    assert [cn for cn, _ in m.file()] == ["passerelle-2"] * 2
    # Ici, ce n'est pas un membre : il ne dépose rien et ne reçoit aucun document.
    assert code_de(lambda: m.p.table.membre("telephone-mobile-g")) == "membre_inconnu" and AILLEURS not in list(m.p.table)


def test_ordre_a_un_telephone_d_une_autre_passerelle_refuse_des_la_premiere():
    m = Monde(CONNECTEUR_A, SOEUR, AILLEURS)
    ordre = m.message(vers="agent@mobile-g", zones=("zone-a", "zone-a"), nature="ordre")
    assert m.deposer("connecteur-zone-a", ordre)[0] == "pas_controleur"


def test_deux_passerelles_chacune_applique_les_droits_de_son_cote():
    depart = Monde(CONNECTEUR_A, VOISINE, droits=("sortie",))
    assert depart.deposer("connecteur-zone-a", depart.message())[0] is None
    [(cn, texte)] = depart.file()
    assert cn == "passerelle-2"
    arrivee = Monde(CONNECTEUR_B, VOISINE_A, moi="passerelle_2", droits=("entree",), attributions=False)
    assert arrivee.deposer("passerelle-1", texte)[0] is None
    assert arrivee.file()[0][0] == "connecteur-zone-b"
    ferme = Monde(CONNECTEUR_B, VOISINE_A, moi="passerelle_2", droits=("sortie",))
    assert ferme.deposer("passerelle-1", texte) == ("droits_absents", "destinataire_refuse")


def test_passerelle_de_passage_n_applique_aucun_droit_et_ne_revient_pas_en_arriere():
    m = Monde(CONNECTEUR_A, Inscrit(f"{B}/passerelle-2", frozenset({"zone-a", "zone-b"})), droits=("sortie",))
    assert m.deposer("connecteur-zone-a", m.message())[0] is None
    texte = m.file()[0][1]
    seule = Monde(VOISINE_A, moi="passerelle_2", droits=(), attributions=False)
    assert seule.deposer("passerelle-1", texte) == ("destinataire_injoignable", "destinataire_refuse")
    retour = Monde(Inscrit(VOISINE_A.nom, frozenset({"zone-a", "zone-b"})), moi="passerelle_2", droits=(), attributions=False)
    assert retour.deposer("passerelle-1", texte) == ("destinataire_injoignable", "destinataire_refuse")


def test_sans_chemin_vers_le_destinataire():
    for autre in (Inscrit(f"{B}/passerelle-2", frozenset({"zone-c"})),
                  Inscrit(f"{B}/telephone-mobile-b", frozenset({"zone-b"}), f"{B}/principal")):
        m = Monde(CONNECTEUR_A, autre)
        assert m.deposer("connecteur-zone-a", m.message()) == ("destinataire_injoignable", "destinataire_refuse")
    m = Monde(MOBILE_G)
    texte = m.message("telephone_g", "agent@mobile-g", "claude@serveur-a", ("zone-a", "zone-a"), None)
    assert m.deposer("telephone-mobile-g", texte)[0] == "destinataire_injoignable"


def test_d_une_autre_zone_vers_un_telephone_retire():
    m = Monde(attributions=False)
    m.droits("zone-b", "zone-a", sortie=[regle()])
    m.droits("zone-a", "zone-b", entree=[regle()])
    texte = m.message("serveur_b", "claude@serveur-b", "agent@mobile-g", ("zone-b", "zone-a"), "connecteur_b")
    assert m.deposer("connecteur-zone-b", texte) == ("identifiant_non_attribue", "destinataire_refuse")


# --- refus ------------------------------------------------------------------------------------------------------------------

def test_inconnu_et_interdit_donnent_le_meme_avis():
    m = Monde()
    m.droits("zone-b", "zone-a", entree=[regle(destinataires=["claude@serveur-b"])])
    interdit = m.p.traiter("connecteur-zone-a", m.message(vers="claude@serveur-b2", id="message-meme"), MAINTENANT)
    sans = Monde(CONNECTEUR_A, MOBILE_G)
    absent = sans.p.traiter("connecteur-zone-a", sans.message(id="message-meme"), MAINTENANT)
    assert interdit.avis == absent.avis and interdit.code != absent.code
    assert m.file() == sans.file() == []


def test_zone_inconnue_et_zone_sans_accord_donnent_le_meme_code():
    """Même avec une fausse signature : personne ne sonde la liste des clients."""
    m = Monde()
    for qui in ("serveur_a", "serveur_b"):
        codes = {m.deposer("connecteur-zone-a", m.message(qui, zones=("zone-a", z))) for z in ("zone-c", "zone-inconnue")}
        assert codes == {("droits_absents", "droits_absents")}


def test_un_membre_ne_represente_que_ses_zones():
    m = Monde()
    texte = m.message()
    assert m.deposer("connecteur-zone-b", texte)[0] == "zone_non_representee"
    assert m.deposer("telephone-mobile-g", texte)[0] == "chemin_incoherent"
    assert m.deposer("connecteur-zone-c", texte) == ("membre_inconnu", None)
    assert m.deposer("connecteur-zone-a", texte)[0] is None


def test_un_refus_ne_marque_pas_le_message():
    m = Monde(droits=("entree",))
    texte = m.message()
    assert m.deposer("connecteur-zone-a", texte)[0] == "droits_absents"
    m.droits("zone-a", "zone-b", sortie=[regle()])
    assert m.deposer("connecteur-zone-a", texte) == (None, None)
    assert m.deposer("connecteur-zone-a", texte) == ("rejeu", "rejeu")
    assert len(m.file()) == 1


@pytest.mark.parametrize("sens", ["sortie", "entree"])
def test_droits_des_deux_cotes(sens):
    m = Monde()
    zones = ("zone-a", "zone-b") if sens == "sortie" else ("zone-b", "zone-a")
    m.droits(*zones, **{sens: [regle(sujets=["autre/*"])]})
    vrai, avis = m.deposer("connecteur-zone-a", m.message())
    assert vrai != "destinataire_refuse" and avis == (vrai if sens == "sortie" else "destinataire_refuse")
    assert m.file() == []


def test_telephone_retire_de_son_groupe():
    m = Monde(attributions=False)
    texte = m.message("telephone_g", "agent@mobile-g", saut=None)
    assert m.deposer("telephone-mobile-g", texte)[0] == "identifiant_non_attribue"
    assert m.deposer("connecteur-zone-a", m.message(vers="agent@mobile-g", zones=("zone-a", "zone-a")))[0] == "identifiant_non_attribue"


@pytest.mark.parametrize("texte", ["", "{", "null", "[]", '{"v":1}', "\x00", "é" * 70000])
def test_texte_illisible(texte):
    m = Monde()
    r = m.p.traiter("connecteur-zone-a", texte, MAINTENANT)
    assert r.code and json.loads(r.avis[1])["avis"]["id"] is None


def test_connecteur_revoque_apres_rafraichissement():
    m = Monde()
    m.etat.recevoir_revocations(_liste(1, "admin_a", revoques=[_marque("connecteur_a")])[1], m.locale, MAINTENANT)
    m.p.rafraichir(MAINTENANT)
    assert m.deposer("connecteur-zone-a", m.message())[0] == "certificat_revoque"


def test_nouveau_numero_donne_seulement_a_qui_peut_ecrire():
    m = Monde()
    corps = l.ecrire_json({"v": 1, "organisation": B, "zone": "zone-b", "groupe": None, "mandat": 1, "version": 50,
                           "emis": l.ecrire_date(MAINTENANT), "brules": {"serveur-c": 1}, "suspendus": [], "preuves": []})
    m.etat.recevoir_identifiants(idf.signer_identifiants(corps, signataire("controleur_b")), m.locale, MAINTENANT)
    m.p.rafraichir(MAINTENANT)
    vrai, avis = m.deposer("connecteur-zone-a", m.message(vers="claude@serveur-c"))
    assert vrai == avis != "destinataire_refuse"
    m.droits("zone-b", "zone-a", entree=[regle(destinataires=["claude@serveur-b"])])
    assert m.deposer("connecteur-zone-a", m.message(vers="claude@serveur-c"))[1] == "destinataire_refuse"
    m.droits("zone-b", "zone-a", entree=[regle()])
    m.droits("zone-a", "zone-b", sortie=[regle()])
    loin = Monde(CONNECTEUR_A, VOISINE)
    loin.etat.recevoir_identifiants(idf.signer_identifiants(corps, signataire("controleur_b")), loin.locale, MAINTENANT)
    loin.p.rafraichir(MAINTENANT)
    assert loin.deposer("connecteur-zone-a", loin.message(vers="claude@serveur-c"))[0] is None      # la passerelle d'arrivée jugera


def test_file_pleine_du_destinataire(monkeypatch):
    monkeypatch.setattr(et, "MAX_FILE", 1)
    m = Monde()
    m.deposer("connecteur-zone-a", m.message())
    assert m.deposer("connecteur-zone-a", m.message()) == ("file_pleine", "file_pleine")


@pytest.mark.parametrize("inscrits", [
    [CONNECTEUR_A, Inscrit(f"{B}/connecteur-zone-a", frozenset({"zone-a"}))],
    [Inscrit(f"{A}/connecteur-zone-a", frozenset({"zone-a", "zone-b"}))],
    [Inscrit(f"{A}/telephone-mobile-g", frozenset({"zone-a"}))],
    [Inscrit(f"{A}/telephone-mobile-g", frozenset({"zone-a", "zone-b"}), f"{A}/serveur-g")],
    [Inscrit(f"{A}/telephone-mobile-g-ordres", frozenset({"zone-a"}), f"{A}/serveur-g")],
    [Inscrit(f"{A}/passerelle-2", frozenset({"zone-a"}), f"{A}/serveur-g")],
    [Inscrit(f"{A}/agent-serveur-a", frozenset({"zone-a"}))],
    [AILLEURS],                                                                                       # sa passerelle n'est pas une voisine
    [AILLEURS, SOEUR, MOBILE_G],                                                                      # rattaché ici et ailleurs
    [AILLEURS, Inscrit(SOEUR.nom, frozenset({"zone-b"}))],                                            # voisine d'une autre zone
    [Inscrit(MOBILE_G.nom, MOBILE_G.zones, MOBILE_G.groupe, f"{B}/passerelle-2"), Inscrit(f"{B}/passerelle-2", frozenset({"zone-a"}))],
    [CONNECTEUR_B, Inscrit(MOBILE_G.nom, MOBILE_G.zones, MOBILE_G.groupe, CONNECTEUR_A.nom), CONNECTEUR_A],
    [SOEUR, Inscrit(CONNECTEUR_A.nom, CONNECTEUR_A.zones, None, SOEUR.nom)],
])
def test_table_impossible(inscrits):
    assert code_de(lambda: Table(inscrits)) in ("identifiant_en_double", "champ_invalide", "type_inconnu")
