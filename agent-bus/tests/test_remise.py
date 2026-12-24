"""Remise des documents : l'ordre d'arrivée ne change rien, chacun ne voit que ses zones, une passerelle qui retient se remarque."""
import json
import random
from datetime import timedelta

import pytest
from test_connecteur import P1, P2
from test_federation import MAINTENANT, _liste, _marque, confiance, signataire
from test_federation_vecteurs import V
from test_relais import A, B, CONNECTEUR_A, CONNECTEUR_B, MOBILE_G, VOISINE, VOISINE_A, Monde, regle

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import remise as rm
from mqtt_agent_bus.federation.connecteur import Connecteur
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.relais import DESCENTE, Inscrit, Passerelle, Table
from mqtt_agent_bus.federation.remise import MAX_ESSAIS, Comparaison, Registre, inventaire

SCENARIOS = [(c, l.date_utc(c["fin"], "fin") if "fin" in c else MAINTENANT) for x in ("vols", "pannes") for c in V[x]["cas"]]


def empreintes(etat, quand=MAINTENANT):
    return {lieu: p.corps for lieu, p in inventaire(etat, quand).items()}


def roles(etat, c, fin):
    conf, lus = etat.confiance(confiance(), fin), {}
    for nom, x in {**V["identites"], "neuf": V["vols"]["nouveau_principal"]}.items():
        try:
            lus[nom] = conf.role(conf.verifier(x["cert_pem"], x["organisation"], fin), c["zone"])
        except ErreurFederation as refus:
            lus[nom] = refus.code
    return lus


def test_un_nouveau_venu_retrouve_les_memes_roles():
    """Un membre à jour remet tout à un membre vide, dans le désordre : chacun doit alors faire confiance aux mêmes."""
    differents = set()
    for c, fin in SCENARIOS:
        ancien = Etat(":memory:")
        for t in c["textes"]:                                         # chacun à son heure, sans seconde chance
            quand = l.date_utc(t["recu"], "recu") if "recu" in t else MAINTENANT
            Registre(ancien, confiance()).recevoir("source", [(t["genre"], t["document"])], quand)
        documents, attendus = [(p.genre, p.texte) for p in inventaire(ancien, fin).values()], roles(ancien, c, fin)
        for graine in range(3):
            neuf = Etat(":memory:")
            Registre(neuf, confiance()).recevoir("source", random.Random(graine).sample(documents, len(documents)), fin)
            if roles(neuf, c, fin) != attendus:
                differents.add(c["nom"])
            neuf.fermer()
        ancien.fermer()
    assert differents == set()


class Reseau:
    """Une passerelle garnie et des connecteurs vides, reliés sans serveur MQTT."""

    def __init__(self, *inscrits, **kw):
        self.m = Monde(*inscrits, **kw)
        self.p = self.m.p
        self.c = {}

    def connecteur(self, zone, organisation, passerelles=(P1,)):
        c = Connecteur(signataire(f"connecteur_{zone[-1]}"), organisation, Etat(":memory:"), confiance(), passerelles, MAINTENANT)
        self.c[f"connecteur-{zone}"] = c
        return c

    def echanger(self, tours=10):
        """Jusqu'au silence : ``tours`` borne une boucle sans fin."""
        courrier = [x for cn in self.c for x in self.p.accueillir(cn, MAINTENANT)]
        montant = [(cn, c.saluer(P1, MAINTENANT)) for cn, c in self.c.items()]
        for tour in range(tours):
            for cn, texte in montant:
                courrier += self.p.traiter(cn, texte, MAINTENANT).envois
            montant = []
            for sujet, texte in courrier:
                c = self.c.get(sujet.removeprefix(DESCENTE))
                if c:
                    c.recevoir(P1, texte, MAINTENANT)
                    montant += [(c.nom.partition("/")[2], t) for p, t in c.prendre_envois() if p == P1]
            courrier = []
            if not montant:
                return tour
        raise AssertionError("les documents tournent en rond")


def test_un_connecteur_vide_recoit_tout_ce_qui_le_concerne():
    r = Reseau()
    a, b = r.connecteur("zone-a", A), r.connecteur("zone-b", B)
    r.echanger()
    lieux_a, lieux_b = set(empreintes(a._etat)), set(empreintes(b._etat))
    assert {"droits/zone-a/zone-b", "droits/zone-b/zone-a", "droits/zone-a/zone-a", "attributions/zone-a/organisation-a/serveur-g",
            "reglages/organisation-b/zone-b"} <= lieux_a
    assert "droits/zone-a/zone-b" in lieux_b and "reglages/organisation-a/zone-a" in lieux_b
    assert not {"droits/zone-a/zone-a", "attributions/zone-a/organisation-a/serveur-g"} & lieux_b          # affaires internes de zone-a
    assert a.deposer(r.m.message(saut=None), MAINTENANT) is None


def test_un_document_publie_dans_une_zone_arrive_chez_les_autres():
    r = Reseau()
    a, b = r.connecteur("zone-a", A), r.connecteur("zone-b", B)
    r.echanger()
    assert a.publier("revocations", _liste(1, "admin_a", revoques=[_marque("serveur_a")])[1], MAINTENANT) is None
    montant = a.prendre_envois()
    assert [p for p, _ in montant] == [P1]
    envois = r.p.traiter("connecteur-zone-a", montant[0][1], MAINTENANT).envois
    assert [s.removeprefix(DESCENTE) for s, _ in envois] == ["connecteur-zone-b", "telephone-mobile-g"]
    assert list(json.loads(envois[1][1])) == ["v", "revocations"]
    assert b.recevoir(P1, envois[0][1], MAINTENANT) is None
    assert b.vigueur.confiance != confiance()
    assert r.p.traiter("connecteur-zone-a", montant[0][1], MAINTENANT).envois == ()        # déjà connu : il ne repart pas
    assert r.p.accueillir("telephone-mobile-g", MAINTENANT) == [envois[1]]


def test_personne_n_apprend_l_existence_d_une_zone_sans_accord_dans_les_deux_sens():
    zone_c = Inscrit("organisation-c/connecteur-zone-c", frozenset({"zone-c"}))
    r = Reseau(CONNECTEUR_A, CONNECTEUR_B, zone_c)
    [(_, texte)] = r.p.accueillir("connecteur-zone-c", MAINTENANT)
    assert json.loads(texte)["inventaire"] == {}
    assert r.p.traiter("connecteur-zone-c", '{"v":1,"inventaire":{}}', MAINTENANT).envois == ()
    seul = Reseau(droits=("sortie",))                                 # zone-b n'a rien accordé
    [(_, texte)] = seul.p.accueillir("connecteur-zone-b", MAINTENANT)
    assert not [lieu for lieu in json.loads(texte)["inventaire"] if "zone-a" in lieu or A in lieu]


def test_deux_passerelles_ne_se_renvoient_pas_un_document_sans_fin():
    un = Monde(CONNECTEUR_A, VOISINE)
    deux = Passerelle(signataire("passerelle_2"), B, Etat(":memory:"), confiance(), Table([VOISINE_A, CONNECTEUR_B]), MAINTENANT)
    [(_, liste)] = deux.accueillir("passerelle-1", MAINTENANT)
    envois = un.p.traiter("passerelle-2", liste, MAINTENANT).envois
    assert envois
    for _, texte in envois:
        suite = deux.traiter("passerelle-1", texte, MAINTENANT)
        assert {s for s, _ in suite.envois} <= {DESCENTE + "connecteur-zone-b"}
    [(_, liste)] = deux.accueillir("passerelle-1", MAINTENANT)
    assert un.p.traiter("passerelle-2", liste, MAINTENANT).envois == ()


def test_une_piece_qui_manque_est_attendue():
    c = next(c for c in V["pannes"]["cas"] if c["nom"] == "acte_limite")
    textes = {t["genre"]: (t["genre"], t["document"]) for t in c["textes"]}
    fin = l.date_utc(c["fin"], "fin")
    etat = Etat(":memory:")
    registre = Registre(etat, confiance())
    assert registre.recevoir("un", [textes["succession"]], fin).refus and not empreintes(etat, fin)
    recu = registre.recevoir("deux", [textes["reglages"]], fin)      # apportée par un autre membre
    assert recu.refus == [] and {p.genre for p in recu.nouveaux.values()} == {"reglages", "succession"}


def test_l_attente_est_bornee_par_membre(monkeypatch):
    monkeypatch.setattr(rm, "MAX_ATTENTE", 3)
    registre = Registre(Etat(":memory:"), confiance())
    c = next(c for c in V["pannes"]["cas"] if c["nom"] == "acte_limite")
    succession = next((t["genre"], t["document"]) for t in c["textes"] if t["genre"] == "succession")
    registre.recevoir("honnête", [succession], MAINTENANT)
    registre.recevoir("bavard", [("droits", json.dumps({"n": n})) for n in range(20)], MAINTENANT)
    assert len(registre._attente["bavard"]) == 3 and list(registre._attente["honnête"]) == [succession]
    monkeypatch.setattr(rm, "MAX_ATTENTE_OCTETS", 10)
    registre.recevoir("bavard", [], MAINTENANT)
    assert len(registre._attente["bavard"]) <= 1
    for _ in range(MAX_ESSAIS):
        registre.recevoir("bavard", [], MAINTENANT)
    assert list(registre._attente["honnête"]) == [succession]             # les envois d'un autre n'usent pas ses essais
    monkeypatch.undo()                                                    # seul le compteur d'essais doit agir ici
    for _ in range(MAX_ESSAIS - 2):                                       # le premier envoi en était déjà un
        registre.recevoir("honnête", [], MAINTENANT)
        assert list(registre._attente["honnête"]) == [succession]
    registre.recevoir("honnête", [], MAINTENANT)
    assert not registre._attente["honnête"]


def test_refus_definitif_n_attend_pas():
    registre = Registre(Etat(":memory:"), confiance())
    assert registre.recevoir("x", [("droits", "{")], MAINTENANT).refus == [("droits", "json_invalide")]
    assert registre._attente["x"] == {}


def test_passerelle_qui_retient_un_document():
    m = Monde()
    pieces = inventaire(m.etat, MAINTENANT)
    tout = {lieu: (p.corps, p.exacte) for lieu, p in pieces.items()}
    cache = {lieu: v for lieu, v in tout.items() if not lieu.startswith("droits/zone-b")}
    c = Comparaison()
    c.noter(P1, pieces, cache)
    assert c.ecarts == {P1: ()}                                      # la première fois, il vient seulement d'être remis
    c.noter(P2, pieces, tout)
    c.noter(P1, pieces, cache)
    assert c.ecarts == {P1: ("droits/zone-b/zone-a",), P2: ()}
    m.droits("zone-b", "zone-a", entree=[regle(sujets=["autre/*"])])
    c.noter(P1, inventaire(m.etat, MAINTENANT), cache)               # nouveau texte : on lui laisse de nouveau le temps
    assert c.ecarts[P1] == ()
    c.noter(P1, pieces, tout)
    assert c.ecarts[P1] == ()


def test_ecart_vu_par_le_connecteur():
    r = Reseau()
    a = r.connecteur("zone-a", A)
    r.echanger()
    for attendu in ((), ("droits/zone-a/zone-b",)):
        liste = json.loads(r.p.accueillir("connecteur-zone-a", MAINTENANT)[0][1])
        del liste["inventaire"]["droits/zone-a/zone-b"]
        assert a.recevoir(P1, json.dumps(liste), MAINTENANT) is None
        assert a.ecarts[P1] == attendu
        assert [p for p, _ in a.prendre_envois()] == [P1]


@pytest.mark.parametrize("texte", ['{"v":1,"inventaire":[]}', '{"v":1,"inventaire":{"a":["x","y"]}}', '{"v":1,"inventaire":{"a":[]}}',
                                   '{"v":1,"documents":[{"genre":"inconnu","texte":"{}"}]}', '{"v":1,"documents":{}}', '{"v":2,"documents":[]}',
                                   json.dumps({"v": 1, "inventaire": {"x" * 301: ["0" * 64, "0" * 64]}})])
def test_echange_malforme(texte):
    r = Reseau()
    assert r.p.traiter("connecteur-zone-a", texte, MAINTENANT).code
    assert r.connecteur("zone-a", A).recevoir(P1, texte, MAINTENANT)


def test_un_telephone_n_echange_pas_de_documents():
    r = Reseau(CONNECTEUR_A, MOBILE_G)
    for texte in ('{"v":1,"inventaire":{}}', '{"v":1,"documents":[]}'):
        assert r.p.traiter("telephone-mobile-g", texte, MAINTENANT).code == "type_refuse"
    assert r.p.accueillir("telephone-mobile-g", MAINTENANT) == []


def test_gros_lot_coupe_en_plusieurs(monkeypatch):
    monkeypatch.setattr(rm, "MAX_LOT", 10)
    pieces = inventaire(Monde().etat, MAINTENANT)
    lots = [json.loads(x)["documents"] for x in rm.ecrire_documents(pieces.values())]
    assert [len(x) for x in lots] == [1] * len(pieces)
    assert [x[0]["genre"] for x in lots][0] == "reglages"


def test_liste_tardive_signalee_au_controleur():
    c = next(c for c in V["pannes"]["cas"] if c["nom"] == "interim_limite_revoque_un_agent")
    fin = l.date_utc(c["fin"], "fin")
    p = Monde().p
    for t in c["textes"]:
        p._registre.recevoir("source", [(t["genre"], t["document"])], l.date_utc(t["recu"], "recu"))
    liste = p.accueillir("connecteur-zone-a", fin)[0][1]
    a = Connecteur(signataire("connecteur_a"), A, Etat(":memory:"), confiance(), [P1, P2], fin)
    assert a.recevoir(P1, liste, fin) is None
    for _, lot in p.traiter("connecteur-zone-a", a.saluer(P1, fin), fin).envois:
        a.recevoir(P1, lot, fin)
    [alerte] = a.prendre_alertes()
    assert (alerte.code, alerte.zone, alerte.destinataires) == ("revocation_tardive", "zone-a", ("principal", "administrateurs"))
    assert a.prendre_alertes() == [] and [q for q, _ in a.prendre_envois()] == [P2] * len(a.passerelles[1:])
    telephone = json.loads(p.accueillir("telephone-mobile-g", fin)[0][1])
    assert list(telephone["revocations_de_panne"][0]) == ["acte", "liste"]


def test_avis_de_relais_chez_un_partenaire_sans_motif():
    c = next(c for c in V["pannes"]["cas"] if c["nom"] == "acte_limite")
    quand = l.date_utc(c["fin"], "fin")
    m = Monde()
    b = Connecteur(signataire("connecteur_b"), B, Etat(":memory:"), confiance(), [P1], MAINTENANT)
    b.recevoir(P1, rm.ecrire_documents(inventaire(m.etat, MAINTENANT).values())[0], MAINTENANT)
    assert b.prendre_alertes() == []
    b.recevoir(P1, json.dumps({"v": 1, "documents": [{"genre": t["genre"], "texte": t["document"]} for t in c["textes"]]}), quand)
    [avis] = b.prendre_alertes()
    assert (avis.code, avis.zone, avis.motif) == ("relais_debut", "zone-a", None) and avis.remplacant


def test_affaires_internes_d_une_autre_zone_invisibles():
    pieces = {lieu: rm.Piece("x", "", "", "") for lieu in (
        "droits/zone-a/zone-b", "droits/zone-b/zone-a", "droits/zone-b/zone-c", "droits/zone-c/zone-b", "droits/zone-b/zone-b",
        "attributions/zone-b/o/g", "revocations/organisation-a/x/", "revocations/organisation-b/x/", "revocations/organisation-c/x/",
        "revocations/organisation-c/x/zone-c", "reglages/organisation-b/zone-b", "reglages/organisation-c/zone-c")}
    vus = rm.visibles(pieces, {"zone-a"}, {A}, confiance())
    assert set(vus) == {"droits/zone-a/zone-b", "droits/zone-b/zone-a", "revocations/organisation-a/x/", "revocations/organisation-b/x/",
                        "reglages/organisation-b/zone-b"}
    assert "reglages/organisation-b/zone-b" not in rm.visibles(pieces, {"zone-a"}, {A}, confiance(), False)
    assert rm.visibles(pieces, {"zone-inconnue"}, {A}, confiance()).keys() == {"revocations/organisation-a/x/"}


def test_le_second_accord_montre_aussitot_l_autre_zone_a_chacun():
    """Celui qui dépose le dernier reçoit tout de suite ce que l'autre avait déposé avant lui, mais pas son propre texte."""
    m = Monde(droits=("sortie",))
    complet = Monde()
    [texte] = [p.texte for lieu, p in inventaire(complet.etat, MAINTENANT).items() if lieu == "droits/zone-b/zone-a"]
    envois = m.p.traiter("connecteur-zone-b", json.dumps({"v": 1, "documents": [{"genre": "droits", "texte": texte}]}), MAINTENANT).envois
    recus = {s.removeprefix(DESCENTE): {rm.lire_documents(json.loads(t))[n][1] for n in range(len(json.loads(t)["documents"]))}
             for s, t in envois if "documents" in t}
    tout = inventaire(m.etat, MAINTENANT)
    assert tout["droits/zone-a/zone-b"].texte in recus["connecteur-zone-b"] and texte not in recus["connecteur-zone-b"]
    assert texte in recus["connecteur-zone-a"] and tout["reglages/organisation-b/zone-b"].texte in recus["connecteur-zone-a"]


def _droits_faux(m, nombre):
    """Bien formés, avec le certificat du vrai contrôleur, mais une signature qui ne correspond pas."""
    bon = json.loads(next(p.texte for lieu, p in inventaire(m.etat, MAINTENANT).items() if lieu == "droits/zone-a/zone-b"))
    corps = json.loads(bon["corps"])
    return [("droits", json.dumps({**bon, "corps": json.dumps({**corps, "version": 1000 + n})})) for n in range(nombre)]


def test_signature_fausse_refusee_une_fois_pour_toutes():
    m = Monde()
    registre = Registre(m.etat, m.locale)
    recu = registre.recevoir("bavard", _droits_faux(m, 3), MAINTENANT)
    assert {c for _, c in recu.refus} == {"signature_invalide"} and not registre._attente["bavard"]


def test_l_attente_d_un_membre_ne_ralentit_pas_les_autres(monkeypatch):
    """Rejugée seulement quand une pièce nouvelle peut y changer quelque chose, ou à son propre envoi."""
    m, juges = Monde(), []
    registre, vrai = Registre(m.etat, m.locale), Registre._juger
    monkeypatch.setattr(Registre, "_juger", lambda soi, genre, texte, *a: juges.append(texte) or vrai(soi, genre, texte, *a))
    monkeypatch.setattr(rm, "_DEFINITIFS", frozenset())
    faux = _droits_faux(m, 20)
    registre.recevoir("bavard", faux[:19], MAINTENANT)
    juges.clear()
    registre.recevoir("honnête", faux[19:], MAINTENANT)
    assert juges == [faux[19][1]]


def test_nombre_de_documents_par_message():
    piece = rm.Piece("droits", "x", "x", "{}")
    lots = [rm.lire_documents(json.loads(t)) for t in rm.ecrire_documents([piece] * (rm.MAX_DOCUMENTS + 1))]
    assert [len(x) for x in lots] == [rm.MAX_DOCUMENTS, 1] and rm.MAX_DOCUMENTS <= 50
    m = Monde()
    trop = {"v": 1, "documents": [{"genre": "droits", "texte": "{}"}] * (rm.MAX_DOCUMENTS + 1)}
    assert m.p.traiter("connecteur-zone-a", json.dumps(trop), MAINTENANT).code


def piece(genre="droits", corps="c1"):
    return rm.Piece(genre, corps, corps, "texte")


def vues(lieux, zones=("zone-a",), organisations=(A,), **kw):
    return set(rm.visibles({x: piece() for x in lieux}, zones, organisations, confiance(), **kw))


def test_revocation_propre_a_une_zone_invisible_des_autres_zones_de_la_meme_organisation():
    generale, ici, ailleurs = f"revocations/{A}/controleur-x/", f"revocations/{A}/controleur-x/zone-a", f"revocations/{A}/controleur-x/zone-z"
    assert vues([generale, ici, ailleurs]) == {generale, ici}


def test_moitie_d_accord_visible_seulement_par_la_passerelle_de_la_zone_nommee():
    moitie = "droits/zone-b/zone-a"
    assert vues([moitie]) == set() and vues([moitie], voisine=True) == {moitie}
    assert vues([moitie], zones=("zone-c",), voisine=True) == set()                    # jamais plus loin


def test_ordre_de_jugement_par_date_de_signature():
    def signe(jour):
        return json.dumps({"corps": json.dumps({"emis": f"2026-01-{jour:02}T00:00:00Z"})})
    tardive = json.dumps({"acte": signe(1), "liste": signe(9)})
    assert rm._rang("droits", signe(5))[0] < rm._rang("revocations_de_panne", tardive)[0] == "2026-01-09T00:00:00Z"
    for illisible in ("", "[]", "{}", '{"corps":"{}"}', '{"corps":"{\\"emis\\":3}"}'):
        assert rm._rang("droits", illisible)[0] == ""


def test_une_piece_jugee_quitte_l_attente_et_une_nouvelle_version_est_annoncee():
    m, neuf = Monde(), Etat(":memory:")
    registre = Registre(neuf, confiance())
    premieres = [(p.genre, p.texte) for p in inventaire(m.etat, MAINTENANT).values()]
    assert registre.recevoir("source", premieres, MAINTENANT).refus == [] and registre._attente["source"] == {}
    m.droits("zone-a", "zone-b", sortie=[regle(sujets=["autre"])])
    [suivante] = [p for lieu, p in inventaire(m.etat, MAINTENANT).items() if lieu == "droits/zone-a/zone-b"]
    assert set(registre.recevoir("source", [("droits", suivante.texte)], MAINTENANT).nouveaux) == {"droits/zone-a/zone-b"}


def test_passerelle_restee_sur_un_ancien_texte():
    c, attendus = Comparaison(), {"droits/zone-a/zone-b": piece(corps="neuf"), "vie/x": piece("vie"), "n/x": piece("anciennes_nominations")}
    for _ in range(2):
        c.noter("p", attendus, {"droits/zone-a/zone-b": ("ancien", "ancien")})
    assert c.ecarts["p"] == ("droits/zone-a/zone-b",)                                  # les deux autres genres ne comptent pas
    c.noter("p", attendus, {"droits/zone-a/zone-b": ("neuf", "neuf")})
    assert c.ecarts["p"] == ()


def test_un_acte_de_relais_n_est_plus_propose_apres_sa_fin():
    c = next(c for c in V["pannes"]["cas"] if c["nom"] == "acte_limite")
    etat, fin = Etat(":memory:"), l.date_utc(c["fin"], "fin")
    Registre(etat, confiance()).recevoir("un", [(t["genre"], t["document"]) for t in c["textes"]], fin)
    [acte] = [p for p in inventaire(etat, fin).values() if p.genre == "relais"]
    terme = rm.lire_acte(acte.texte).fin
    assert "relais" in {p.genre for p in inventaire(etat, terme - timedelta(seconds=1)).values()}
    assert "relais" not in {p.genre for p in inventaire(etat, terme).values()}
