"""Panne du contrôleur principal : signe de vie, acte de relais, pouvoirs de l'intérimaire, retour."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from test_federation import MAINTENANT, code_de
from test_releve import (
    AC,
    AC_APPAREILS,
    ADMIN,
    CERTS,
    MAITRE,
    NEUF,
    PRIMAIRE,
    S1,
    S2,
    SECONDAIRE,
    Monde,
    O,
    Z,
    marque,
)

from mqtt_agent_bus.federation import droits as dr
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import panne as pn
from mqtt_agent_bus.federation import releve as rl
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.adresses import lire_adresse
from mqtt_agent_bus.federation.enveloppe import creer, verifier_depot
from mqtt_agent_bus.federation.numeros import Identifiants
from mqtt_agent_bus.federation.remise import Registre, inventaire

ARBITRE = "passerelle-relais-a"
ARBITRE_CERT, AUTRE_ARBITRE = AC.signataire(ARBITRE), AC.signataire("passerelle-autre")
AGENT = AC_APPAREILS.signataire("agent-machine-e")
H = timedelta(hours=1)
DEBUT = MAINTENANT + H
FIN = DEBUT + 24 * H


def panne(**champs):
    return {"arbitre": ARBITRE, "delai": 900, "duree": 86400, "pouvoirs": "limite", **champs}


class Panne(Monde):
    """La zone de ``test_releve``, dont la succession prévoit la panne. Le principal a donné un signe de vie sous le mandat 1."""

    def __init__(self, pouvoirs="limite", reglage=None, **kw):
        self.panne = reglage or panne(pouvoirs=pouvoirs)
        super().__init__(**kw)
        self.vivre()

    def texte_succession(self, **kw):
        return super().texte_succession(**{"panne": self.panne, **kw})

    def vivre(self, qui=MAITRE, mandat=1, quand=MAINTENANT, version=None):
        s = CERTS[qui] if isinstance(qui, str) else qui
        corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "mandat": mandat, "version": version or self.suite(),
                               "emis": l.ecrire_date(quand)})
        self.conf = self.etat.recevoir_vie(pn.signer_vie(corps, s), self.locale, quand)

    def texte_acte(self, rang="primaire", mandat=2, debut=DEBUT, emis=None, fin=None, qui=ARBITRE_CERT, succession=None, version=None):
        emis = emis or debut
        succession = succession or self.succession
        corps = l.ecrire_json({
            "v": 1, "organisation": O, "zone": Z, "version": version or self.suite(), "emis": l.ecrire_date(emis),
            "succession": rl.empreinte_du_corps(succession), "rang": rang, "mandat": mandat, "debut": l.ecrire_date(debut),
            "fin": l.ecrire_date(fin or emis + 24 * H)})
        return pn.signer_acte(corps, succession, qui)

    def relayer(self, quand=None, **kw):
        self.conf = self.etat.recevoir_relais(self.texte_acte(**kw), self.locale, quand or kw.get("emis") or kw.get("debut", DEBUT))

    def tient(self, qui, quand=DEBUT):
        """Rôle à cet instant, avec une confiance refaite, comme au démarrage."""
        s = CERTS[qui] if isinstance(qui, str) else qui
        conf = self.etat.confiance(self.locale, quand)
        return conf.role(conf.verifier(s.cert_pem, O, quand), Z)

    def droits(self, qui, mandat=2, quand=DEBUT):
        s = CERTS[qui] if isinstance(qui, str) else qui
        corps = l.ecrire_json({"v": 1, "zone": Z, "avec": Z, "mandats": {O: mandat}, "version": self.suite(),
                               "emis": l.ecrire_date(quand), "sortie": [], "entree": [], "ouvertures": []})
        conf = self.etat.confiance(self.locale, quand)
        self.etat.recevoir_droits(dr.signer_droits(corps, [(O, s)]), conf, quand)

    def nb_droits(self, quand):
        return len(self.etat.droits(self.etat.confiance(self.locale, quand), quand))

    def exclure(self, qui, *certs, mandat=2, quand=DEBUT, groupes=(), levees=None):
        corps = l.ecrire_json({"v": 1, "organisation": O, "mandat": mandat, "version": self.suite(), "emis": l.ecrire_date(quand),
                               "revoques": [marque(c) for c in certs], "groupes": list(groupes), "pour_zone": Z, "documents_gardes": [],
                               **({} if levees is None else {"listes_levees": list(levees)})})
        s = CERTS[qui] if isinstance(qui, str) else qui
        self.conf = self.etat.recevoir_revocations(r.signer_revocations(corps, s), self.locale, quand)
        return rl.empreinte_du_corps(l.ecrire_json({"corps": corps}))

    def bruler(self, qui, mandat, quand=DEBUT, **brules):
        corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "groupe": None, "mandat": mandat, "version": self.suite(),
                               "emis": l.ecrire_date(quand), "brules": {k.replace("_", "-"): n for k, n in brules.items()}, "suspendus": [],
                               "preuves": []})
        self.etat.recevoir_identifiants(idf.signer_identifiants(corps, CERTS[qui]), self.etat.confiance(self.locale, quand), quand)

    def exclu(self, s, quand=DEBUT):
        conf = self.etat.confiance(self.locale, quand)
        try:
            conf.verifier(s.cert_pem, O, quand)
        except Exception as exc:
            return exc.code in ("certificat_revoque", "groupe_revoque")
        return False


# --- succession : le champ « panne » ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("champs", [
    {"delai": 59}, {"delai": 7 * 86400 + 1}, {"delai": True}, {"duree": 299}, {"duree": 7 * 86400 + 1}, {"pouvoirs": "tout"},
    {"arbitre": "agent-machine-e"}, {"arbitre": "relais-a"}, {"inconnu": 1}])
def test_champ_panne_mal_forme(champs):
    assert code_de(lambda: Panne(reglage=panne(**champs))) in ("champ_invalide", "champ_inconnu", "champs_inattendus", "type_inconnu")


def test_panne_sans_primaire_refusee():
    m = Monde(succession=False)
    assert code_de(lambda: m.succeder(primaire=None, secondaire=None, panne=panne())) == "champ_invalide"


def test_pouvoirs_complets_exigent_un_administrateur_meme_si_le_principal_nomme_seul():
    m = Monde(successeur="principal", succession=False)
    m.succeder(accord=False, panne=panne())
    assert code_de(lambda: m.succeder(accord=False, panne=panne(pouvoirs="complet"))) == "accord_manquant"
    m.succeder(accord=True, panne=panne(pouvoirs="complet"))


# --- signe de vie -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("qui", [S1, "souscontroleur-machine-d"])
def test_signe_de_vie_d_un_etranger_a_la_succession(qui):
    assert code_de(lambda: Panne().vivre(qui)) == "vie_non_signee"


def test_signe_de_vie_rejoue_ou_futur():
    m = Panne()
    m.vivre(version=50)
    assert code_de(lambda: m.vivre(version=49)) == "document_ancien"
    corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "mandat": 1, "version": 60, "emis": l.ecrire_date(DEBUT)})
    assert code_de(lambda: m.etat.recevoir_vie(pn.signer_vie(corps, CERTS[MAITRE]), m.locale, MAINTENANT)) == "dates_incoherentes"


def test_signe_de_vie_d_un_successeur_ne_touche_pas_au_mandat_de_la_zone():
    m = Panne()
    m.vivre(PRIMAIRE, mandat=1000)
    m.relayer(mandat=2)
    assert m.tient(PRIMAIRE) == "limite"


def test_principal_vole_ne_donne_plus_signe_de_vie():
    m = Panne()
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.vivre(version=90)) == "certificat_revoque"


def test_signe_de_vie_d_un_successeur_sans_succession_connue():
    assert code_de(lambda: Panne(succession=False).vivre(PRIMAIRE)) == "vie_non_signee"


def test_apres_un_vol_seul_le_principal_retabli_donne_signe_de_vie():
    m = Panne()
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.vivre(NEUF, mandat=2)) == "vie_non_signee"
    m.vivre(PRIMAIRE, mandat=9)                      # il tient le rôle, mais ne devient pas le principal
    assert [d.rsplit("/", 1)[1] for d, _ in m.etat._sous("vies")] == ["", "machine-b"]


# --- acte de relais ---------------------------------------------------------------------------------------------------------

def test_sans_acte_personne_ne_se_proclame():
    m = Panne("complet")
    assert m.tient(PRIMAIRE) is None
    assert code_de(lambda: m.droits(PRIMAIRE)) == "droits_non_signes"


@pytest.mark.parametrize(("pouvoirs", "attendu"), [("limite", "limite"), ("complet", "complet")])
def test_acte_donne_le_role_avec_les_pouvoirs_de_la_succession(pouvoirs, attendu):
    m = Panne(pouvoirs)
    m.relayer()
    assert (m.tient(PRIMAIRE), m.tient(SECONDAIRE), m.tient(MAITRE)) == (attendu, None, "complet")


def test_acte_finit_seul_et_se_renouvelle():
    m = Panne()
    m.relayer()
    assert (m.tient(PRIMAIRE, FIN - timedelta(seconds=1)), m.tient(PRIMAIRE, FIN)) == ("limite", None)
    m.relayer(emis=DEBUT + 12 * H)
    assert m.tient(PRIMAIRE, FIN + 11 * H) == "limite"


@pytest.mark.parametrize("kw", [{"qui": AUTRE_ARBITRE}, {"qui": CERTS[PRIMAIRE]}, {"qui": CERTS[MAITRE]}, {"qui": CERTS[S1]}])
def test_seul_l_arbitre_nomme_signe(kw):
    assert code_de(lambda: Panne().relayer(**kw)) == "relais_non_signe"


@pytest.mark.parametrize(("kw", "code"), [
    ({"fin": FIN + timedelta(seconds=1)}, "champ_invalide"), ({"fin": DEBUT}, "champ_invalide"),
    ({"debut": DEBUT + H, "emis": DEBUT}, "champ_invalide"), ({"rang": "tertiaire"}, "champ_invalide"),
    ({"quand": FIN}, "relais_termine"), ({"quand": MAINTENANT}, "dates_incoherentes")])
def test_acte_refuse(kw, code):
    m = Panne()
    assert code_de(lambda: m.relayer(**kw)) == code
    assert m.tient(PRIMAIRE) is None


def test_acte_pour_un_secondaire_absent_ou_sans_panne_prevue():
    assert code_de(lambda: Panne(secondaire=False).relayer(rang="secondaire")) == "champ_invalide"
    m = Panne()
    m.panne = None
    m.succession = m.succeder()
    assert code_de(m.relayer) == "relais_non_prevu"


def test_acte_qui_cite_une_ancienne_succession():
    m = Panne()
    ancienne, m.succession = m.succession, m.succeder(primaire="machine-c", secondaire=None)
    assert code_de(lambda: m.relayer(succession=ancienne)) == "succession_depassee"


def test_acte_qui_apporte_une_autre_succession():
    m = Panne()
    corps = json.loads(m.texte_acte())["corps"]
    autre = Panne(secondaire=False).succession
    assert code_de(lambda: m.etat.recevoir_relais(pn.signer_acte(corps, autre, ARBITRE_CERT), m.locale, DEBUT)) == "champ_invalide"
    d = json.loads(corps)
    corps = l.ecrire_json({**d, "zone": "zone-b"})
    assert code_de(lambda: pn.lire_acte(pn.signer_acte(corps, m.succession, ARBITRE_CERT))) == "champ_invalide"


def test_acte_qui_apporte_la_meme_succession_signee_une_autre_fois():
    m, resignee = Panne(), Panne().succession
    assert resignee != m.succession and rl.empreinte_du_corps(resignee) == rl.empreinte_du_corps(m.succession)
    m.relayer(succession=resignee)
    assert m.tient(PRIMAIRE) == "limite"


def test_un_ancien_acte_ne_revit_pas_quand_le_suivant_finit():
    m = Panne()
    m.relayer()
    m.relayer(rang="secondaire", mandat=3, fin=DEBUT + H)
    b, c = (lire_adresse(f"claude@{x}/principal", "a") for x in ("machine-b", "machine-c"))
    conf = m.etat.confiance(m.locale, DEBUT)
    assert not conf.zone(Z).est_controleur(b) and conf.zone(Z).est_controleur(c)
    apres = conf.a_l_heure(DEBUT + H)
    assert not apres.zone(Z).est_controleur(b) and not apres.zone(Z).est_controleur(c)
    assert [conf.role(conf.verifier(CERTS[SECONDAIRE].cert_pem, O, q), Z) for q in (DEBUT, DEBUT + H)] == ["limite", None]


def test_signe_de_vie_d_un_successeur_sous_le_mandat_de_l_acte():
    m = Panne()
    m.relayer()
    m.vivre(PRIMAIRE, mandat=2, quand=DEBUT)
    assert m.tient(PRIMAIRE) == "limite"


def test_nouvelle_succession_met_fin_a_l_acte():
    m = Panne()
    m.relayer()
    m.succeder(primaire="machine-c", secondaire=None)
    assert m.tient(PRIMAIRE) is None


def test_acte_sous_un_mandat_deja_vu():
    m = Panne()
    m.vivre(mandat=2)
    assert code_de(m.relayer) == "mandat_depasse"


def test_un_mandat_ne_nomme_qu_un_successeur():
    m = Panne()
    m.relayer()
    assert code_de(lambda: m.relayer(rang="secondaire")) == "relais_contradictoire"
    assert code_de(lambda: m.relayer(emis=DEBUT + H, debut=DEBUT + H)) == "relais_contradictoire"
    m.relayer(rang="secondaire", mandat=3)
    assert (m.tient(PRIMAIRE), m.tient(SECONDAIRE)) == (None, "limite")
    m.relayer(rang="primaire", mandat=4)
    assert (m.tient(PRIMAIRE), m.tient(SECONDAIRE)) == ("limite", None)
    assert code_de(lambda: m.relayer(rang="secondaire", mandat=3, emis=DEBUT + H)) == "mandat_depasse"


def test_acte_recu_sans_connaitre_la_succession():
    m, autre = Panne(), Panne(succession=False)
    autre.conf = autre.etat.recevoir_relais(m.texte_acte(), autre.locale, DEBUT)
    assert autre.tient(PRIMAIRE) == "limite"


def test_arbitre_ou_primaire_revoque():
    m = Panne()
    m.relayer()
    m.revoquer(S1, ARBITRE_CERT)
    assert m.tient(PRIMAIRE) is None
    m = Panne()
    m.relayer()
    m.revoquer(S1, groupes=["machine-b"])
    assert code_de(lambda: m.tient(PRIMAIRE)) == "groupe_revoque"


# --- retour -----------------------------------------------------------------------------------------------------------------

def test_retour_par_la_seule_signature_du_principal():
    m = Panne("complet")
    m.relayer()
    assert code_de(lambda: m.vivre(mandat=2, quand=DEBUT + H)) == "mandat_depasse"
    assert code_de(lambda: m.vivre(mandat=1, quand=DEBUT + H)) == "mandat_depasse"
    assert m.tient(PRIMAIRE) == "complet"
    m.vivre(mandat=3, quand=DEBUT + H)
    assert m.tient(PRIMAIRE, DEBUT + H) is None
    assert code_de(lambda: m.relayer(emis=DEBUT + 2 * H)) == "mandat_depasse"
    assert code_de(lambda: m.droits(PRIMAIRE, 2, DEBUT + H)) == "droits_non_signes"


def test_principal_ne_signe_pas_sous_le_mandat_de_l_interim():
    m = Panne("complet")
    m.relayer()
    assert code_de(lambda: m.droits(MAITRE, 2)) == "droits_non_signes"
    assert code_de(lambda: m.exclure(MAITRE, AGENT)) == "revocations_non_signees"
    m.droits(MAITRE, 3)
    assert m.tient(PRIMAIRE) is None


# --- ce que signe l'intérimaire ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mandat", [1, 3])
def test_interimaire_ne_choisit_pas_son_mandat(mandat):
    m = Panne("complet")
    m.relayer()
    assert code_de(lambda: m.droits(PRIMAIRE, mandat)) == "droits_non_signes"
    assert code_de(lambda: m.exclure(PRIMAIRE, AGENT, mandat=mandat)) == "revocations_non_signees"


def test_document_garde_apres_la_fin_mais_aucun_nouveau():
    m = Panne("complet")
    m.relayer()
    m.droits(PRIMAIRE)
    assert (m.nb_droits(DEBUT), m.nb_droits(FIN + H)) == (1, 1)
    assert code_de(lambda: m.droits(PRIMAIRE, quand=FIN)) == "droits_non_signes"
    m.vivre(mandat=3, quand=FIN + H)
    assert m.nb_droits(FIN + H) == 1
    m.droits(MAITRE, 3, FIN + H)
    assert m.nb_droits(FIN + H) == 1


def test_interim_limite_revoque_un_agent_et_rien_d_autre():
    m = Panne()
    m.relayer()
    assert code_de(lambda: m.droits(PRIMAIRE)) == "droits_non_signes"
    assert code_de(lambda: m.exclure(PRIMAIRE, groupes=["machine-c"])) == "revocations_non_signees"
    m.exclure(PRIMAIRE, AGENT, CERTS[SECONDAIRE], CERTS[MAITRE])
    assert (m.exclu(AGENT), m.exclu(CERTS[SECONDAIRE]), m.exclu(CERTS[MAITRE])) == (True, False, False)
    assert m.exclu(AGENT, FIN + H)


def test_appareil_revoque_par_l_interimaire_le_reste_au_retour():
    """Un oubli du principal ne réadmet jamais un appareil volé pendant la panne."""
    m = Panne()
    m.relayer()
    liste = m.exclure(PRIMAIRE, AGENT)
    m.exclure(MAITRE, mandat=3, quand=DEBUT + H)
    assert m.exclu(AGENT, FIN + H)
    m.exclure(MAITRE, mandat=3, quand=DEBUT + H, levees=["0" * 64])
    assert m.exclu(AGENT, FIN + H)
    m.exclure(MAITRE, mandat=3, quand=DEBUT + H, levees=[liste])
    assert not m.exclu(AGENT, FIN + H)
    m.exclure(MAITRE, mandat=3, quand=DEBUT + H)                     # la levée aussi se redit, sinon l'appareil est de nouveau bloqué
    assert m.exclu(AGENT, FIN + H)


def test_second_relais_ne_fait_pas_oublier_la_liste_du_premier():
    m, autre = Panne(), AC_APPAREILS.signataire("agent-machine-f")
    m.relayer()
    m.exclure(PRIMAIRE, AGENT)
    m.vivre(mandat=3, quand=DEBUT + H)
    m.relayer(mandat=4, debut=DEBUT + 2 * H)
    m.exclure(PRIMAIRE, autre, mandat=4, quand=DEBUT + 2 * H)
    assert m.exclu(AGENT, DEBUT + 2 * H) and m.exclu(autre, DEBUT + 2 * H)


def test_levee_signee_par_un_principal_vole_ne_compte_plus():
    m = Panne()
    m.relayer()
    liste = m.exclure(PRIMAIRE, AGENT)
    m.exclure(MAITRE, mandat=3, levees=[liste])
    assert not m.exclu(AGENT)
    m.voler(admin=ADMIN)
    assert m.exclu(AGENT)


def test_seul_le_principal_leve_une_liste_et_jamais_la_sienne():
    m = Panne("complet")
    m.relayer()
    liste = m.exclure(PRIMAIRE, AGENT)
    m.relayer(rang="secondaire", mandat=3)
    assert code_de(lambda: m.exclure(SECONDAIRE, mandat=3, levees=[liste])) == "revocations_non_signees"
    m.vivre(mandat=4, quand=DEBUT)
    liste = m.exclure(MAITRE, CERTS[SECONDAIRE], mandat=4)
    m.exclure(MAITRE, CERTS[SECONDAIRE], mandat=4, levees=[liste])
    assert m.exclu(CERTS[SECONDAIRE]) and m.exclu(AGENT)


def test_identifiant_brule_par_l_interimaire_le_reste_au_retour():
    m = Panne("complet")
    m.relayer()
    m.bruler(PRIMAIRE, 2, machine_e=1)
    m.vivre(mandat=3, quand=FIN + H)
    assert code_de(lambda: m.bruler(MAITRE, 3, FIN + H, machine_f=1)) == "identifiant_oublie"
    m.bruler(MAITRE, 3, FIN + H, machine_e=1, machine_f=1)


def test_interim_complet_n_ecarte_ni_le_principal_ni_un_secours():
    m = Panne("complet")
    m.relayer()
    m.exclure(PRIMAIRE, CERTS[MAITRE], CERTS[S1], AGENT, CERTS[SECONDAIRE])
    assert [m.exclu(x) for x in (CERTS[MAITRE], CERTS[S1], AGENT, CERTS[SECONDAIRE])] == [False, False, True, True]
    m.vivre(mandat=3, quand=DEBUT + H)
    assert m.tient(PRIMAIRE, DEBUT + H) is None


def test_interim_complet_ne_brule_pas_la_machine_du_principal():
    m = Panne("complet")
    m.relayer()

    def bruler(machine):
        corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "groupe": None, "mandat": 2, "version": m.suite(),
                               "emis": l.ecrire_date(DEBUT), "brules": {machine: 1}, "suspendus": [], "preuves": []})
        m.etat.recevoir_identifiants(idf.signer_identifiants(corps, CERTS[PRIMAIRE]), m.etat.confiance(m.locale, DEBUT), DEBUT)
    assert code_de(lambda: bruler("machine-a")) == "champ_invalide"
    bruler("machine-e")


def test_interim_complet_ne_nomme_pas_d_administrateur():
    """Son complice, nommé administrateur, déclarerait ensuite le principal volé."""
    m = Panne("complet")
    m.relayer()
    corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "mandat": 2, "version": m.suite(), "emis": l.ecrire_date(DEBUT),
                           "nominations": []})
    brut = nm.signer_nominations(corps, CERTS[PRIMAIRE])
    assert code_de(lambda: m.etat.recevoir_nominations(brut, m.etat.confiance(m.locale, DEBUT), DEBUT)) == "nominations_non_signees"


def test_interim_complet_ne_change_pas_la_succession():
    m = Panne("complet")
    m.relayer()
    assert code_de(lambda: m.succeder(qui=CERTS[PRIMAIRE])) == "succession_non_signee"


# --- ce que le principal avait publié juste avant sa panne ------------------------------------------------------------------

def test_document_du_principal_arrive_apres_l_acte():
    """L'ordre d'arrivée ne compte pas : la dernière liste du principal, reçue en retard, coupe encore un appareil volé."""
    m = Panne("complet")
    m.relayer()
    m.exclure(MAITRE, AGENT, mandat=1)
    assert m.exclu(AGENT)
    m.droits(MAITRE, 1)
    assert (m.nb_droits(DEBUT), m.tient(PRIMAIRE)) == (1, "complet")
    m.droits(PRIMAIRE)
    assert code_de(lambda: m.droits(MAITRE, 1)) == "mandat_depasse"           # jamais par-dessus celui de l'intérimaire
    m.relayer(rang="secondaire", mandat=3)
    m.exclure(MAITRE, mandat=1)
    assert m.exclu(AGENT)                                                     # une révocation est définitive
    assert code_de(lambda: m.droits(PRIMAIRE, 2)) == "droits_non_signes"


def test_ancien_mandat_refuse_malgre_l_acte():
    m = Panne("complet")
    m.vivre(mandat=5)
    m.relayer(mandat=6)
    assert code_de(lambda: m.droits(MAITRE, 4)) == "mandat_depasse"
    m.vivre(mandat=7, quand=DEBUT)
    assert code_de(lambda: m.droits(MAITRE, 5)) == "mandat_depasse"


def test_premier_mandat_reserve_au_principal():
    assert code_de(lambda: pn.lire_acte(Panne().texte_acte(mandat=1))) == "champ_invalide"


# --- vol pendant une panne --------------------------------------------------------------------------------------------------

def test_vol_l_emporte_sur_l_acte():
    m = Panne()
    m.relayer(rang="secondaire")
    m.voler(admin=ADMIN)
    assert (m.tient(PRIMAIRE), m.tient(SECONDAIRE)) == ("complet", None)
    assert code_de(lambda: m.relayer(rang="secondaire", mandat=5)) == "principal_vole"


def test_ce_qu_a_signe_l_interimaire_reste_apres_un_vol():
    m = Panne("complet")
    m.relayer(rang="secondaire")
    m.droits(SECONDAIRE)
    m.voler(admin=ADMIN)
    assert (m.tient(SECONDAIRE), m.nb_droits(DEBUT)) == (None, 1)


def test_panne_du_principal_retabli_apres_un_vol():
    m = Panne()
    m.voler(admin=ADMIN)
    m.rendre([PRIMAIRE])
    m.vivre(NEUF, mandat=5)
    m.relayer(mandat=6)
    assert (m.tient(PRIMAIRE), m.tient(NEUF)) == ("limite", "complet")
    m.vivre(NEUF, mandat=7, quand=DEBUT + H)
    assert m.tient(PRIMAIRE, DEBUT + H) is None


# --- messages ---------------------------------------------------------------------------------------------------------------

def test_adresse_de_l_interimaire_pendant_l_acte_seulement():
    m = Panne()
    m.relayer()
    b, a = lire_adresse("claude@machine-b/principal", "b"), lire_adresse("claude@machine-a/principal", "a")
    conf = m.etat.confiance(m.locale, DEBUT)
    zone = conf.a_l_heure(DEBUT).zone(Z)
    assert zone.est_controleur(a, O) and zone.est_controleur(b, O) and zone.adresse_visee(b) == a and zone.adresse_visee(a) is None
    zone = conf.a_l_heure(FIN).zone(Z)
    assert zone.est_controleur(a, O) and not zone.est_controleur(b, O) and zone.adresse_visee(b) is None


def test_message_de_l_interimaire_au_nom_de_la_zone_pendant_l_acte_seulement():
    """Avec la même confiance en mémoire : la fin de l'acte ne dépend pas d'un redémarrage."""
    m = Panne()
    m.relayer()
    conf = m.etat.confiance(m.locale, DEBUT)

    def message(de, vers, qui, quand):
        texte = {"v": 1, "id": "message-0001", "zone_origine": Z, "organisation": O, "zone_destination": Z, "nature": "ordre",
                 "sujet": "essai", "de": f"claude@{de}/x1", "vers": f"claude@{vers}/principal", "texte": "essai", "fil": "fil-1", "reponse_a": None,
                 "donnees": {}, "emis": l.ecrire_date(quand), "expire": l.ecrire_date(quand + timedelta(minutes=4))}
        e = verifier_depot(creer(CERTS[qui], texte), conf, Identifiants(), zone=Z, maintenant=quand)
        return e.role, e.vers_role and e.vers_role.machine
    assert message("machine-b", "machine-e", PRIMAIRE, DEBUT) == (MAITRE, None)
    assert message("machine-c", "machine-b", SECONDAIRE, DEBUT) == (None, "machine-a")
    assert message("machine-b", "machine-e", PRIMAIRE, FIN) == (None, None)
    assert message("machine-c", "machine-b", SECONDAIRE, FIN) == (None, None)


# --- l'arbitre --------------------------------------------------------------------------------------------------------------

class Arbitre(Panne):
    ecoute = MAINTENANT - H

    def decide(self, quand):
        """L'arbitre applique et signe ce qu'il décide ; rend (rang, mandat) ou ``None``."""
        texte = self.etat.decider_relais(O, Z, ARBITRE, self.locale, quand, self.ecoute)
        if texte is None:
            return None
        self.conf = self.etat.recevoir_relais(pn.signer_acte(*texte, ARBITRE_CERT), self.locale, quand)
        c = json.loads(texte[0])
        return c["rang"], c["mandat"]


def test_arbitre_attend_le_delai_puis_nomme_le_primaire():
    m, minute = Arbitre(), timedelta(minutes=1)
    m.vivre(PRIMAIRE, quand=MAINTENANT + 10 * minute)
    assert m.decide(MAINTENANT + 15 * minute) is None
    assert m.decide(MAINTENANT + 16 * minute) == ("primaire", 2)
    assert m.decide(MAINTENANT + 17 * minute) is None                     # rien à redire
    m.vivre(PRIMAIRE, quand=MAINTENANT + 13 * H)
    assert m.decide(MAINTENANT + 13 * H) == ("primaire", 2)               # renouvelé après la moitié de sa durée


def test_arbitre_qui_n_a_jamais_vu_le_principal_ne_decide_rien():
    m = Arbitre()
    m.etat._base.execute("DELETE FROM documents WHERE document LIKE 'vies/%'")
    m.vivre(PRIMAIRE, quand=DEBUT)
    assert m.decide(DEBUT) is None


def test_arbitre_qui_revient_ecoute_d_abord_pendant_tout_le_delai():
    """Éteint une heure, il garde un vieux signe de vie du principal, qui va pourtant bien."""
    m = Arbitre()
    m.ecoute = DEBUT
    m.vivre(PRIMAIRE, quand=DEBUT)
    assert m.decide(DEBUT) is None
    juste_avant = DEBUT + timedelta(seconds=899)
    assert m.decide(juste_avant) is None
    m.ecoute = juste_avant                                           # broker perdu : l'écoute repart de zéro
    assert m.decide(DEBUT + timedelta(seconds=900)) is None
    m.ecoute = DEBUT
    assert m.decide(DEBUT + timedelta(seconds=900)) == ("primaire", 2)


def test_autre_passerelle_ne_decide_rien():
    m = Panne()
    m.vivre(PRIMAIRE, quand=DEBUT)
    assert m.etat.decider_relais(O, Z, "passerelle-autre", m.locale, DEBUT, MAINTENANT) is None


def test_primaire_absent_puis_revenu_avant_le_principal():
    m = Arbitre()
    m.vivre(SECONDAIRE, quand=DEBUT)
    assert m.decide(DEBUT) == ("secondaire", 2)
    m.vivre(PRIMAIRE, quand=DEBUT + H)
    m.vivre(SECONDAIRE, quand=DEBUT + H)
    assert m.decide(DEBUT + H) == ("primaire", 3)


def test_personne_de_vivant_personne_de_nomme():
    assert Arbitre().decide(DEBUT) is None


def test_pas_de_va_et_vient():
    m, mandats = Arbitre(), []
    for i in range(3):
        quand = MAINTENANT + (2 * i + 1) * H
        m.vivre(PRIMAIRE, quand=quand)
        mandats.append(m.decide(quand))
        if mandats[-1]:
            m.vivre(mandat=mandats[-1][1] + 1, quand=quand + timedelta(minutes=30))
    assert mandats == [("primaire", 2), ("primaire", 4), None]
    m.vivre(PRIMAIRE, quand=MAINTENANT + 26 * H)
    assert m.decide(MAINTENANT + 26 * H) == ("primaire", 6)               # le lendemain du premier


def test_principal_vole_l_arbitre_ne_decide_rien():
    m = Arbitre()
    m.voler(admin=ADMIN)
    m.vivre(SECONDAIRE, quand=DEBUT)
    assert m.decide(DEBUT) is None


def test_arbitre_sans_relais_prevu():
    m = Arbitre()
    m.panne = None
    m.succeder()
    m.vivre(PRIMAIRE, quand=DEBUT)
    assert m.decide(DEBUT) is None


def test_arbitre_passe_un_successeur_revoque():
    m = Arbitre()
    for x in (PRIMAIRE, SECONDAIRE):
        m.vivre(x, quand=DEBUT)
    m.revoquer(S1, groupes=["machine-b"])
    assert m.decide(DEBUT) == ("secondaire", 2)


def test_chaque_successeur_a_son_compte_de_relais():
    m, vus = Arbitre(), []
    for i, vivants in enumerate([(PRIMAIRE,), (SECONDAIRE,), (PRIMAIRE,), (SECONDAIRE,), (PRIMAIRE,), (SECONDAIRE, PRIMAIRE)]):
        for x in vivants:
            m.vivre(x, quand=DEBUT + i * H)
        vus.append(m.decide(DEBUT + i * H))
    assert vus == [("primaire", 2), ("secondaire", 3), ("primaire", 4), ("secondaire", 5), None, None]
    for x in (SECONDAIRE, PRIMAIRE):
        m.vivre(x, quand=DEBUT + 16 * H)
    assert m.decide(DEBUT + 16 * H) == ("secondaire", 5)                  # renouvelé : le primaire a épuisé son compte du jour


def test_arbitre_sans_secondaire_et_primaire_absent():
    assert Arbitre(secondaire=False).decide(DEBUT) is None


def test_arbitre_reprend_un_mandat_apres_un_changement_de_succession():
    m = Arbitre()
    m.vivre(PRIMAIRE, quand=DEBUT)
    assert m.decide(DEBUT) == ("primaire", 2)
    m.succession = m.succeder()
    assert m.tient(PRIMAIRE) is None
    assert m.decide(DEBUT) == ("primaire", 3)


def test_vol_d_un_successeur_n_empeche_pas_la_panne():
    m = Panne()
    m.voler(qui=[S2], admin=ADMIN, accuse=(SECONDAIRE, CERTS[SECONDAIRE]))
    m.relayer()
    assert m.tient(PRIMAIRE) == "limite"


def test_vol_ou_acte_d_une_autre_zone():
    m = Panne()
    m.relayer()
    m.voler(admin=ADMIN)
    assert m.conf.principal_vole(O, Z)
    assert not m.conf.principal_vole(O, "zone-b") and not m.conf.principal_vole("organisation-b", Z)


@pytest.mark.parametrize("pouvoirs", ["limite", "complet"])
def test_un_relais_en_cours_finit_au_premier_texte_du_principal_rendu(pouvoirs):
    """La panne court encore quand le principal est déclaré volé, puis rendu. Comme sans vol, son premier texte met fin au relais ; d'ici là, l'acte tient."""
    m, apres = Panne(pouvoirs), int(DEBUT.timestamp())
    m.relayer()
    m.voler(admin=ADMIN)
    assert m.tient(PRIMAIRE) == "complet"                              # le vol lui donne tout, même si la panne le limitait
    m.rendre([S1, S2])
    conf = m.etat.confiance(m.locale, DEBUT)
    primaire = conf.verifier(CERTS[PRIMAIRE].cert_pem, O, DEBUT)
    assert m.tient(NEUF) == "complet" and code_de(lambda: m.tient(MAITRE)) == "certificat_revoque"
    assert conf.role(primaire, Z, 2) == pouvoirs and conf.role(primaire, Z, apres) is None
    m.vivre(NEUF, mandat=apres, quand=DEBUT)
    assert (m.tient(NEUF), m.tient(PRIMAIRE), m.tient(SECONDAIRE)) == ("complet", None, None)
    conf = m.etat.confiance(m.locale, DEBUT)
    assert conf.role(conf.verifier(CERTS[PRIMAIRE].cert_pem, O, DEBUT), Z, 2) is None


def test_l_interimaire_ne_bloque_pas_la_machine_d_un_controleur():
    p = Panne("complet")
    p.relayer()
    assert code_de(lambda: p.bruler(PRIMAIRE, 2, machine_a=1)) == "champ_invalide"
    p.bruler(PRIMAIRE, 2, agent_x=1)


@pytest.mark.parametrize("ordre", [(0, 1), (1, 0)])
def test_seule_la_derniere_liste_du_principal_leve(ordre, tmp_path):
    """Lever ouvre : une ancienne liste, gardée pour ce qu'elle révoque, ne lève plus rien."""
    p, autre = Panne("complet"), AC_APPAREILS.signataire("agent-machine-f")
    p.relayer()
    de_l_interim = p.exclure(PRIMAIRE, AGENT)
    p.vivre(mandat=3, quand=DEBUT + H)
    textes = []
    for vises, levees in (([autre], [de_l_interim]), ([], None)):
        corps = l.ecrire_json({"v": 1, "organisation": O, "mandat": 3, "version": p.suite(), "emis": l.ecrire_date(DEBUT + H), "revoques": [marque(c) for c in vises],
                               "groupes": [], "pour_zone": Z, "documents_gardes": [], **({} if levees is None else {"listes_levees": levees})})
        textes.append(r.signer_revocations(corps, CERTS[MAITRE]))
    p.etat.recevoir_revocations(textes[0], p.locale, DEBUT + H)
    assert not p.exclu(AGENT, DEBUT + H) and p.exclu(autre, DEBUT + H)              # la levée vaut tant que cette liste est la dernière
    p = p if ordre == (0, 1) else _sans_les_listes_de(p, MAITRE)
    for i in ordre:
        p.etat.recevoir_revocations(textes[i], p.locale, DEBUT + H)
    assert p.exclu(AGENT, DEBUT + H) and p.exclu(autre, DEBUT + H)
    p.etat._base.execute("VACUUM INTO ?", (str(tmp_path / "e.sqlite"),))
    (tmp_path / "e.sqlite").chmod(0o600)
    conf = type(p.etat)(tmp_path / "e.sqlite").confiance(p.locale, DEBUT + H)      # après un redémarrage
    assert {code_de(lambda c=c: conf.verifier(c.cert_pem, O, DEBUT + H)) for c in (AGENT, autre)} == {"certificat_revoque"}


def _sans_les_listes_de(p, cn):
    p.etat._base.execute("DELETE FROM documents WHERE document LIKE ?", (f"revocations/{O}/{cn}/%",))
    return p


def test_un_meme_interimaire_n_oublie_rien():
    p, autre = Panne("complet"), AC_APPAREILS.signataire("agent-machine-f")
    p.relayer()
    p.exclure(PRIMAIRE, AGENT)
    p.exclure(PRIMAIRE, autre)
    p.exclure(PRIMAIRE)
    assert p.exclu(AGENT) and p.exclu(autre)
    neuf = Panne("complet")                                                       # les anciennes voyagent avec l'acte
    recu = Registre(neuf.etat, p.locale).recevoir("x", [(x.genre, x.texte) for x in inventaire(p.etat, DEBUT).values()], DEBUT)
    assert not recu.refus
    conf = neuf.etat.confiance(p.locale, DEBUT)
    assert {code_de(lambda c=c: conf.verifier(c.cert_pem, O, DEBUT)) for c in (AGENT, autre)} == {"certificat_revoque"}
    p.vivre(mandat=3, quand=DEBUT + H)
    assert p.exclu(AGENT, DEBUT + H) and p.exclu(autre, DEBUT + H)
