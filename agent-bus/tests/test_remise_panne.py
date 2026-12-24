"""Ce qu'un membre absent pendant une panne ou un vol doit retrouver ensuite, et ce qu'un voleur ne doit pas en tirer."""
from datetime import timedelta

import pytest
from test_federation import MAINTENANT, code_de
from test_panne import AGENT, AUTRE_ARBITRE, DEBUT, FIN, Panne, H, O, Z, marque
from test_releve import ADMIN, CERTS, DATE, MAITRE, NEUF, PRIMAIRE, S1, S2, SECONDAIRE, Monde, accuser_primaire

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.etat import MAX_TARDIVES, Etat
from mqtt_agent_bus.federation.remise import Registre, inventaire

APRES = FIN + H


class Absente(Panne):
    """Une passerelle qui n'a rien vu de l'acte : elle connaît les réglages, la succession et le premier signe de vie."""

    def liste(self, *certs, quand=DEBUT + H, mandat=2, groupes=(), qui=PRIMAIRE, version=None, levees=None, gardes=()):
        corps = {"v": 1, "organisation": O, "mandat": mandat, "version": version or self.suite(), "emis": l.ecrire_date(quand),
                 "revoques": [marque(c) for c in certs], "groupes": list(groupes), "pour_zone": Z, "documents_gardes": list(gardes)}
        if levees is not None:
            corps["listes_levees"] = levees
        return r.signer_revocations(l.ecrire_json(corps), CERTS[qui])

    def remettre(self, acte, liste, quand=APRES):
        self.conf = self.etat.recevoir_revocations_de_panne(acte, liste, self.locale, quand)

    def bloque(self, s, quand=APRES):
        return self.exclu(s, quand)


@pytest.mark.parametrize("revenu", [False, True])
def test_blocage_de_l_interimaire_arrive_apres_l_acte(revenu):
    m = Absente()
    if revenu:
        m.vivre(mandat=3, quand=APRES)
    m.remettre(m.texte_acte(), m.liste(AGENT))
    assert m.bloque(AGENT) and len(m.etat.tardives()) == 1
    m.vivre(mandat=4, quand=APRES + H)
    assert m.bloque(AGENT, APRES + 90 * timedelta(days=1))
    assert m.tient(PRIMAIRE, APRES) is None                          # l'acte passé ne redonne aucun rôle


def test_meme_resultat_avant_ou_apres_le_retour_du_principal():
    vus = []
    for ordre in (0, 1):
        m = Absente()
        acte, liste = m.texte_acte(version=50), m.liste(AGENT, version=51)
        gestes = [lambda m=m: m.vivre(mandat=3, quand=APRES, version=60), lambda m=m, a=acte, x=liste: m.remettre(a, x)]
        for geste in gestes if ordre else reversed(gestes):
            geste()
        vus.append((set(inventaire(m.etat, APRES)), m.bloque(AGENT), m.tient(MAITRE, APRES)))
    assert vus[0] == vus[1] and vus[0][1:] == (True, "complet")


def test_liste_tardive_meme_complete_ne_vise_que_telephones_et_agents():
    m = Absente("complet")
    m.remettre(m.texte_acte(), m.liste(AGENT, CERTS[SECONDAIRE], CERTS[MAITRE], CERTS[S1], groupes=["machine-c"], gardes=["0" * 64]))
    assert m.bloque(AGENT) and not any(m.bloque(CERTS[x]) for x in (SECONDAIRE, MAITRE, S1))
    assert not m.etat.confiance(m.locale, APRES).groupe_exclu(O, "machine-c")


def test_une_liste_antidatee_n_efface_aucun_blocage():
    m = Absente()
    acte = m.texte_acte()
    m.conf = m.etat.recevoir_relais(acte, m.locale, DEBUT)
    m.conf = m.etat.recevoir_revocations(m.liste(AGENT), m.locale, DEBUT + 2 * H)
    m.remettre(acte, m.liste(version=999, quand=DEBUT + 3 * H))
    assert m.bloque(AGENT)


@pytest.mark.parametrize("quand", [DEBUT - H, FIN, FIN + H / 2])
def test_liste_signee_hors_de_l_acte(quand):
    m = Absente()
    assert code_de(lambda: m.remettre(m.texte_acte(), m.liste(AGENT, quand=quand))) == "revocations_hors_relais"
    assert not m.bloque(AGENT)


@pytest.mark.parametrize("acte, liste, code", [
    ({"qui": AUTRE_ARBITRE}, {}, "relais_non_signe"),
    ({}, {"mandat": 3}, "revocations_hors_relais"),
    ({}, {"qui": SECONDAIRE}, "revocations_non_signees"),
    ({"rang": "secondaire"}, {}, "revocations_non_signees")])
def test_acte_ou_signataire_qui_ne_convient_pas(acte, liste, code):
    m = Absente()
    assert code_de(lambda: m.remettre(m.texte_acte(**acte), m.liste(AGENT, **liste))) == code
    assert not m.bloque(AGENT) and not m.etat.documents("relais")


def test_second_acte_pour_le_meme_mandat_refuse():
    m = Absente()
    m.remettre(m.texte_acte(), m.liste(AGENT))
    autre = m.texte_acte(rang="secondaire")
    assert code_de(lambda: m.remettre(autre, m.liste(AGENT, qui=SECONDAIRE))) == "relais_contradictoire"


def test_les_listes_tardives_sont_bornees():
    m = Absente()
    acte = m.texte_acte()
    for _ in range(MAX_TARDIVES):
        m.remettre(acte, m.liste(AGENT))
    assert code_de(lambda: m.remettre(acte, m.liste(AGENT))) == "trop_de_listes"


def test_le_principal_leve_une_liste_tardive():
    m = Absente()
    liste = m.liste(AGENT)
    m.remettre(m.texte_acte(), liste)
    levee = m.liste(mandat=3, quand=APRES, qui=MAITRE, levees=list(m.etat.tardives()))
    m.conf = m.etat.recevoir_revocations(levee, m.locale, APRES)
    assert not m.bloque(AGENT)


def test_recue_a_temps_elle_garde_toute_sa_portee():
    m = Absente("complet")
    m.remettre(m.texte_acte(), m.liste(AGENT, CERTS[SECONDAIRE]), DEBUT + 2 * H)
    assert m.bloque(AGENT) and m.bloque(CERTS[SECONDAIRE]) and not m.etat.tardives()


def test_un_second_acte_ne_perd_pas_les_listes_tardives_du_premier():
    m = Absente()
    m.remettre(m.texte_acte(), m.liste(AGENT))
    autre = m.texte_acte(rang="secondaire", mandat=3, debut=DEBUT + 2 * H, fin=FIN)
    m.remettre(autre, m.liste(mandat=3, quand=DEBUT + 3 * H, qui=SECONDAIRE))
    assert m.bloque(AGENT) and len(m.etat.tardives()) == 2
    assert m.etat.mandat_du_principal(O, Z) == (4, True)              # le principal ne reprend pas un mandat déjà donné


# --- administrateur que l'accusé avait retiré ----------------------------------------------------------------------------------
def nommes(m, *nominations, qui=MAITRE):
    corps = l.ecrire_json({"v": 1, "organisation": O, "zone": Z, "mandat": 1, "version": m.suite(), "emis": DATE, "nominations": list(nominations)})
    return nm.signer_nominations(corps, CERTS[qui])


def test_anciennes_nominations_sans_effet_seules():
    m = Monde()
    ancien = nommes(m)
    assert code_de(lambda: m.etat.recevoir_anciennes_nominations(ancien, m.conf, MAINTENANT)) == "nominations_en_vigueur"
    m.etat.recevoir_nominations(ancien, m.conf, MAINTENANT)
    assert code_de(lambda: m.etat.recevoir_anciennes_nominations(ancien, m.conf, MAINTENANT)) == "nominations_en_vigueur"


# --- retour gardé ------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("garde", [True, False])
def test_retour_juge_apres_le_vol_de_son_signataire(garde):
    m = Monde()
    m.voler(admin=ADMIN)
    retour = m.rendre([PRIMAIRE])
    accuser_primaire(m, qui=[S2], admin=ADMIN, gardes=[m.reglages, *([retour] if garde else [])])
    neuve = Etat(":memory:")
    documents = [(p.genre, p.texte) for p in inventaire(m.etat, MAINTENANT).values()]
    documents.sort(key=lambda d: d[0] == "retour")                    # le retour en dernier
    for d in documents:
        Registre(neuve, m.locale).recevoir("source", [d], MAINTENANT)
    m.etat, avant = neuve, m.role(NEUF)
    m.conf = neuve.confiance(m.locale, MAINTENANT)
    assert m.role(NEUF) == avant == ("complet" if garde else None)


def test_un_voleur_ne_garde_pas_son_propre_retour():
    """Le secondaire, volé, signe un retour pour un complice : sa seule garde est la déclaration, qui ne le cite pas."""
    m = Monde()
    m.voler(admin=ADMIN)
    assert code_de(lambda: m.rendre([SECONDAIRE])) == "retour_non_signe"


def test_retour_garde_par_la_liste_qui_revoque_son_signataire():
    m = Monde()
    m.voler(admin=ADMIN)
    retour = m.rendre([PRIMAIRE])
    m.revoquer(S2, CERTS[PRIMAIRE], groupes=["machine-b"], gardes=[m.reglages, retour])
    avant, neuve = m.role(NEUF), Etat(":memory:")
    documents = [(p.genre, p.texte) for p in inventaire(m.etat, MAINTENANT).values()]
    for d in sorted(documents, key=lambda d: d[0] == "retour"):
        Registre(neuve, m.locale).recevoir("source", [d], MAINTENANT)
    m.conf = neuve.confiance(m.locale, MAINTENANT)
    assert m.role(NEUF) == avant == "complet"
