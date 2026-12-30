"""``montrer --groupe`` comparé à la passerelle là où les deux s'écartaient : jamais plus qu'elle, et jamais « SANS EFFET » pour une règle qui en a un."""
from __future__ import annotations

import itertools
import random
from types import SimpleNamespace as NS

import pytest
from test_bloquer_groupe import attribuer, g  # noqa: F401
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_montrer_groupe import CHEF, GROUPE_DE, MEMBRES_G, MON_GROUPE, O, dite, droits, etat, passerelle, regle, s, voir  # noqa: F401

from mqtt_agent_bus.federation.adresses import correspond, lire_adresse, lire_motif
from mqtt_agent_bus.federation.droits import _obstacle, _sujet_permis
from mqtt_agent_bus.federation.membres import Type

SANS_EFFET = "SANS EFFET"
CHEFS = regle(types=["souscontroleur"])


def ecrit(d, type_, machine, vers, groupe=None, groupe_vers=None, nature="message", sujet="alertes"):
    """Le juge de la passerelle, pour n'importe quel auteur de la zone."""
    e = NS(message=NS(nature=nature, sujet=sujet, zone_origine="zone-a"), origine=machine, auteur=NS(groupe=groupe, organisation=O))
    return _obstacle(d.sortie, e, "zone-a", "zone-a", type_, f"{O}/{type_.value}-{machine}", lire_adresse(vers, "vers"), groupe_vers) is None


def permis(lu, role, avec_ordres=False):
    return [p for d in lu["droits"] if d["role"] == role for p in d["permis"] if p["ordres" if avec_ordres else "donnees"]]


def test_le_chef_du_destinataire_n_est_ouvert_qu_a_un_autre_auteur(s, capsys):  # noqa: F811
    """La règle qui couvre serveur-h nomme un autre agent : ia-g n'écrit pas à mobile-h."""
    d = droits(s, regle(destinataires=["claude@mobile-h"]), regle(auteurs=[f"{O}/agent-serveur-b"], destinataires=["claude@serveur-h"]), CHEFS)
    assert ecrit(d, Type.AGENT, "serveur-b", "claude@mobile-h", None, f"{O}/serveur-h")            # la règle sert bien à quelqu'un
    assert not passerelle(d, Type.AGENT, "ia-g", "claude@mobile-h", "alertes")
    assert not dite(etat(s, capsys), Type.AGENT, "claude@mobile-h", "alertes")


def test_un_ordre_du_sous_controleur_a_ses_membres_est_annonce(s, capsys):  # noqa: F811
    s.terminal = True
    assert regler(s, "--regler", "ouverture=jamais") == 0                    # sinon, un ordre demande l'accord d'un administrateur
    s.terminal = False
    d = droits(s, regle(types=["souscontroleur"], auteurs=[CHEF], donnees=False, ordres=True, signataires_ordres=[CHEF], destinataires=[MON_GROUPE]))
    assert ecrit(d, Type.SOUSCONTROLEUR, "serveur-g", "claude@ia-g", None, f"{O}/serveur-g", "ordre")
    assert SANS_EFFET not in voir(s, capsys)
    assert any("souscontroleur" in p["types"] for p in permis(etat(s, capsys), "destinataire", avec_ordres=True))


def test_une_regle_pour_un_seul_des_agents_n_est_pas_dite_sans_effet(s, capsys):  # noqa: F811
    """Annoncer moins est permis, le taire non."""
    attribuer(s, capsys, "serveur-g", "--agent", "ib-g")
    d = droits(s, regle(auteurs=[f"{O}/agent-ia-g"], destinataires=["claude@serveur-a"]), CHEFS)
    assert passerelle(d, Type.AGENT, "ia-g", "claude@serveur-a", "alertes") and not passerelle(d, Type.AGENT, "ib-g", "claude@serveur-a", "alertes")
    dit = voir(s, capsys)
    ligne = dit[dit.index("rôle auteur"):].split("avec zone-a", 1)[0]
    assert SANS_EFFET not in ligne and not dite(etat(s, capsys), Type.AGENT, "claude@serveur-a", "alertes")      # « agent » voudrait dire tous


def test_un_autre_sous_controleur_n_est_pas_annonce_comme_pouvant_ecrire_au_groupe(s, capsys):  # noqa: F811
    """Seul le sous-contrôleur du groupe écrit à ses membres par exception ; serveur-h devrait aussi pouvoir écrire à serveur-g."""
    d = droits(s, regle(types=["souscontroleur"], auteurs=[f"{O}/souscontroleur-serveur-h"], destinataires=["claude@ia-g"]))
    assert not ecrit(d, Type.SOUSCONTROLEUR, "serveur-h", "claude@ia-g", None, f"{O}/serveur-g")
    assert not permis(etat(s, capsys), "destinataire")


def test_la_regle_qui_ouvre_le_chef_a_un_autre_groupe_n_ouvre_rien(s, capsys):  # noqa: F811
    """La règle qui vise ia-g est pour tous les groupes, celle qui vise serveur-g pour serveur-h seulement : un téléphone du groupe principal n'écrit pas, mobile-h non plus, faute de droit pour serveur-h."""
    d = droits(s, regle(types=["telephone"], destinataires=["claude@ia-g"]), regle(types=["telephone"], groupes=[f"{O}/serveur-h"], destinataires=["claude@serveur-g"]))
    assert not any(ecrit(d, Type.TELEPHONE, m, "claude@ia-g", f"{O}/{gr}", f"{O}/serveur-g") for m, gr in (("mobile-z", "principal"), ("mobile-h", "serveur-h"), ("mobile-g", "serveur-g")))
    assert not permis(etat(s, capsys), "destinataire")


QUI = ((Type.AGENT, "ia-g", "serveur-g"), (Type.TELEPHONE, "mobile-g", "serveur-g"), (Type.TELEPHONE, "mobile-h", "serveur-h"), (Type.TELEPHONE, "mobile-z", "principal"),
       (Type.SOUSCONTROLEUR, "serveur-g", None), (Type.SOUSCONTROLEUR, "serveur-h", None), (Type.AGENT, "serveur-b", "principal"))
VERS = tuple(f"claude@{m}" for m in ("ia-g", "mobile-g", "mobile-h", "serveur-g", "serveur-h", "serveur-b"))
SUJETS = ("a", "b/x", "b/y")


def tirer(a):
    def des(liste, n):
        return sorted(a.sample(liste, a.randint(1, n)))
    noms = [f"{O}/{t.value}-{m}" for t, m, _ in QUI]
    return regle(types=des(["agent", "souscontroleur", "telephone"], 3), auteurs=["*"] if a.random() < .5 else des(noms, 3), groupes=["*"] if a.random() < .6 else des([f"{O}/serveur-g", f"{O}/serveur-h"], 1),
                 sujets=des(["*", "a", "b/*", "b/x"], 2), destinataires=des(["*", "claude@*", MON_GROUPE, *VERS], 3))


def annonce(lu, role, type_, vers, sujet):
    a = lire_adresse(vers, "vers")
    return any(type_.value in p["types"] and _sujet_permis(tuple(p["sujets"]), sujet) and any(a.machine in MEMBRES_G if x == MON_GROUPE else correspond(lire_motif(x, "x"), a) for x in p["destinataires"])
               for p in permis(lu, role))


@pytest.mark.parametrize("role", ["auteur", "destinataire"])
def test_jamais_plus_que_la_passerelle_sur_des_regles_tirees_au_sort(s, capsys, role):  # noqa: F811
    """Graine fixe. « auteur » : chaque membre du groupe de ce type doit pouvoir écrire. « destinataire » : au moins un auteur de ce type, dans la zone, doit le pouvoir."""
    a, trop = random.Random(7), []
    for _ in range(120):
        regles = [tirer(a) for _ in range(3)]
        d = droits(s, *regles)
        lu = etat(s, capsys)
        for type_, vers, sujet in itertools.product((Type.AGENT, Type.TELEPHONE, Type.SOUSCONTROLEUR), VERS, SUJETS):
            cible = vers.partition("@")[2]
            if role == "destinataire" and cible not in MEMBRES_G:
                continue
            qui = [(m, gr) for t, m, gr in QUI if t is type_ and m != cible and (role == "destinataire" or gr == "serveur-g")]
            chez = GROUPE_DE.get(cible)
            peut = [ecrit(d, type_, m, vers, gr and f"{O}/{gr}", chez and f"{O}/{chez}", sujet=sujet) for m, gr in qui]
            if peut and not (all(peut) if role == "auteur" else any(peut)) and annonce(lu, role, type_, vers, sujet):
                trop.append((type_.value, vers, sujet, regles))
    assert not trop, f"{len(trop)} annonces de trop, la première : {trop[0]}"
