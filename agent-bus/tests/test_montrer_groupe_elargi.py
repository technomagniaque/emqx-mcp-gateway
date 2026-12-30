"""``montrer --groupe`` comparé à la passerelle : ordres, règles avec une autre zone, plusieurs téléphones par groupe, et les phrases « SANS EFFET » et « une partie »."""
from __future__ import annotations

import itertools
import random
from types import SimpleNamespace as NS

import pytest
from test_bloquer_groupe import attribuer, g  # noqa: F401
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import regler, zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_montrer_groupe import MON_GROUPE, O, droits, etat, regle, s, voir  # noqa: F401
from test_montrer_groupe_ecarts import SANS_EFFET

from mqtt_agent_bus.federation.adresses import correspond, lire_adresse, lire_motif
from mqtt_agent_bus.federation.droits import _Demande, _obstacle, _refus, _sous_controleur, _sujet_permis
from mqtt_agent_bus.federation.membres import Type as T

B = "organisation-b"
GG, GH, GP = f"{O}/serveur-g", f"{O}/serveur-h", f"{O}/principal"
GROUPE = {"ia-g": GG, "ib-g": GG, "mobile-g": GG, "mobile-h": GH, "mobile-h2": GH}
DU_GROUPE = {"serveur-g", "ia-g", "ib-g", "mobile-g"}
TELEPHONES = {"mobile-g", "mobile-h", "mobile-h2", "mobile-z", "mobile-x"}
ICI = ((T.AGENT, "ia-g", GG, O), (T.AGENT, "ib-g", GG, O), (T.AGENT, "serveur-b", GP, O), (T.TELEPHONE, "mobile-g", GG, O), (T.TELEPHONE, "mobile-h", GH, O), (T.TELEPHONE, "mobile-h2", GH, O),
       (T.TELEPHONE, "mobile-z", GP, O), (T.SOUSCONTROLEUR, "serveur-g", None, O), (T.SOUSCONTROLEUR, "serveur-h", None, O), (T.CONTROLEUR, "zone-a", None, O))
LOIN = ((T.AGENT, "serveur-x", f"{B}/principal", B), (T.TELEPHONE, "mobile-x", f"{B}/principal", B), (T.CONTROLEUR, "zone-b", None, B))
PARTIE = "vaut seulement pour une partie"


@pytest.fixture
def e(s, capsys):  # noqa: F811
    """Deux agents dans serveur-g, deux téléphones dans serveur-h, et aucune règle qui attende un accord."""
    attribuer(s, capsys, "serveur-g", "--agent", "ib-g")
    attribuer(s, capsys, "serveur-h", "--telephone", "mobile-h2")
    s.terminal = True
    assert regler(s, "--regler", "ouverture=jamais") == 0
    s.terminal = False
    return s


def nom(q):
    return f"{q[3]}/{q[0].value}-{q[1]}"


def permet(regles, q, vers, nature="message", sujet="alertes", sens="interne"):
    """Le juge de la passerelle, avec ce que l'enveloppe exige d'un ordre avant même les droits (contrat, « Qui peut donner un ordre »)."""
    type_, machine, groupe, organisation = q
    a, sienne = lire_adresse(vers, "vers"), "serveur-a" if type_ is T.CONTROLEUR else machine
    if sens == "interne" and a.machine == sienne:
        return False
    if nature == "ordre":
        if type_ is T.AGENT or a.machine in TELEPHONES:
            return False
        if sens != "interne" and (type_ is not T.CONTROLEUR or a.machine not in ("serveur-a", "serveur-c")):
            return False
        if type_ is T.TELEPHONE and a.machine != ("serveur-a" if groupe == GP else groupe.partition("/")[2]):
            return False
    env = NS(message=NS(nature=nature, sujet=sujet, zone_origine="zone-b" if sens == "entree" else "zone-a"), origine=machine, auteur=NS(groupe=groupe, organisation=organisation))
    return _obstacle(regles, env, "zone-a", "zone-a" if sens == "interne" else "zone-b", type_, nom(q), a, None if sens == "sortie" else GROUPE.get(a.machine)) is None


def seule(r, q, vers, nature, sujet, sens):
    """Vrai si cette règle, à elle seule, permet la demande directe (avant l'héritage)."""
    type_, machine, groupe, _ = q
    a = lire_adresse(vers, "vers")
    chez = None if sens == "sortie" else GROUPE.get(a.machine)
    chef = (nom(q), machine) if type_ is T.SOUSCONTROLEUR else _sous_controleur(groupe)
    dedans = chef is not None and (a.machine == chef[1] or (_sous_controleur(chez) or (None,))[0] == chef[0])
    groupes = frozenset(x for x in (groupe if sens != "entree" else None, chez) if x)
    return _refus((r,), NS(nature=nature, sujet=sujet), _Demande(type_, nom(q), a, groupes, False, dedans)) is None


def annonce(lu, role, type_, vers, nature="message", sujet="alertes"):
    a = lire_adresse(vers, "vers")
    return any(type_.value in p["types"] and p["ordres" if nature == "ordre" else "donnees"] and _sujet_permis(tuple(p["sujets"]), sujet)
               and any(a.machine in DU_GROUPE if x == MON_GROUPE else correspond(lire_motif(x, "x"), a) for x in p["destinataires"])
               for d in lu["droits"] if d["role"] == role for p in d["permis"])


def phrases(dit):
    """Pour chaque droit, dans l'ordre de ``--etat`` : ce qui est dit sous sa ligne."""
    morceaux = dit.split("Droits réels", 1)[1].split("Séparation des groupes", 1)[0].split("\n    avec ")[1:]
    return [m.partition("\n")[2] for m in morceaux]


def dite(dit, lu, role):
    (une,) = (p for p, d in zip(phrases(dit), lu["droits"], strict=True) if d["role"] == role)
    return une


@pytest.mark.parametrize("q", LOIN, ids=lambda q: q[0].value)
def test_un_auteur_nomme_d_une_autre_zone_est_annonce(e, capsys, q):
    d = droits(e, entree=[regle(types=[q[0].value], auteurs=[nom(q)], destinataires=["claude@ia-g", "claude@serveur-g"])], avec="zone-b")
    assert permet(d.entree, q, "claude@ia-g", sens="entree")
    assert annonce(etat(e, capsys), "destinataire", q[0], "claude@ia-g") and SANS_EFFET not in voir(e, capsys)


def test_un_ordre_d_une_autre_zone_ne_va_jamais_a_un_groupe(e, capsys):
    q = LOIN[2]
    droits(e, entree=[regle(types=["controleur"], auteurs=[nom(q)], donnees=False, ordres=True, signataires_ordres=[nom(q)])], avec="zone-b")
    assert not any(annonce(etat(e, capsys), "destinataire", q[0], f"claude@{m}", "ordre") for m in DU_GROUPE)


def test_un_ordre_du_controleur_de_la_zone_au_groupe_est_annonce(e, capsys):
    q = ICI[-1]
    d = droits(e, regle(types=["controleur"], donnees=False, ordres=True, signataires_ordres=[nom(q)]))
    assert permet(d.sortie, q, "claude@ia-g", "ordre")
    lu = etat(e, capsys)
    assert annonce(lu, "destinataire", q[0], "claude@ia-g", "ordre") and not annonce(lu, "destinataire", q[0], "claude@mobile-g", "ordre")
    assert SANS_EFFET not in voir(e, capsys)


def test_un_telephone_d_ailleurs_n_ordonne_pas_a_ce_sous_controleur(e, capsys):
    """Un téléphone n'ordonne qu'au sous-contrôleur dont il dépend."""
    z_, du_groupe = ICI[6], ICI[3]
    r = dict(types=["telephone"], donnees=False, ordres=True, destinataires=["claude@serveur-g"])
    d = droits(e, regle(**r, auteurs=[nom(z_)]))
    assert not any(permet(d.sortie, q, "claude@serveur-g", "ordre") for q in ICI)
    assert not annonce(etat(e, capsys), "destinataire", T.TELEPHONE, "claude@serveur-g", "ordre")
    d = droits(e, regle(**r, auteurs=[nom(du_groupe)]))
    assert permet(d.sortie, du_groupe, "claude@serveur-g", "ordre") and annonce(etat(e, capsys), "destinataire", T.TELEPHONE, "claude@serveur-g", "ordre")


def test_la_regle_du_chef_ne_nomme_qu_un_programme(e, capsys):
    """Le téléphone de serveur-h écrit à « claude » de ia-g, pas aux autres programmes : la règle a donc un effet."""
    q = ICI[4]
    d = droits(e, regle(types=["telephone"], auteurs=[nom(q)]), regle(types=["souscontroleur"], destinataires=["claude@ia-g"]))
    assert permet(d.sortie, q, "claude@ia-g") and not permet(d.sortie, q, "gemini@ia-g")
    lu = etat(e, capsys)
    assert not annonce(lu, "destinataire", T.TELEPHONE, "gemini@ia-g")
    assert [p for p, x in zip(phrases(voir(e, capsys)), lu["droits"], strict=True) if x["role"] == "destinataire" and x["regle"]["types"] == ["telephone"] and SANS_EFFET in p] == []


@pytest.mark.parametrize("ouvert,ferme", [("mobile-h", "mobile-h2"), ("mobile-h2", "mobile-h")])
def test_tout_le_monde_n_est_dit_que_si_chaque_machine_d_un_groupe_passe(e, capsys, ouvert, ferme):
    """Le sous-contrôleur écrit à toute machine sans groupe ou de son groupe, et à un seul téléphone de serveur-h."""
    d = droits(e, regle(destinataires=["claude@*"]), regle(types=["souscontroleur"], groupes=[GG], destinataires=["claude@*"]), regle(types=["souscontroleur"], destinataires=[f"claude@{ouvert}"]))
    assert permet(d.sortie, ICI[0], f"claude@{ouvert}") and not permet(d.sortie, ICI[0], f"claude@{ferme}")
    assert not annonce(etat(e, capsys), "auteur", T.AGENT, f"claude@{ferme}")


def test_une_regle_qui_ne_sert_a_personne_n_est_pas_dite_partielle(e, capsys):
    """Tout agent a un groupe, au moins « principal » : aucun n'échappe aux deux règles."""
    d = droits(e, regle(groupes=[GG], destinataires=["claude@ia-g"]), regle(groupes=[GH], destinataires=["claude@serveur-g"]))
    assert not any(permet(d.sortie, q, "claude@ia-g") for q in ICI)
    lu, dit = etat(e, capsys), voir(e, capsys)
    assert not annonce(lu, "destinataire", T.AGENT, "claude@ia-g") and PARTIE not in dit


def tirer(a, sens):
    def des(liste, n):
        return sorted(a.sample(liste, a.randint(1, min(n, len(liste)))))
    qui = {"entree": LOIN, "interne": ICI, "sortie": ICI[:7]}[sens]
    machines = ["serveur-c", "serveur-x"] if sens == "sortie" else ["serveur-g", "serveur-h", "ia-g", "mobile-g", "mobile-h", "mobile-h2", "serveur-a", "serveur-b"]
    ordres = a.random() < .4
    chefs = [nom(q) for q in (LOIN if sens == "entree" else ICI) if q[0] is T.CONTROLEUR or q[0] is T.SOUSCONTROLEUR and sens == "interne"]
    vers = ["*", "claude@*", f"*@{machines[0]}", f"claude@{machines[0]}/i1", *(f"claude@{m}" for m in machines), *([MON_GROUPE] * 2 if sens == "interne" else [])]
    return regle(types=des(["agent", "controleur", "souscontroleur", "telephone"], 3), auteurs=["*"] if a.random() < .6 else des([nom(q) for q in qui], 4), groupes=["*"] if a.random() < .6 else des([GG, GH], 2),
                 sujets=des(["*", "a", "b/*", "b/x"], 2), destinataires=des(vers, 3), ordres=ordres, donnees=not ordres or a.random() < .5, signataires_ordres=des(chefs, 3) if ordres else [])


@pytest.mark.parametrize("sens,graine", [("interne", 1), ("interne", 2), ("interne", 3), ("sortie", 4), ("entree", 5)])
def test_jamais_plus_et_jamais_sans_effet_a_tort(e, capsys, sens, graine):
    """Graine fixe. Rien d'annoncé que la passerelle refuse ; « SANS EFFET » seulement si la règle ne sert à personne ; « une partie » seulement si elle sert à quelqu'un."""
    a, faux = random.Random(graine), []
    qui = LOIN if sens == "entree" else ICI
    machines = ("serveur-c", "serveur-x") if sens == "sortie" else (*GROUPE, "serveur-g", "serveur-h", "serveur-a", "serveur-b")
    vers = [f"{k}@{m}{i}" for m in machines for k, i in (("claude", ""), ("gemini", ""), ("claude", "/i1"))]
    for _ in range(60):
        regles = [tirer(a, sens) for _ in range(a.randint(1, 3))]
        d = droits(e, *([] if sens == "entree" else regles), entree=regles if sens == "entree" else (), avec="zone-a" if sens == "interne" else "zone-b")
        lues, lu = d.entree if sens == "entree" else d.sortie, etat(e, capsys)
        assert len(lues) == len(regles)
        oui = {x: permet(lues, *x, sens) for x in itertools.product(qui, vers, ("message", "ordre"), ("a", "b/x", "b/y"))}
        for role, type_, v, n, sujet in itertools.product(("auteur", "destinataire"), {q[0] for q in qui}, vers, ("message", "ordre"), ("a", "b/x", "b/y")):
            m = lire_adresse(v, "v").machine
            if role == "destinataire" and m not in DU_GROUPE:
                continue
            peut = [oui[q, v, n, sujet] for q in qui if q[0] is type_ and q[1] != m and (role == "destinataire" or q[2] == GG)]
            if peut and not (all(peut) if role == "auteur" else any(peut)) and annonce(lu, role, type_, v, n, sujet):
                faux.append(("de trop", role, type_.value, v, n, sujet, regles))
        for x, dit in zip(lu["droits"], phrases(voir(e, capsys)), strict=True):
            r = lues[regles.index(x["regle"])]
            sert = next((k for k, vrai in oui.items() if vrai and (lire_adresse(k[1], "v").machine in DU_GROUPE if x["role"] == "destinataire" else k[0][2] == GG) and seule(r, *k, sens)), None)
            if SANS_EFFET in dit and sert:
                faux.append(("SANS EFFET à tort", x["role"], sert, x["regle"], regles))
            if PARTIE in dit and not sert:
                faux.append(("partielle à tort", x["role"], x["regle"], regles))
    assert not faux, f"{len(faux)} écarts, le premier : {faux[0]}"
