"""``montrer --groupe`` : ce qu'un groupe peut vraiment, jamais plus que ce que la passerelle laisse passer."""
from __future__ import annotations

import itertools
import json
from types import SimpleNamespace as NS

import pytest
from test_bloquer_groupe import G, accorder, attribuer, document, finir, g, principal, publier, remplacer, signer  # noqa: F401
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_montrer import photo
from test_revoquer import revoquer

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.adresses import lire_adresse, lire_motif, correspond
from mqtt_agent_bus.federation.droits import MON_GROUPE, _obstacle, _sujet_permis, signer_droits
from mqtt_agent_bus.federation.membres import Type
from mqtt_agent_bus.federation.rejeu import Rejeu
from mqtt_agent_bus.federation.reseau import maintenant_utc

O = "organisation-a"
CHEF = f"{O}/souscontroleur-serveur-g"


def voir(g, capsys, *mots, groupe="serveur-g", code=0):  # noqa: F811
    capsys.readouterr()
    assert admin("montrer", g.z, "--zone", "zone-a", "--groupe", groupe, *mots) == code
    return capsys.readouterr().out


def etat(g, capsys, **k):  # noqa: F811
    dit = voir(g, capsys, "--etat", **k)
    assert dit.count("\n") == 1
    return json.loads(dit)


def regle(**plus):
    return {"types": ["agent"], "auteurs": ["*"], "groupes": ["*"], "donnees": True, "ordres": False, "sujets": ["*"], "signataires_ordres": [], "destinataires": ["*"], **plus}


@pytest.fixture
def s(g):  # noqa: F811
    """La même zone, de criticité « standard » : une règle interne sans ordre y compte sans accord. Celle des autres essais est critique, où toute règle en demande un."""
    chemin = g.z / "confiance.json"
    c = json.loads(chemin.read_text())
    assert c["zones"]["zone-a"]["criticite"] == "critique"
    c["zones"]["zone-a"]["criticite"] = "standard"
    chemin.write_text(json.dumps(c))
    return g


def droits(g, *sortie, entree=(), avec="zone-a"):  # noqa: F811
    """Écrit ces droits, signés du seul contrôleur, sans aucun accord. Rend ce qu'il en reste à une passerelle neuve qui reçoit tout le dossier."""
    corps = l.ecrire_json({"v": 1, "zone": "zone-a", "avec": avec, "mandats": {O: 1}, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "sortie": list(sortie), "entree": list(entree), "ouvertures": []})
    (g.z / "documents" / f"droits-{avec}-1.json").write_text(signer_droits(corps, [(O, vues.controleur(g.racine / "c", "zone-a"))]))
    r = Rejeu([g.z], maintenant_utc())
    try:
        assert not r.refus
        return next(d for d in r.etat.droits(r.confiance, maintenant_utc()) if (d.zone, d.avec) == ("zone-a", avec))
    finally:
        r.fermer()


def test_membres_et_etats(g, capsys):  # noqa: F811
    lu = etat(g, capsys)
    assert set(lu) == {"v", "zone", "organisation", "groupe", "souscontroleur", "membres", "droits", "separation_des_groupes", "documents_refuses"}
    assert (lu["v"], lu["zone"], lu["organisation"], lu["groupe"], lu["documents_refuses"]) == (1, "zone-a", O, "serveur-g", 0)
    assert lu["souscontroleur"] == {"nom": "serveur-g", "etat": "en_service", "nom_en_vigueur": "serveur-g"}
    assert lu["membres"] == [{"nom": "ia-g", "genre": "agent", "etat": "en_service", "nom_en_vigueur": "ia-g"}, {"nom": "mobile-g", "genre": "telephone", "etat": "en_service", "nom_en_vigueur": "mobile-g"}]
    dit = voir(g, capsys)
    assert "GROUPE serveur-g" in dit and "ia-g" in dit and "mobile-g" in dit and "mobile-h" not in dit and "serveur-h" not in dit


def test_bloque_remplace_suspendu(g, capsys):  # noqa: F811
    signer(g, capsys, "ia-g")
    lu = etat(g, capsys)
    assert lu["membres"][0] == {"nom": "ia-g", "genre": "agent", "etat": "bloque", "nom_en_vigueur": None} and lu["membres"][1]["etat"] == "en_service"
    assert remplacer(g, "ia-g", *G, "--voir") == 0 and accorder(g) == 0
    finir(g, capsys, *G)
    assert etat(g, capsys)["membres"][0] == {"nom": "ia-g", "genre": "agent", "etat": "en_service", "nom_en_vigueur": "ia-g.r2"}
    principal(g, capsys, "serveur-g")
    lu = etat(g, capsys)
    assert lu["souscontroleur"] == {"nom": "serveur-g", "etat": "bloque", "nom_en_vigueur": None}
    assert lu["membres"][1]["etat"] == "en_service"             # bloquer le sous-contrôleur n'arrête pas ses membres
    assert "ne bloque pas ses membres" in voir(g, capsys)


def test_un_membre_et_un_sous_controleur_suspendus_se_voient(g, capsys):  # noqa: F811
    publier(g, 1, {}, suspendus=["serveur-g"])
    document(g, 1, {}, suspendus=["ia-g"])
    lu = etat(g, capsys)
    assert lu["souscontroleur"] == {"nom": "serveur-g", "etat": "suspendu", "nom_en_vigueur": None}
    assert lu["membres"][0] == {"nom": "ia-g", "genre": "agent", "etat": "suspendu", "nom_en_vigueur": None} and lu["membres"][1]["etat"] == "en_service"
    assert "ne bloque pas ses membres" in voir(g, capsys)


def test_groupe_revoque(g, capsys):  # noqa: F811
    g.terminal = True
    assert revoquer(g, "--groupe", "serveur-g") == 0
    g.terminal = False
    lu = etat(g, capsys)
    assert lu["souscontroleur"]["etat"] == "groupe_revoque" and {m["etat"] for m in lu["membres"]} == {"groupe_revoque"} and lu["droits"] == []


def test_membre_retire_puis_groupe_vide(g, capsys):  # noqa: F811
    attribuer(g, capsys, "serveur-g", "--retirer", "mobile-g", "--retirer", "ia-g")
    assert etat(g, capsys)["membres"] == [] and "aucun membre" in voir(g, capsys)


REGLES = (
    regle(types=["agent", "telephone"], sujets=["questions/*", "alertes"], destinataires=["claude@*"]),
    regle(types=["souscontroleur"], auteurs=[CHEF], sujets=["questions/meteo", "questions/eau/*"], destinataires=["claude@serveur-a", "claude@mobile-h", "gemini@*"]),
    regle(groupes=[f"{O}/serveur-g"], sujets=["entre-nous"], destinataires=[MON_GROUPE]),
    regle(types=["souscontroleur"], sujets=["entre-nous"], destinataires=[MON_GROUPE]),
    regle(groupes=[f"{O}/serveur-h"], sujets=["secret-h"]),
)
SUJETS = ("questions/meteo", "questions/eau/x", "questions/autre", "alertes", "entre-nous", "secret-h")
VERS = tuple(f"{k}@{m}" for k in ("claude", "gemini") for m in ("serveur-a", "serveur-g", "serveur-h", "mobile-g", "mobile-h", "ia-g"))
GROUPE_DE = {"mobile-g": "serveur-g", "ia-g": "serveur-g", "mobile-h": "serveur-h"}
MEMBRES_G = {"serveur-g", "mobile-g", "ia-g"}


def passerelle(d, type_, machine, vers, sujet):
    """Le juge de la passerelle, pour un message de ce membre du groupe."""
    a = lire_adresse(vers, "vers")
    chez = GROUPE_DE.get(a.machine)
    e = NS(message=NS(nature="message", sujet=sujet, zone_origine="zone-a"), origine=machine, auteur=NS(groupe=f"{O}/serveur-g", organisation=O))
    return _obstacle(d.sortie, e, "zone-a", "zone-a", type_, f"{O}/{type_.value}-{machine}", a, chez and f"{O}/{chez}") is None


def dite(lu, type_, vers, sujet):
    """Ce que ``--etat`` annonce comme permis, pour écrire."""
    a = lire_adresse(vers, "vers")
    return any(d["role"] == "auteur" and d["avec"] == "zone-a" and type_.value in p["types"] and p["donnees"] and _sujet_permis(tuple(p["sujets"]), sujet)
               and any(a.machine in MEMBRES_G if x == MON_GROUPE else correspond(lire_motif(x, "x"), a) for x in p["destinataires"]) for d in lu["droits"] for p in d["permis"])


def test_le_juge_de_reference_sait_distinguer(s):  # noqa: F811
    """Vert dès maintenant : le tableau ci-dessous a bien des oui, des non, et des refus d'héritage."""
    d = droits(s, *REGLES)
    assert passerelle(d, Type.AGENT, "ia-g", "claude@serveur-a", "questions/meteo") and not passerelle(d, Type.AGENT, "ia-g", "claude@serveur-a", "questions/autre")
    assert passerelle(d, Type.AGENT, "ia-g", "claude@serveur-g", "questions/autre") and passerelle(d, Type.AGENT, "ia-g", "claude@mobile-g", "entre-nous")
    assert not passerelle(d, Type.TELEPHONE, "mobile-g", "claude@ia-g", "entre-nous") and not passerelle(d, Type.AGENT, "ia-g", "claude@serveur-a", "secret-h")


def test_dit_exactement_ce_que_la_passerelle_permet(s, capsys):  # noqa: F811
    d = droits(s, *REGLES)
    lu = etat(s, capsys)
    ecarts = [(t.value, v, s, vrai) for (t, m), v, s in itertools.product(((Type.AGENT, "ia-g"), (Type.TELEPHONE, "mobile-g")), VERS, SUJETS)
              if v.partition("@")[2] != m and (vrai := passerelle(d, t, m, v, s)) != dite(lu, t, v, s)]
    assert not ecarts, f"annoncé autrement que la passerelle : {ecarts[:8]}"


def test_une_regle_que_le_sous_controleur_n_a_pas_est_dite_sans_effet(s, capsys):  # noqa: F811
    droits(s, regle(sujets=["alertes"], destinataires=["claude@serveur-a"]))
    lu, dit = etat(s, capsys), voir(s, capsys)
    assert [(d["role"], d["permis"]) for d in lu["droits"] if d["role"] == "auteur"] == [("auteur", [])]
    assert "SANS EFFET" in dit and "sous-contrôleur" in dit


def test_un_droit_sans_accord_n_est_jamais_dit_permis(g, capsys):  # noqa: F811
    droits(g, regle(), regle(types=["souscontroleur"]), avec="zone-b")
    assert not [p for d in etat(g, capsys)["droits"] for p in d["permis"]]
    assert "SANS ACCORD VALABLE" in voir(g, capsys)


def test_zone_critique_une_regle_interne_sans_accord_n_est_jamais_dite_permise(g, capsys):  # noqa: F811
    """La même règle est ouverte en zone standard (essai suivant) : seule la criticité la ferme ici."""
    d = droits(g, regle(), regle(types=["souscontroleur"]))
    assert d.sortie == () and len(d.en_attente) == 2 and not passerelle(d, Type.AGENT, "ia-g", "claude@serveur-a", "alertes")
    lu, dit = etat(g, capsys), voir(g, capsys)
    assert {x["role"] for x in lu["droits"]} == {"auteur", "destinataire"} and not [p for x in lu["droits"] for p in x["permis"]]
    assert dit.count("SANS ACCORD VALABLE") == len(lu["droits"]) and "permis :" not in dit


def test_zone_standard_la_meme_regle_compte_sans_accord(s, capsys):
    d = droits(s, regle(), regle(types=["souscontroleur"]))
    assert not d.en_attente and passerelle(d, Type.AGENT, "ia-g", "claude@serveur-a", "alertes")
    assert dite(etat(s, capsys), Type.AGENT, "claude@serveur-a", "alertes") and "SANS ACCORD VALABLE" not in voir(s, capsys)


def test_reglage_25_jamais_presente_comme_une_protection(g, capsys):  # noqa: F811
    phrase = "les agents d'une même zone peuvent s'écrire directement, quel que soit leur groupe"
    capsys.readouterr()
    assert admin("montrer", g.z, "--zone", "zone-a") == 0
    for dit in (capsys.readouterr().out, voir(g, capsys)):
        assert phrase in dit and "pas encore disponible" in dit
    assert etat(g, capsys)["separation_des_groupes"] == {"reglage": 25, "disponible": False}


@pytest.mark.parametrize("mots,code", [(("--zone", "zone-a", "--groupe", "serveur-z"), "groupe_inconnu"), (("--zone", "zone-a", "--groupe", "principal"), "groupe_invalide"),
                                       (("--groupe", "serveur-g"), "champ_invalide"), (("--zone", "zone-a", "--etat"), "champ_invalide"), (("--zone", "zone-x", "--groupe", "serveur-g"), "zone_inconnue")])
def test_refus(g, capsys, mots, code):  # noqa: F811
    capsys.readouterr()
    assert admin("montrer", g.z, *mots) == 78
    dit = capsys.readouterr()
    assert dit.err.startswith(f"{code} : ") and not dit.out


def test_sans_cle_sans_terminal_sans_rien_changer(g, capsys):  # noqa: F811
    avant = photo(g.racine)
    voir(g, capsys)
    voir(g, capsys, "--etat")
    assert photo(g.racine) == avant


def test_un_document_refuse_sort_en_1(g, capsys):  # noqa: F811
    (g.z / "documents" / "identifiants-serveur-g-1.json").write_text("{}")
    assert etat(g, capsys, code=1)["documents_refuses"] == 1
    assert "DOCUMENTS QUI NE COMPTENT PAS" in voir(g, capsys, code=1)
