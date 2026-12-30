"""Suite de ``test_bloquer_reprise`` : bloquer ne rouvre rien, et suivre à la lettre ce que ``revoquer`` conseille suffit."""
from __future__ import annotations

import re

import pytest
from test_blocages_admis_suite import lever
from test_bloquer import publier
from test_bloquer_groupe import G, bloquer, document, fichiers, g, numero, principal, remplacer, signer  # noqa: F401
from test_bloquer_reprise import PAR, remplacee, revoquer_le_chef, verifier
from test_bloquer_reprise_suite import corps_du_controleur, revoquer_le_controleur
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_revoquer import crt, revoquer

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation.identifiants import MAX_ENTREES, MAX_IDENTIFIANTS


CODE_NON = 78


def conseils(dit):
    """Les machines de chaque commande donnée à faire avant."""
    return [m.split() for m in re.findall(r"Avant de révoquer.* bloquer zone-a (.+) --voir", dit)]


def test_la_levee_du_groupe_ne_rouvre_pas_ce_que_le_controleur_a_bloque(g, capsys):  # noqa: F811
    """La levée ne valait que pour le blocage du groupe : bloquer le chef ne doit pas l'étendre à celui du contrôleur."""
    lever(g, capsys)
    publier(g, 1, {"mobile-g": 1})
    assert numero(g, "mobile-g", refuses=None) is None
    principal(g, capsys, "serveur-g")
    assert numero(g, "mobile-g", refuses=None) is None


def test_la_levee_du_groupe_est_reprise_si_lui_seul_bloquait(g, capsys):  # noqa: F811
    """Bloquer le chef n'arrête pas une machine honnête, rendue par un administrateur."""
    lever(g, capsys)
    assert numero(g, "mobile-g", refuses=None) == 1
    principal(g, capsys, "serveur-g")
    assert numero(g, "mobile-g", refuses=None) == 1
    revoquer_le_chef(g, capsys)
    assert numero(g, "mobile-g", refuses=None) == 1


@PAR
@pytest.mark.parametrize("cas", ["bloquee", "bloquee_r2", "remplacee", "coupee"])
def test_suivre_le_conseil_puis_revoquer_ne_change_rien(g, capsys, cas, par):  # noqa: F811
    if cas == "bloquee":
        signer(g, capsys, "mobile-g")
    elif cas == "bloquee_r2":
        document(g, 1, {"mobile-g": 2})
    else:
        remplacee(g, capsys)
        if cas == "coupee":
            publier(g, 1, {"mobile-g": 1})
    avant = numero(g, "mobile-g", refuses=None)
    g.oui = "non"
    dit = revoquer_le_chef(g, capsys, par=par, code=CODE_NON)
    g.oui = "oui"
    assert conseils(dit), dit
    for machines in conseils(dit):
        principal(g, capsys, *machines)
    assert not conseils(revoquer_le_chef(g, capsys, par=par))
    assert numero(g, "mobile-g", refuses=None) == avant
    assert not any("mobile-g" in x for x in verifier(g, capsys)[1])


def test_revoquer_le_controleur_et_le_chef_ne_conseille_pas_de_signer_avant(g, capsys):  # noqa: F811
    """Ce que ce contrôleur signerait avant tomberait avec lui : la machine se rouvrirait quand même."""
    signer(g, capsys, "mobile-g")
    capsys.readouterr()
    assert revoquer(g, g.racine / "g" / "souscontroleur-serveur-g.crt", crt(g, "c")) == 0
    dit = capsys.readouterr().out
    assert "mobile-g" in dit and not conseils(dit)


def test_document_plein_le_chef_est_arrete_et_ce_qui_manque_est_nomme(g, capsys):  # noqa: F811
    """Le nombre d'entrées est borné : il reste une place, le chef la prend."""
    signer(g, capsys, "mobile-g")
    publier(g, 1, {f"m{n}": 1 for n in range(MAX_ENTREES - 1)})
    dit = principal(g, capsys, "serveur-g")
    assert numero(g, "serveur-g", "principal", refuses=None) is None
    assert re.search(r"document plein.*mobile-g", dit)


def presque_plein(g, reste):  # noqa: F811
    """Document du contrôleur, tel que signé, à ``reste`` octets de la taille permise."""
    chemin, brules = g.z / "documents" / "identifiants-1.json", {f"{'m' * 50}{n:05d}": 1 for n in range(MAX_ENTREES - 10)}
    noms = [f"{'s' * 50}{n:05d}" for n in range(MAX_ENTREES - 10)]
    publier(g, 1, brules)
    par_nom = len(noms[0]) + 5                       # ses guillemets, chacun protégé dans le document signé, et la virgule
    publier(g, 1, brules, suspendus=noms[:(MAX_IDENTIFIANTS - reste - chemin.stat().st_size) // par_nom])
    assert reste - 100 < MAX_IDENTIFIANTS - chemin.stat().st_size < reste + 100


@pytest.mark.parametrize("chef", ["serveur-h", "serveur-g"])
def test_document_lourd_le_chef_est_arrete_quand_meme(g, capsys, chef):  # noqa: F811
    """serveur-h n'a rien à reprendre ; serveur-g a une preuve qui ne tient pas : elle est nommée, et lui s'arrête aussi."""
    remplacee(g, capsys)
    presque_plein(g, 350)
    dit = principal(g, capsys, chef)
    assert numero(g, chef, "principal", refuses=None) is None
    assert chef == "serveur-h" or re.search(r"document plein.*preuve de mobile-g", dit)


# --- ce qui n'est pas à ce groupe, ou déjà mieux dit

def signees(g, *preuves):  # noqa: F811
    """De vraies preuves d'administrateur, sans document autour."""
    publier(g, 1, {m: b for m, b, _ in preuves}, *preuves)
    chemin = g.z / "documents" / "identifiants-1.json"
    lues = corps_du_controleur(g)["preuves"]
    chemin.rename(g.racine / "modele.json")
    return lues


def test_un_chef_ne_fait_reprendre_que_ses_membres(g, capsys):  # noqa: F811
    preuves = signees(g, ("mobile-g", 1, 2), ("mobile-h", 1, 2))
    document(g, 1, {"mobile-g": 1, "mobile-h": 1}, suspendus=["ia-g", "mobile-h"], preuves=preuves)
    principal(g, capsys, "serveur-g")
    c = corps_du_controleur(g)
    assert c["brules"] == {"mobile-g": 1, "serveur-g": 1} and c["suspendus"] == ["ia-g"] and [l.lire_objet(p["texte"], 4096)["machine"] for p in c["preuves"]] == ["mobile-g"]


def test_bloquer_une_machine_ne_reprend_que_sa_preuve(g, capsys):  # noqa: F811
    document(g, 1, {"mobile-g": 1, "ia-g": 1}, preuves=signees(g, ("mobile-g", 1, 2), ("ia-g", 1, 2)))
    principal(g, capsys, "mobile-g")
    assert [l.lire_objet(p["texte"], 4096)["machine"] for p in corps_du_controleur(g)["preuves"]] == ["mobile-g"]


def test_un_numero_plus_haut_du_controleur_ne_baisse_pas(g, capsys):  # noqa: F811
    publier(g, 1, {"mobile-g": 2})
    document(g, 1, {"mobile-g": 1})
    principal(g, capsys, "serveur-g")
    assert corps_du_controleur(g)["brules"]["mobile-g"] == 2


def test_revoquer_le_controleur_ne_conseille_pas_de_bloquer_le_groupe_principal(g, capsys):  # noqa: F811
    publier(g, 1, {}, suspendus=["ia-g"])
    dit = revoquer_le_controleur(g, capsys)
    assert "ia-g" in dit and not conseils(dit)


# --- verifier : rien d'inutile à reprendre

def test_verifier_ne_dit_rien_d_une_machine_rendue(g, capsys):  # noqa: F811
    lever(g, capsys)
    revoquer_le_chef(g, capsys)
    assert numero(g, "mobile-g", refuses=None) == 1
    assert not any("mobile-g" in x for x in verifier(g, capsys)[1])


def test_verifier_ne_dit_rien_d_une_machine_hors_du_groupe(g, capsys):  # noqa: F811
    document(g, 1, {"mobile-g": 1, "mobile-h": 1})
    revoquer_le_chef(g, capsys)
    dit = verifier(g, capsys)[1]
    assert any("mobile-g" in x for x in dit) and not any("mobile-h" in x for x in dit)


def test_verifier_ne_fait_pas_reprendre_ce_qui_suit_un_document_garde(g, capsys):  # noqa: F811
    """Garder la version 1, c'est dire que la 2 vient du voleur : son blocage ne se reprend pas."""
    document(g, 1, {"mobile-g": 1})
    garde = rv.empreinte_du_corps((g.z / "documents" / "identifiants-serveur-g-1.json").read_text())
    document(g, 2, {"mobile-g": 1, "ia-g": 1})
    revoquer_le_chef(g, capsys, "--garder", garde)
    assert numero(g, "mobile-g", refuses=None) is None and numero(g, "ia-g", refuses=None) == 1
    assert not any("ia-g" in x or "mobile-g" in x for x in verifier(g, capsys)[1])
