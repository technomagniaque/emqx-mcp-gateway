"""Suite de ``test_bloquer_reprise`` : ce que les outils montrent et conseillent avant l'accord est exact, et complet."""
from __future__ import annotations

from test_blocages_admis_suite import fausse
from test_bloquer import publier
from test_bloquer_groupe import G, bloquer, document, fichiers, g, numero, principal, remplacer, signer  # noqa: F401
from test_bloquer_reprise import PAR, ecarter, remplacee, revoquer_le_chef, suspendue, verifier
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_revoquer import crt, revoquer
from test_voler import identite

from mqtt_agent_bus.federation import lecture as l


def corps_du_controleur(g):  # noqa: F811
    dernier = max((g.z / "documents").glob("identifiants-[0-9]*.json"), key=lambda p: int(p.stem.rpartition("-")[2]))
    return l.lire_objet(l.lire_objet(dernier.read_text(), 2**20)["corps"], 2**20)


def revoquer_le_controleur(g, capsys):  # noqa: F811
    capsys.readouterr()
    assert revoquer(g, crt(g, "c")) == 0
    return capsys.readouterr().out


# --- bloquer --------------------------------------------------------------------------------------
def test_une_preuve_sans_valeur_n_est_ni_montree_ni_reprise(g, capsys):  # noqa: F811
    """Aucun administrateur ne l'a signée : l'écrire « remplacée » tromperait, et le document du contrôleur la garderait toujours."""
    document(g, 1, {"mobile-g": 1}, preuves=[fausse("mobile-g", 1)])
    dit = principal(g, capsys, "serveur-g")
    assert "mobile-g" in dit and "mobile-g.r2)" not in dit
    assert corps_du_controleur(g)["preuves"] == []


def test_un_document_de_groupe_tres_gros_n_empeche_pas_d_arreter_son_chef(g, capsys):  # noqa: F811
    preuves = [fausse("mobile-g", n) for n in range(1, 2100)]
    publier(g, 1, {f"machine-{n}": 1 for n in range(9000)})
    document(g, 1, {"mobile-g": 1}, preuves=preuves)
    assert numero(g, "mobile-g", refuses=None) is None                       # la passerelle l'admet
    principal(g, capsys, "serveur-g")
    assert numero(g, "serveur-g", "principal", refuses=None) is None


# --- revoquer -------------------------------------------------------------------------------------
def test_une_suspension_du_controleur_ne_fait_pas_bloquer_le_chef_du_groupe(g, capsys):  # noqa: F811
    """C'est le contrôleur qui l'avait suspendue : bloquer serveur-g, honnête, ne la reprendrait pas."""
    publier(g, 1, {}, suspendus=["ia-g"])
    assert suspendue(g, "ia-g")
    dit = revoquer_le_controleur(g, capsys)
    assert "ia-g" in dit and "bloquer zone-a serveur-g" not in dit


def test_revoquer_le_controleur_ne_conseille_pas_de_signer_avant_avec_lui(g, capsys):  # noqa: F811
    """Ce qu'il signerait avant tomberait avec lui."""
    principal(g, capsys, "mobile-g")
    dit = revoquer_le_controleur(g, capsys)
    assert "mobile-g" in dit and "Avant de révoquer, les bloquer au poste du contrôleur" not in dit


@PAR
def test_la_remplacante_qui_serait_coupee_est_nommee(g, capsys, par):  # noqa: F811
    """Le contrôleur redit le blocage sans la preuve : sans le document du groupe, mobile-g.r2, honnête, s'arrête."""
    remplacee(g, capsys)
    publier(g, 1, {"mobile-g": 1})
    assert numero(g, "mobile-g", refuses=None) == 2
    dit = revoquer_le_chef(g, capsys, par=par)
    assert numero(g, "mobile-g", refuses=None) is None
    assert "bloquer zone-a mobile-g --voir" in dit


# --- verifier -------------------------------------------------------------------------------------
def test_le_document_du_nouveau_chef_ne_cache_pas_une_machine_rouverte(g, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    revoquer_le_chef(g, capsys)
    assert any("mobile-g" in x and "À CORRIGER" in x for x in verifier(g, capsys)[1])
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 2, {"ia-g": 1}, identite="g3")
    assert numero(g, "mobile-g", refuses=None) == 1
    assert any("mobile-g" in x and "À CORRIGER" in x for x in verifier(g, capsys)[1])


def test_plus_rien_a_dire_une_fois_repris(g, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    revoquer_le_chef(g, capsys)
    principal(g, capsys, "mobile-g")
    assert not any("mobile-g" in x for x in verifier(g, capsys)[1])
