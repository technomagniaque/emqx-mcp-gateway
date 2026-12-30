"""Bloquer un sous-contrôleur ne rouvre rien : le contrôleur reprend dans son document ce que ce groupe avait bloqué, et le montre."""
from __future__ import annotations

from test_bloquer_groupe import document, fichiers, g, numero, principal, remplacer, refuse, signer  # noqa: F401
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401


def test_bloquer_le_sous_controleur_garde_ses_blocages(g, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    dit = principal(g, capsys, "serveur-g")
    assert "mobile-g" in dit
    assert numero(g, "mobile-g", refuses=None) is None
    (g.z / "documents" / "identifiants-serveur-g-1.json").rename(g.racine / "parti.json")
    assert numero(g, "mobile-g", refuses=None) is None        # par le document du contrôleur, pas par celui du voleur


def test_ce_qu_il_bloque_ensuite_compte_encore(g, capsys):  # noqa: F811
    """Il ne peut qu'arrêter des membres de son groupe, rien ouvrir."""
    principal(g, capsys, "serveur-g")
    document(g, 1, {"ia-g": 1})
    assert numero(g, "ia-g", refuses=None) is None


def test_le_blocage_d_un_autre_groupe_n_est_pas_repris(g, capsys):  # noqa: F811
    signer(g, capsys, "mobile-h", groupe=("--groupe", "serveur-h"), qui="h")
    assert "mobile-h" not in principal(g, capsys, "serveur-g")
    assert numero(g, "mobile-h", groupe="serveur-h", refuses=None) is None
