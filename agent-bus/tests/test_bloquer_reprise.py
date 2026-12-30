"""Bloquer un sous-contrôleur ne rouvre rien : le contrôleur reprend dans son document ce que ce groupe avait bloqué, et le montre."""
from __future__ import annotations

import pytest
from test_bloquer_groupe import G, document, fichiers, finir, g, numero, principal, remplacer, refuse, responsable, signer  # noqa: F401
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_remplacer import accorder
from test_revoquer import revoquer

from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation.rejeu import Rejeu
from mqtt_agent_bus.federation.reseau import maintenant_utc

PAR = pytest.mark.parametrize("par", ["certificat", "groupe"])


def ecarter(g, version=1):  # noqa: F811
    """Le document du groupe n'est plus là : seul compte ce que dit celui du contrôleur."""
    (g.z / "documents" / f"identifiants-serveur-g-{version}.json").rename(g.racine / f"parti-{version}.json")


def suspendue(g, machine):  # noqa: F811
    r = Rejeu([g.z], maintenant_utc())
    try:
        return r.etat.identifiants(r.confiance, maintenant_utc()).suspendu("zone-a", "organisation-a/serveur-g", machine)
    finally:
        r.fermer()


def remplacee(g, capsys, cle=0):  # noqa: F811
    """mobile-g, bloquée puis remplacée par mobile-g.r2, dans le document du groupe : versions 1 et 2."""
    signer(g, capsys, "mobile-g")
    assert remplacer(g, "mobile-g", *G, "--voir") == 0 and accorder(g, cle) == 0
    finir(g, capsys, *G)


def revoquer_le_chef(g, capsys, *plus, par="certificat", code=0):  # noqa: F811
    capsys.readouterr()
    assert revoquer(g, *([g.racine / "g" / "souscontroleur-serveur-g.crt"] if par == "certificat" else ["--groupe", "serveur-g"]), *plus) == code
    g.terminal = False
    return capsys.readouterr().out


def verifier(g, capsys):  # noqa: F811
    capsys.readouterr()
    code = admin("verifier", g.z)
    return code, capsys.readouterr().out.splitlines()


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


def test_la_remplacante_et_sa_preuve_sont_reprises(g, capsys):  # noqa: F811
    remplacee(g, capsys)
    assert "mobile-g" in principal(g, capsys, "serveur-g")
    ecarter(g, 1), ecarter(g, 2)
    assert numero(g, "mobile-g", refuses=None) == 2


def test_une_suspension_est_reprise_et_montree(g, capsys):  # noqa: F811
    document(g, 1, {}, suspendus=["ia-g"])
    assert suspendue(g, "ia-g")
    assert "ia-g" in principal(g, capsys, "serveur-g")
    ecarter(g)
    assert suspendue(g, "ia-g") and numero(g, "ia-g", refuses=None) == 1


def test_ce_qui_arrive_apres_se_reprend_par_la_meme_commande(g, capsys):  # noqa: F811
    principal(g, capsys, "serveur-g")
    document(g, 1, {"ia-g": 1})
    assert "ia-g" in principal(g, capsys, "serveur-g")
    ecarter(g)
    assert numero(g, "ia-g", refuses=None) is None
    refuse(g, capsys, "rien_a_changer", "serveur-g", "--voir")                # tout est repris : plus rien à signer


def test_bloquer_une_machine_reprend_la_preuve_de_sa_remplacante(g, capsys):  # noqa: F811
    """Le contrôleur répète le blocage du groupe ; la remplaçante honnête garde son numéro quand le document du groupe tombe."""
    remplacee(g, capsys)
    principal(g, capsys, "mobile-g")
    assert numero(g, "mobile-g", refuses=None) == 2
    revoquer_le_chef(g, capsys)
    assert numero(g, "mobile-g", refuses=None) == 2


def test_la_preuve_d_un_responsable_garde_sa_portee(g, capsys):  # noqa: F811
    responsable(g)
    remplacee(g, capsys, cle=1)
    principal(g, capsys, "serveur-g")
    ecarter(g, 1), ecarter(g, 2)
    assert numero(g, "mobile-g", refuses=None) == 2
    assert numero(g, "mobile-g", groupe="serveur-h", refuses=None) is None


@PAR
def test_revoquer_nomme_ce_qui_se_rouvrirait_avant_le_oui(g, capsys, par):  # noqa: F811
    signer(g, capsys, "mobile-g")
    signer(g, capsys, "mobile-h", groupe=("--groupe", "serveur-h"), qui="h")
    g.oui = "non"
    dit = revoquer_le_chef(g, capsys, par=par, code=78)
    assert "bloquer zone-a mobile-g --voir" in dit and "ia-g" not in dit and "mobile-h" not in dit
    assert numero(g, "mobile-g", refuses=None) is None                        # rien n'est signé
    g.oui = "oui"
    revoquer_le_chef(g, capsys, par=par)                                      # dit, jamais refusé : fermer n'attend pas


def test_revoquer_donne_le_nom_du_numero_bloque(g, capsys):  # noqa: F811
    """La remplaçante est bloquée à son tour : la commande dite est acceptée, et suffit."""
    remplacee(g, capsys)
    signer(g, capsys, "mobile-g.r2")
    g.oui = "non"
    assert "bloquer zone-a mobile-g.r2 --voir" in revoquer_le_chef(g, capsys, code=78)
    g.oui = "oui"
    principal(g, capsys, "mobile-g.r2")
    assert "bloquer zone-a mobile-g" not in revoquer_le_chef(g, capsys)
    assert numero(g, "mobile-g", refuses=None) is None


def test_revoquer_dit_aussi_les_suspensions_perdues(g, capsys):  # noqa: F811
    """Le contrôleur ne sait pas suspendre une machine qu'il n'a jamais suspendue : il bloque le sous-contrôleur, ce qui reprend tout."""
    document(g, 1, {}, suspendus=["ia-g"])
    g.oui = "non"
    dit = revoquer_le_chef(g, capsys, code=78)
    assert "ia-g" in dit and "bloquer zone-a serveur-g --voir" in dit
    g.oui = "oui"
    principal(g, capsys, "serveur-g")
    assert "ia-g" not in revoquer_le_chef(g, capsys)
    assert suspendue(g, "ia-g")


@PAR
def test_revoquer_ne_dit_rien_de_ce_qui_est_deja_repris(g, capsys, par):  # noqa: F811
    signer(g, capsys, "mobile-g")
    principal(g, capsys, "mobile-g")
    assert "bloquer zone-a mobile-g" not in revoquer_le_chef(g, capsys, par=par)
    assert numero(g, "mobile-g", refuses=None) is None


def test_revoquer_ne_dit_rien_d_un_document_garde(g, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    garde = rv.empreinte_du_corps((g.z / "documents" / "identifiants-serveur-g-1.json").read_text())
    assert "bloquer zone-a mobile-g" not in revoquer_le_chef(g, capsys, "--garder", garde)
    assert numero(g, "mobile-g", refuses=None) is None


def test_verifier_signale_une_machine_rouverte(g, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    code, lignes = verifier(g, capsys)
    assert code == 0 and not any("mobile-g" in x for x in lignes)             # le sous-contrôleur est en poste : rien à dire
    revoquer_le_chef(g, capsys)
    code, lignes = verifier(g, capsys)
    assert code == 3 and [x for x in lignes if x.startswith("À CORRIGER") and "bloquer zone-a mobile-g --voir" in x]
    principal(g, capsys, "mobile-g")
    code, lignes = verifier(g, capsys)
    assert code == 0 and not any("mobile-g" in x for x in lignes)


def test_verifier_previent_d_un_blocage_pas_encore_repris(g, capsys):  # noqa: F811
    principal(g, capsys, "serveur-g")
    document(g, 1, {"ia-g": 1})
    code, lignes = verifier(g, capsys)
    assert code == 1 and [x for x in lignes if x.startswith("À PRÉVOIR") and "ia-g" in x and "bloquer zone-a serveur-g --voir" in x]
    principal(g, capsys, "serveur-g")
    code, lignes = verifier(g, capsys)
    assert code == 0 and not any("ia-g" in x for x in lignes)
