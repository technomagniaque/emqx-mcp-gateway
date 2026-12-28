"""``montrer`` : ce qu'un dossier dit, sans rien changer et sans jamais s'arrêter sur un mauvais document."""
from __future__ import annotations

import hashlib
from datetime import timedelta

import pytest
from test_bloquer import publier
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import PREMIER, regler, zone  # noqa: F401
from test_droits_admin import accorder, accords, droits, regle, signer, z  # noqa: F401
from test_retraits import interim, marque, rendre  # noqa: F401
from test_voler import v  # noqa: F401

from mqtt_agent_bus.federation import documents as do
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import montrer as mo
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import signer_revocations


def voir(x, capsys, *mots, code=0):
    capsys.readouterr()
    assert admin("montrer", x.z, *mots) == code
    dit = capsys.readouterr().out
    return dit


def photo(d):
    return {p: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in d.rglob("*") if p.is_file()}


def test_une_zone_neuve(zone, capsys):  # noqa: F811
    dit = voir(zone, capsys)
    assert dit.splitlines()[0] == dit.splitlines()[-1] == mo.LIMITE and "Aucun document ici pour : zone-a" in dit
    dit = voir(zone, capsys, "--zone", "zone-a")
    assert "le contrôleur principal" in dit and "aucun réglage en vigueur" in dit and "rien ne passe vers une autre zone" in dit
    assert admin("montrer", zone.z, "--zone", "zone-inconnue") != 0


def test_sans_terminal_sans_cle_et_sans_rien_changer(v, capsys):  # noqa: F811
    v.terminal = False
    avant = photo(v.racine)
    dit = voir(v, capsys)
    assert photo(v.racine) == avant
    assert "le contrôleur principal" in dit and "primaire : serveur-g" in dit and "secondaire : serveur-h" in dit
    assert "admin-1 : toute la zone" in dit and "NE COMPTE PAS" not in dit and "(seuil : 1)" in dit and "ATTENTION, moins sûr" not in dit


def test_droits(z, capsys):  # noqa: F811
    signer(z, capsys, sortie=[regle()])
    dit = voir(z, capsys)
    assert "avec zone-b, version 1 : rien n’est permis" in dit and "SANS ACCORD VALABLE, donc fermé : agent-serveur-a" in dit and "s'arrête le 2" in dit
    droits(z, "--voir", sortie=[regle()])
    assert accorder(z) == 0
    signer(z, capsys, sortie=[regle()], accords=accords(z))
    dit = voir(z, capsys, "--zone", "zone-a")
    assert "avec zone-b, version 2 : 1 règle(s)" in dit and "SANS ACCORD" not in dit and "version 1 :" not in dit


def test_bloques_leves_suspendus(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 2, "agent-n": 1}, suspendus=["mobile-s"])
    dit = voir(z, capsys)
    assert "mobile-m et ses remplaçants jusqu’à mobile-m.r2 : bloqué pour toujours" in dit and "agent-n : bloqué pour toujours" in dit and "mobile-s : suspendu" in dit


def test_principal_vole_puis_rendu(interim, capsys):  # noqa: F811
    v = interim  # noqa: F811
    dit = voir(v, capsys)
    assert "serveur-g (claude@serveur-g), pouvoirs complets, à la place du contrôleur principal déclaré volé" in dit and "certificat déclaré volé : controleur-zone-a" in dit
    assert "souscontroleur-serveur-g de organisation-a : certificat inconnu ici" in dit and "mobile-m : bloqué pour toujours" in dit
    rendre(v)
    dit = voir(v, capsys)
    assert "le rôle lui a été rendu après un vol" in dit and "à la place du" not in dit and "mobile-m : bloqué pour toujours" in dit


@pytest.mark.parametrize("nom,texte,mot", [("droits-zone-b-7.json", "{", "ILLISIBLE"), ("identifiants-9.json", '{"corps":"{\\"emis\\":\\"2026-12-01T00:00:00Z\\"}","signatures":[]}', "REFUSÉ")])
def test_un_mauvais_document_se_dit_sans_arreter(v, capsys, nom, texte, mot):  # noqa: F811
    p = v.z / "documents" / nom
    p.write_text(texte)
    p.chmod(0o600)
    dit = voir(v, capsys, code=1)
    assert f"{nom} : {mot}" in dit and "primaire : serveur-g" in dit


def test_un_signataire_revoque_depuis(z, capsys):  # noqa: F811
    """Admis à sa date, le document ne compte plus : les deux se disent."""
    publier(z, 1, {"mobile-m": 1})
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc() + timedelta(seconds=1)), "pour_zone": None,
                           "revoques": [marque(z, "c")], "groupes": [], "documents_gardes": []})
    z.terminal = True
    (z.z / "documents" / "revocations-s1-1.json").write_text(signer_revocations(texte, do._signataire(z.racine / "s1")))
    dit = voir(z, capsys, code=1)
    assert "identifiants-1.json : NE COMPTE PLUS, certificat_revoque" in dit and "mobile-m" not in dit
    assert "controleur-zone-a" in dit.partition("LISTES DE RÉVOCATION")[2].partition("CONFIGURATIONS")[0]


def test_ce_qui_expire(v, capsys):  # noqa: F811
    assert "EXPIRENT D'ICI 60 JOURS\n  aucun" in voir(v, capsys)
    texte, code = mo.lignes([v.z], maintenant_utc() + timedelta(days=700))
    dit = "\n".join(texte)
    assert "a signé" in dit.partition("EXPIRENT")[2] and "PASSÉ" not in dit and code == 0
