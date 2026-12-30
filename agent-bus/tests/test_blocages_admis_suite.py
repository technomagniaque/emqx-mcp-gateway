"""Suite de ``test_blocages_admis`` : le temps qui passe, les bases d'avant, une écriture coupée, la taille. Une trace ferme ; elle n'ouvre jamais rien."""
from __future__ import annotations

import shutil
import sqlite3
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from test_blocages_admis import Passerelle, p  # noqa: F401
from test_bloquer_groupe import G, bloquer, document, finir, g, numero, principal, remplacer, signer  # noqa: F401
from test_bloquer_reprise import PAR, remplacee, revoquer_le_chef
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_remplacer import accorder
from test_revoquer import revoquer
from test_voler import identite

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.identifiants import octets_autorisation
from mqtt_agent_bus.federation.preuves import preuve
from mqtt_agent_bus.federation.reseau import maintenant_utc

LIEU = ("zone-a", "organisation-a/serveur-g")


def plus_tard(p, jours):  # noqa: F811
    quand = maintenant_utc() + timedelta(days=jours)
    return p.etat.identifiants(p.etat.confiance(p.locale, quand), quand)


def lever(g, capsys):  # noqa: F811
    """mobile-g : bloquée par son groupe, puis rendue par un administrateur."""
    signer(g, capsys, "mobile-g")
    assert remplacer(g, "mobile-g", *G, "--lever", "--voir") == 0 and accorder(g) == 0
    finir(g, capsys, *G)


def fausse(machine, brule):
    """Preuve bien formée, signée par une clé que personne n'a nommée."""
    cle = ec.generate_private_key(ec.SECP256R1())
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "machine": machine, "brule": brule, "valable": brule + 1})
    return preuve(texte, cle.public_key(), cle.sign(octets_autorisation(texte), ec.ECDSA(hashes.SHA256())))


def lignes(p):  # noqa: F811
    return sum(p.etat._base.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("blocages_admis", "blocages_preuves"))


# --- le temps, les révocations --------------------------------------------------------------------
@PAR
def test_le_certificat_revoque_qui_expire_ensuite_ne_rouvre_rien(g, p, capsys, par):  # noqa: F811
    signer(g, capsys, "mobile-g")
    p.lire()
    revoquer_le_chef(g, capsys, par=par)
    assert p.lire().numero("mobile-g") is None
    assert plus_tard(p, 800).numero(*LIEU, "mobile-g") is None


def test_revoquer_le_certificat_puis_le_groupe(g, p, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    p.lire()
    for par in ("certificat", "groupe"):
        revoquer_le_chef(g, capsys, par=par)
        assert p.lire().numero("mobile-g") is None


def test_le_signataire_remplace_puis_revoque(g, p, capsys):  # noqa: F811
    """serveur-g.r2 prend la suite, sous un autre nom ; le groupe entier est révoqué ensuite."""
    signer(g, capsys, "mobile-g")
    p.lire()
    principal(g, capsys, "serveur-g")
    assert remplacer(g, "serveur-g", "--voir") == 0 and accorder(g) == 0
    finir(g, capsys, qui="c")
    assert p.lire().numero("mobile-g") is None
    identite(g, "souscontroleur", "serveur-g.r2", "g2")
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") is None
    revoquer_le_chef(g, capsys, par="groupe")
    assert p.lire().numero("mobile-g") is None


def test_un_certificat_renouvele_puis_vole(g, p, capsys):  # noqa: F811
    """Version 1 par l'ancien certificat, version 2, fausse, par le nouveau : garder la 1 fait tomber ce que seule la 2 disait."""
    document(g, 1, {"mobile-g": 1})
    p.lire()
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 2, {"mobile-g": 1, "ia-g": 1}, identite="g3")
    assert p.lire().numero("ia-g") is None
    premiere = g.z / "documents" / "identifiants-serveur-g-1.json"
    assert revoquer(g, g.racine / "g3" / "souscontroleur-serveur-g.crt", "--garder", rv.empreinte_du_corps(premiere.read_text())) == 0
    p.vus.discard(premiere.name)
    assert p.lire().numero("mobile-g") is None and p.numero("ia-g") == 1


# --- une trace n'ouvre rien -----------------------------------------------------------------------
@PAR
def test_une_levee_gardee_ne_defait_pas_le_blocage_du_controleur(g, p, capsys, par):  # noqa: F811
    """Volée pour de bon après la révocation : une passerelle ancienne la refuse comme une neuve."""
    lever(g, capsys)
    assert p.lire().numero("mobile-g") == 1
    revoquer_le_chef(g, capsys, par=par)
    assert p.lire().numero("mobile-g") == 1
    principal(g, capsys, "mobile-g")
    assert numero(g, "mobile-g", refuses=None) is None
    assert p.lire().numero("mobile-g") is None


def test_une_levee_gardee_ne_defait_pas_le_blocage_du_nouveau_chef(g, p, capsys):  # noqa: F811
    lever(g, capsys)
    p.lire()
    revoquer_le_chef(g, capsys)
    p.lire()
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 3, {"mobile-g": 1}, identite="g3")
    assert numero(g, "mobile-g", refuses=None) is None
    assert p.lire().numero("mobile-g") is None


def test_la_remplacante_volee_a_son_tour_se_bloque(g, p, capsys):  # noqa: F811
    """Après la révocation, l'outil ne connaît plus que « mobile-g » : l'administrateur qui la bloque ne laisse aucun numéro ouvert."""
    remplacee(g, capsys)
    assert p.lire().numero("mobile-g") == 2
    revoquer_le_chef(g, capsys)
    p.lire()
    principal(g, capsys, "mobile-g")
    bloquer(g, "mobile-g.r2", "--voir")
    dit = capsys.readouterr().out
    if "--confirmer " in dit:
        assert bloquer(g, "--confirmer", dit.rsplit("--confirmer ", 1)[1].split()[0], "--identite", g.racine / "c") == 0
    assert p.lire().numero("mobile-g") is None


def test_un_blocage_apres_une_levee_reste_apres_la_revocation(g, p, capsys):  # noqa: F811
    lever(g, capsys)
    p.lire()
    signer(g, capsys, "mobile-g")
    assert p.lire().numero("mobile-g") is None
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") is None


def test_une_preuve_que_personne_n_a_signee_n_ouvre_rien(g, p, capsys):  # noqa: F811
    document(g, 1, {"mobile-g": 1}, preuves=[fausse("mobile-g", 1)])
    assert p.lire().numero("mobile-g") is None
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") is None


def test_une_preuve_sans_valeur_ne_prend_pas_la_place_de_la_vraie(g, p, capsys):  # noqa: F811
    """Même texte, donc même empreinte, sous deux clés : seule celle de l'administrateur compte."""
    remplacee(g, capsys)
    seconde = g.z / "documents" / "identifiants-serveur-g-2.json"
    vraies = l.lire_objet(l.lire_objet(seconde.read_text(), 2**20)["corps"], 2**20)["preuves"]
    for n in (1, 2):
        (g.z / "documents" / f"identifiants-serveur-g-{n}.json").unlink()
    document(g, 1, {"mobile-g": 1}, preuves=[fausse("mobile-g", 1)])
    p.lire()
    document(g, 2, {"mobile-g": 1}, preuves=vraies)
    assert p.lire().numero("mobile-g") == 2
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") == 2


# --- la base --------------------------------------------------------------------------------------
@PAR
def test_une_base_d_avant_garde_ce_qu_elle_avait_admis(g, p, capsys, par):  # noqa: F811
    """Le document était déjà là quand le code qui garde les traces est arrivé."""
    signer(g, capsys, "mobile-g")
    p.lire()
    p.etat.fermer()
    with sqlite3.connect(p.chemin) as b:
        b.execute("DROP TABLE blocages_admis")
        b.execute("DROP TABLE blocages_preuves")
    b.close()
    p.etat = Etat(p.chemin)
    assert p.numero("mobile-g") is None
    revoquer_le_chef(g, capsys, par=par)
    assert p.lire().numero("mobile-g") is None


def test_une_base_restauree_relit_le_document_avant_la_revocation(g, p, capsys):  # noqa: F811
    p.lire()
    p.etat.fermer()
    shutil.copy(p.chemin, g.racine / "copie.sqlite")
    p.etat, avant = Etat(p.chemin), set(p.vus)
    signer(g, capsys, "mobile-g")
    p.lire()
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") is None
    p.etat.fermer()
    shutil.copy(g.racine / "copie.sqlite", p.chemin)
    p.etat, p.vus = Etat(p.chemin), avant
    assert p.lire().numero("mobile-g") is None


def test_une_ecriture_coupee_ne_laisse_ni_document_ni_trace(g, p, capsys, monkeypatch):  # noqa: F811
    p.lire()
    signer(g, capsys, "mobile-g")
    vrai = Etat._noter_blocages_admis

    def coupe(self, *a):
        vrai(self, *a)
        raise OSError("coupure")
    monkeypatch.setattr(Etat, "_noter_blocages_admis", coupe)
    with pytest.raises(OSError, match="coupure"):
        p.lire()
    p.redemarrer()
    assert p.numero("mobile-g") == 1 and lignes(p) == 0
    monkeypatch.undo()
    assert p.lire().numero("mobile-g") is None and lignes(p) == 1


# --- la taille ------------------------------------------------------------------------------------
def test_monter_les_numeros_ne_remplit_pas_la_base(g, p):  # noqa: F811
    """La machine est déjà arrêtée, sans remplaçante admise : un numéro de plus n'apprend rien."""
    tailles = []
    for v in range(1, 13):
        document(g, v, {"mobile-g": v, "ia-g": v})
        p.lire()
        tailles.append(lignes(p))
    assert tailles[-1] == tailles[3] and p.numero("mobile-g") is None


def test_des_preuves_sans_valeur_ne_remplissent_pas_la_base(g, p):  # noqa: F811
    tailles = []
    for v in range(1, 13):
        document(g, v, {"mobile-g": 1}, preuves=[fausse("mobile-g", 10 * v + n) for n in range(5)])
        p.lire()
        tailles.append(lignes(p))
    assert tailles[-1] == tailles[3] and p.numero("mobile-g") is None
