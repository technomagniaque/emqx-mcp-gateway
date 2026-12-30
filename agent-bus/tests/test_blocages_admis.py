"""Une passerelle garde la trace des blocages qu'elle a admis. Seulement des blocages, et de la preuve qui désigne la remplaçante : jamais des suspensions."""
from __future__ import annotations

import pytest
from test_bloquer_groupe import G, document, finir, g, principal, remplacer, signer  # noqa: F401
from test_bloquer_reprise import PAR, remplacee, revoquer_le_chef
from test_demandes import lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_remplacer import accorder
from test_voler import identite

from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.rejeu import DE_CONFIANCE, RECEVOIR
from mqtt_agent_bus.federation.reseau import maintenant_utc


class Passerelle:
    """La même, du début à la fin : son fichier d'état reste. ``lire`` lui donne ce qu'elle n'a pas encore reçu."""

    def __init__(self, g):  # noqa: F811
        self.g, self.chemin, self.vus = g, g.racine / "etat.sqlite", set()
        self.locale, self.etat = Confiance.charger(g.z / "confiance.json"), Etat(self.chemin)

    def lire(self):
        neufs = [p for p in (self.g.z / "documents").glob("*.json") if p.name not in self.vus and p.name.partition("-")[0] in RECEVOIR]
        rang = ["reglages", "attributions", "identifiants"]                   # le reste ensuite, listes de révocation comprises
        for p in sorted(neufs, key=lambda p: (rang.index(x) if (x := p.name.partition("-")[0]) in rang else 9, p.name)):
            genre, quand = p.name.partition("-")[0], maintenant_utc()
            RECEVOIR[genre](self.etat, p.read_text(), self.locale if genre in DE_CONFIANCE else self.etat.confiance(self.locale, quand), quand)
            self.vus.add(p.name)
        return self

    def redemarrer(self):
        self.etat.fermer()
        self.etat = Etat(self.chemin)

    def juge(self):
        return self.etat.identifiants(self.etat.confiance(self.locale, maintenant_utc()), maintenant_utc())

    def numero(self, machine, groupe="serveur-g"):
        return self.juge().numero("zone-a", f"organisation-a/{groupe}", machine)


@pytest.fixture
def p(g):  # noqa: F811
    passerelle = Passerelle(g)
    yield passerelle
    passerelle.etat.fermer()


@PAR
def test_un_blocage_admis_compte_encore_sans_son_signataire(g, p, capsys, par):  # noqa: F811
    signer(g, capsys, "mobile-g")
    assert p.lire().numero("mobile-g") is None
    revoquer_le_chef(g, capsys, par=par)
    assert p.lire().numero("mobile-g") is None and p.numero("ia-g") == 1
    p.redemarrer()
    assert p.numero("mobile-g") is None


def test_un_nouveau_certificat_du_meme_nom_n_efface_pas_la_trace(g, p, capsys):  # noqa: F811
    """Son document remplace l'ancien, et ne redit pas ce blocage."""
    signer(g, capsys, "mobile-g")
    p.lire()
    revoquer_le_chef(g, capsys)
    p.lire()
    identite(g, "souscontroleur", "serveur-g", "g3")
    document(g, 2, {"ia-g": 1}, chef="g", identite="g3")
    assert p.lire().numero("ia-g") is None and p.numero("mobile-g") is None


@PAR
def test_la_remplacante_deja_admise_n_est_pas_coupee(g, p, capsys, par):  # noqa: F811
    remplacee(g, capsys)
    assert p.lire().numero("mobile-g") == 2
    revoquer_le_chef(g, capsys, par=par)
    assert p.lire().numero("mobile-g") == 2
    p.redemarrer()
    assert p.numero("mobile-g") == 2


def test_une_machine_rendue_par_une_levee_n_est_pas_coupee(g, p, capsys):  # noqa: F811
    signer(g, capsys, "mobile-g")
    assert remplacer(g, "mobile-g", *G, "--lever", "--voir") == 0 and accorder(g) == 0
    finir(g, capsys, *G)
    assert p.lire().numero("mobile-g") == 1
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") == 1


def test_une_suspension_ne_laisse_pas_de_trace(g, p, capsys):  # noqa: F811
    document(g, 1, {"mobile-g": 1}, suspendus=["ia-g"])
    assert p.lire().juge().suspendu("zone-a", "organisation-a/serveur-g", "ia-g")
    revoquer_le_chef(g, capsys)
    assert not p.lire().juge().suspendu("zone-a", "organisation-a/serveur-g", "ia-g") and p.numero("mobile-g") is None


def test_la_trace_ne_sort_pas_du_groupe(g, p, capsys):  # noqa: F811
    """Un sous-contrôleur ne bloque que dans son groupe : sa trace non plus ne vaut pas ailleurs."""
    document(g, 1, {"mobile-h": 1})
    avant = p.lire().numero("mobile-h", "serveur-h")
    revoquer_le_chef(g, capsys)
    assert avant == 1 and p.lire().numero("mobile-h", "serveur-h") == 1


def test_le_controleur_rend_une_machine_avec_un_administrateur(g, p, capsys):  # noqa: F811
    """Bloquée à tort avant la révocation : le contrôleur reprend le blocage, puis le lève."""
    signer(g, capsys, "mobile-g")
    p.lire()
    revoquer_le_chef(g, capsys)
    assert p.lire().numero("mobile-g") is None
    principal(g, capsys, "mobile-g")
    assert remplacer(g, "mobile-g", "--lever", "--voir") == 0 and accorder(g) == 0
    finir(g, capsys, qui="c")
    assert p.lire().numero("mobile-g") == 1


def test_un_document_jamais_admis_ne_laisse_rien(g, p, capsys):  # noqa: F811
    """Reçu après la révocation de son signataire : refusé, donc sans trace."""
    p.lire()
    revoquer_le_chef(g, capsys)
    p.lire()
    document(g, 1, {"mobile-g": 1})
    with pytest.raises(Exception, match="révoqué"):
        p.lire()
    assert p.numero("mobile-g") == 1


def garder(g, capsys, p, a_part):  # noqa: F811
    """Version 1 honnête, version 2 qui bloque une machine de plus ; le secours révoque le signataire et garde la 1. ``a_part`` : la 2 n'est plus dans son dossier."""
    document(g, 1, {"mobile-g": 1})
    p.lire()
    document(g, 2, {"mobile-g": 1, "ia-g": 1})
    assert p.lire().numero("ia-g") is None
    honnete, suivante = (g.z / "documents" / f"identifiants-serveur-g-{n}.json" for n in (1, 2))
    if a_part:
        suivante.rename(g.racine / "suivante.json")
    dit = revoquer_le_chef(g, capsys, "--garder", rv.empreinte_du_corps(honnete.read_text()))
    p.vus.discard(honnete.name)                                               # déposée de nouveau, après la liste
    return dit


def test_un_document_garde_n_efface_que_les_traces_posterieures(g, p, capsys):  # noqa: F811
    garder(g, capsys, p, a_part=True)
    (g.z / "documents" / "identifiants-serveur-g-1.json").rename(g.racine / "gardee.json")
    assert p.lire().numero("mobile-g") is None                                # la liste seule : la version gardée n'est pas encore revenue
    (g.racine / "gardee.json").rename(g.z / "documents" / "identifiants-serveur-g-1.json")
    assert p.lire().numero("mobile-g") is None and p.numero("ia-g") == 1
    p.redemarrer()
    assert p.numero("mobile-g") is None and p.numero("ia-g") == 1


def test_garder_une_version_anterieure_nomme_ce_qui_se_rouvrirait(g, p, capsys):  # noqa: F811
    """La dernière version est dans le dossier : l'outil accepte quand même de garder la précédente, et dit ce que cela rouvre."""
    dit = garder(g, capsys, p, a_part=False)
    assert "bloquer zone-a ia-g --voir" in dit and "bloquer zone-a mobile-g" not in dit
