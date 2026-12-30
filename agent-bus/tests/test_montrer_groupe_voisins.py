"""``montrer --groupe`` : ce qui vient d'une autre zone, d'une autre organisation ou d'un groupe révoqué ne se mêle pas aux droits du groupe."""
from __future__ import annotations

import json
from dataclasses import replace

from federation_outils import Autorite
from test_bloquer_groupe import g  # noqa: F401
from test_demandes import admin, lieu, modele  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_montrer_groupe import O, droits, etat, regle, s, voir  # noqa: F401
from test_revoquer import revoquer

from mqtt_agent_bus.federation.attributions import Attributions
from mqtt_agent_bus.federation.etat import Etat


def test_les_droits_d_une_autre_zone_ne_sont_pas_ceux_du_groupe(s, capsys, monkeypatch):  # noqa: F811
    """Un dossier garde aussi ce qu'une autre zone a signé pour elle-même."""
    droits(s, regle())
    avant, lire, textes = etat(s, capsys)["droits"], Etat.droits, Etat.documents
    assert avant
    monkeypatch.setattr(Etat, "droits", lambda self, *a: [x for d in lire(self, *a) for x in (d, replace(d, zone="zone-b"))])
    monkeypatch.setattr(Etat, "documents", lambda self, genre: textes(self, genre.replace("droits/zone-b/", "droits/zone-a/")))
    assert etat(s, capsys)["droits"] == avant


def test_groupe_revoque_ses_regles_ne_sont_plus_dites(s, capsys):  # noqa: F811
    droits(s, regle(destinataires=["@mon-groupe"]))
    assert etat(s, capsys)["droits"]
    s.terminal = True
    assert revoquer(s, "--groupe", "serveur-g") == 0
    s.terminal = False
    assert etat(s, capsys)["droits"] == []


def test_deux_organisations_pour_un_meme_nom_de_groupe(s, capsys, monkeypatch):  # noqa: F811
    """Choisir à la place de la personne montrerait les droits d'un autre."""
    lire, vus = Etat.attributions, []
    monkeypatch.setattr(Etat, "attributions", lambda self, *a: (vus.append(lire(self, *a)), vus[-1])[1])
    etat(s, capsys)
    seule = vus[-1].documents["zone-a", f"{O}/serveur-g"]
    deux = Attributions()
    deux.documents = {("zone-a", f"{o}/serveur-g"): seule for o in (O, "organisation-b")}
    monkeypatch.setattr(Etat, "attributions", lambda self, *a: deux)
    chemin = s.z / "confiance.json"
    c = json.loads(chemin.read_text())
    c["organisations"]["organisation-b"] = {"ac_pem": Autorite("racine b").pem, "ac_appareils_pem": "", "revoquee": False}
    c["zones"]["zone-a"]["organisations"].append("organisation-b")
    c["zones"]["zone-a"]["controleurs"]["organisation-b"] = "claude@serveur-b"
    chemin.write_text(json.dumps(c))
    capsys.readouterr()
    assert admin("montrer", s.z, "--zone", "zone-a", "--groupe", "serveur-g") != 0
    assert "plusieurs organisations" in "".join(capsys.readouterr())
