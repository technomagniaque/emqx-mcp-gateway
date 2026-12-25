"""Signes de vie dans le hub du contrôleur : le connecteur lui remet les documents signés de sa zone, le hub les juge et signe."""
import json
from dataclasses import replace
from datetime import timedelta

import pytest
from federation_outils import MAINTENANT
from test_alertes import adresse, avec_zone
from test_presence import O, P, Z, Zone

from mqtt_agent_bus.federation.adresses import lire_adresse
from mqtt_agent_bus.federation.remise import ecrire_inventaire, inventaire, lire_documents

VIDE = ecrire_inventaire({})


@pytest.fixture
def z():
    zone = Zone()
    zone.poster(zone.p.accueillir(f"connecteur-{Z}", zone.t))          # la passerelle a montré sa liste
    return zone


def principal(z):
    return f"agent-{lire_adresse(adresse(z), 'x').machine}"


def demander(z, cn, liste=VIDE):
    return [(sujet.removeprefix("federation/v1/"), json.loads(texte)) for sujet, texte in z.c.recevoir_de_la_zone(cn, liste, z.t)]


def recus(reponses):
    return {(d["genre"], d["texte"]) for _, r in reponses for d in r["documents"]}


def test_le_principal_recoit_les_documents_de_sa_zone_puis_seulement_ce_qui_manque(z):
    rep = demander(z, principal(z))
    assert {s for s, _ in rep} == {f"remise/{principal(z)}"} and rep[-1][1]["a_jour"] is True
    assert "succession" in {g for g, _ in recus(rep)}
    for _, r in rep:
        lire_documents({k: v for k, v in r.items() if k != "a_jour"})
    tout = ecrire_inventaire(inventaire(z.c._etat, z.t))
    assert demander(z, principal(z), tout) == [(f"remise/{principal(z)}", {"v": 1, "a_jour": True, "documents": []})]


def test_un_successeur_aussi_mais_personne_d_autre(z):
    z.eteintes.add(next(iter(z.presences)))
    z.avancer(timedelta(minutes=40))
    [relais] = z.c.vigueur.confiance.zone(Z).relais
    assert demander(z, f"agent-{relais.adresse.machine}")[0][0].startswith("remise/")
    for cn in ("agent-curieux", "telephone-mobile-1", "n'importe quoi"):
        [(sujet, r)] = demander(z, cn)
        assert sujet == f"refus/{cn}" and r["documents"]["code"] and r["documents"]["resultats"] == []


def test_un_principal_vole_ne_demande_plus_rien(z):
    cn = principal(z)
    z.c.vigueur = replace(z.c.vigueur, confiance=avec_zone(z.c.vigueur.confiance, Z, interims={O: None}))
    assert demander(z, cn)[0][0] == f"refus/{cn}"


def test_pas_a_jour_tant_qu_aucune_passerelle_n_a_parle(z):
    """Un principal revenu parlerait sinon sous un mandat déjà donné à un autre."""
    z.c.perdre(P)
    assert demander(z, principal(z))[-1][1]["a_jour"] is False
    z.poster(z.p.accueillir(f"connecteur-{Z}", z.t))
    assert demander(z, principal(z))[-1][1]["a_jour"] is True


def test_une_rafale_de_listes_est_limitee(z):
    codes = [demander(z, principal(z))[-1] for _ in range(400)]
    assert codes[-1][0].startswith("refus/") and codes[-1][1]["documents"]["code"] == "debit_depasse"
    z.t = MAINTENANT + timedelta(minutes=5)
    assert demander(z, principal(z))[-1][0].startswith("remise/")
