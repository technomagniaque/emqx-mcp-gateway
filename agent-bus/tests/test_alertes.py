"""Alertes du connecteur : un message signé pour les contrôleurs de la zone, gardé en base et représenté jusqu'à ce qu'un agent l'ait lu."""
import json
from copy import copy
from dataclasses import replace
from datetime import timedelta

import pytest
from federation_outils import MAINTENANT
from test_presence import MAITRE, O, P, Z, Zone
from test_relais import A
from test_reseau import Hub, Reseau, attendre

from mqtt_agent_bus.federation import connecteur as co
from mqtt_agent_bus.federation import etat as et
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import reseau
from mqtt_agent_bus.federation.adresses import lire_adresse
from mqtt_agent_bus.federation.connecteur import Alerte, Connecteur

CONFIG = Alerte("configuration_a_relire", Z, O, co.CONTROLEURS, document=f"configurations/{P}")


def avec_zone(conf, nom, **change):
    copie = copy(conf)
    copie.zones = {**conf.zones, nom: replace(conf.zones[nom], **change)}
    return copie


def file(c, t=MAINTENANT):
    return [(s.sujet, json.loads(s.texte), s.cle) for s in c._etat.a_envoyer(t, 1000)]


def donner(c, *alertes, t=MAINTENANT):
    c._alertes += alertes
    c.garder_alertes(t)


@pytest.fixture
def z():
    return Zone()


def adresse(z):
    return str(z.m.locale.zone(Z).controleurs[O])


def test_un_message_pour_le_controleur_garde_jusqu_a_la_lecture(z):
    donner(z.c, CONFIG)
    [(sujet, m, cle)] = file(z.c)
    machine = lire_adresse(adresse(z), "x").machine
    assert sujet == f"zone/{machine}" and m["vers"] == adresse(z) and "configurations/" in m["texte"]
    assert m["federation"] == {"alerte": {"code": "configuration_a_relire", "zone": Z, "organisation": O, "remplacant": None, "motif": None,
                                          "document": CONFIG.document, "emis": l.ecrire_date(MAINTENANT)}}
    pris = json.dumps({"v": 1, "pris": [cle]})
    assert z.c.confirmer("agent-une-autre-machine", pris) and len(file(z.c)) == 1             # seul le hub de cette machine la fait oublier
    assert z.c.confirmer(f"agent-{machine}", pris) and file(z.c) == []


def test_elle_survit_a_l_arret(z, tmp_path):
    c = Connecteur(z.c._signataire, O, et.Etat(tmp_path / "x.db"), z.m.locale, [P], MAINTENANT)
    donner(c, CONFIG)
    c._etat.fermer()
    neuf = Connecteur(z.c._signataire, O, et.Etat(tmp_path / "x.db"), z.m.locale, [P], MAINTENANT)
    assert len(file(neuf, MAINTENANT + timedelta(days=6))) == 1


def test_un_relais_se_dit_au_principal_et_a_son_remplacant(z):
    z.eteintes.add(MAITRE)
    garder, z.c.prendre_alertes = z.c.prendre_alertes, lambda: []
    z.avancer(timedelta(minutes=40))
    z.c.prendre_alertes = garder
    z.c.garder_alertes(z.t)
    [relais] = z.c.vigueur.confiance.zone(Z).relais
    lus = file(z.c, z.t)
    assert {m["vers"] for _, m, _ in lus} == {adresse(z), str(relais.adresse)}
    assert {m["federation"]["alerte"]["code"] for _, m, _ in lus} == {"relais_debut"} and all(str(relais.adresse) in m["texte"] for _, m, _ in lus)


def test_un_principal_vole_ne_recoit_rien(z):
    conf = z.c.vigueur.confiance
    z.c.vigueur = replace(z.c.vigueur, confiance=avec_zone(conf, Z, interims={O: lire_adresse("claude@remplacant/principal", "x")}))
    donner(z.c, CONFIG)
    assert [m["vers"] for _, m, _ in file(z.c)] == ["claude@remplacant/principal"]
    z.c.vigueur = replace(z.c.vigueur, confiance=avec_zone(conf, Z, interims={O: None}))
    donner(z.c, replace(CONFIG, document="configurations/autre"))
    assert len(file(z.c)) == 1 and len(z.c._a_garder) == 0


def test_la_configuration_ne_regarde_que_l_organisation_concernee(z):
    conf = z.c.vigueur.confiance
    deux = {**conf.zone(Z).controleurs, "autre": lire_adresse("claude@ailleurs/principal", "x")}
    z.c.vigueur = replace(z.c.vigueur, confiance=avec_zone(conf, Z, organisations=(O, "autre"), controleurs=deux))
    donner(z.c, CONFIG)
    assert [m["vers"] for _, m, _ in file(z.c)] == [adresse(z)]
    donner(z.c, Alerte("relais_fin", Z, O, co.CONTROLEURS, remplacant="claude@x/principal"))
    assert len(file(z.c)) == 3                                         # un relais regarde tous ceux qui gèrent la zone


def test_la_meme_alerte_en_attente_ne_se_repete_pas_mais_un_retour_se_dit(z):
    debut = Alerte("relais_debut", Z, O, co.CONTROLEURS, remplacant="claude@x/principal", motif="panne")
    fin = replace(debut, code="relais_fin")
    for n, a in enumerate((CONFIG, CONFIG, debut, CONFIG, debut, fin, debut)):
        donner(z.c, a, t=MAINTENANT + timedelta(seconds=n))
    assert [m["federation"]["alerte"]["code"] for _, m, _ in file(z.c)] == ["configuration_a_relire", "relais_debut", "relais_fin", "relais_debut"]
    for s, _, cle in file(z.c):
        z.c.confirmer(f"agent-{s.partition('/')[2]}", json.dumps({"v": 1, "pris": [cle]}))
    donner(z.c, debut, t=MAINTENANT + timedelta(minutes=1))
    assert len(file(z.c)) == 1                                         # lue, puis arrivée de nouveau : c'est une autre


def test_deux_relais_en_meme_temps_ne_se_melangent_pas(z):
    un = Alerte("relais_debut", Z, O, co.CONTROLEURS, remplacant="claude@x/principal")
    deux = replace(un, zone="zone-partenaire", organisation="ailleurs")
    for n in range(3):                                                 # un programme qui redémarre sans cesse
        donner(z.c, un, deux, t=MAINTENANT + timedelta(seconds=n))
    assert [m["federation"]["alerte"]["zone"] for _, m, _ in file(z.c)] == [Z, "zone-partenaire"]


def test_un_membre_ne_fait_pas_taire_une_alerte_en_imitant_son_nom(z):
    donner(z.c, CONFIG)
    [(sujet, m, cle)] = file(z.c)
    z.c._etat.pris(sujet, [cle])
    imite = json.dumps({**m, "federation": {"zone_origine": Z, "chemin": []}})
    z.c._etat._mettre_en_file(sujet, imite, int((MAINTENANT + timedelta(minutes=5)).timestamp()), cle)
    donner(z.c, CONFIG)
    assert ["alerte" in x["federation"] for _, x, _ in file(z.c)] == [False, True]


def test_file_pleine_elle_attend_au_lieu_de_se_perdre(z, monkeypatch):
    monkeypatch.setattr(et, "MAX_FILE", 1)
    donner(z.c, CONFIG)
    donner(z.c, replace(CONFIG, document="configurations/autre"))
    [(s, _, cle)] = file(z.c)
    z.c.confirmer(f"agent-{s.partition('/')[2]}", json.dumps({"v": 1, "pris": [cle]}))
    z.c.garder_alertes(MAINTENANT)
    assert [m["federation"]["alerte"]["document"] for _, m, _ in file(z.c)] == ["configurations/autre"]


def test_jamais_lue_en_sept_jours_elle_s_efface_sans_avis_a_personne(z):
    donner(z.c, CONFIG)
    z.c.prendre_envois()
    z.c.echoir([P], MAINTENANT + timedelta(days=7) - timedelta(seconds=5))
    assert z.c._etat.expires(MAINTENANT + timedelta(days=8))
    z.c.echoir([P], MAINTENANT + timedelta(days=7, minutes=1))
    assert not z.c._etat.expires(MAINTENANT + timedelta(days=8)) and z.c.prendre_envois() == []


@pytest.mark.integration
def test_reel_hub_eteint_puis_lecture(tmp_path):
    """Vrais serveur MQTT, connecteur et hub : l'alerte part pendant que le hub est éteint, attend, se lit une fois, puis s'oublie."""
    r = Reseau(tmp_path)
    try:
        r.locale = avec_zone(r.locale, "zone-a", controleurs={A: lire_adresse("claude@serveur-a/principal", "x")})
        r.connecteur("a")
        s = r.services["a"]
        assert attendre(lambda: s._local.connecte)
        s._c._alertes.append(Alerte("configuration_a_relire", "zone-a", A, co.CONTROLEURS, document="configurations/passerelle-1"))
        s._suites()
        reste = r.etats["a"].a_envoyer
        assert len(reste(reseau.maintenant_utc(), 10)) == 1
        hub = Hub(r, "a")
        hub.lire = False
        r.fils.append(hub)
        r.arreter("a")
        r.connecteur("a")                                              # le connecteur aussi a redémarré
        assert attendre(lambda: hub.vue.read_inbox(peek=True), 20)
        assert len(r.etats["a"].a_envoyer(reseau.maintenant_utc(), 10)) == 1              # vue n'est pas lue
        hub.lire = True
        assert attendre(lambda: not r.etats["a"].a_envoyer(reseau.maintenant_utc(), 10), 20)
        [m] = hub.recus
        assert m["zone"]["verifiee"] and m["zone"]["alerte"]["code"] == "configuration_a_relire" and m["from"] == "connecteur@zone-a/federation"
    finally:
        r.fermer()
