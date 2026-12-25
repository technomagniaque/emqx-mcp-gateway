"""Signes de vie dans le hub du contrôleur : le connecteur lui remet les documents signés de sa zone, le hub les juge et signe."""
import json
from dataclasses import replace
from datetime import timedelta

import pytest
from federation_outils import MAINTENANT
from test_alertes import adresse, avec_zone
from test_presence import CERTS, MAITRE, MIN, PRIMAIRE, O, P, Z, Zone
from test_relais import A
from test_reseau import Hub, Reseau, attendre

from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import reseau
from mqtt_agent_bus.federation.adresses import lire_adresse
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.releve import lire_succession
from mqtt_agent_bus.federation.remise import ecrire_inventaire, inventaire, lire_documents
from mqtt_agent_bus.federation.signes import Signes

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


class Machines(Zone):
    """Le même montage, mais chaque signe vient de ``Signes``, qui ne connaît que ce que le connecteur lui remet."""

    def __init__(self):
        super().__init__()
        self.poster(self.p.accueillir(f"connecteur-{Z}", self.t))
        [s] = [lire_succession(b) for b in self.c._etat.documents(f"successions/{O}/{Z}")]
        self.cn = {MAITRE: principal(self), PRIMAIRE: f"agent-{s.primaire.adresse.machine}"}
        self.signes = {q: Signes(CERTS[q], O, Z, Etat(":memory:"), self.m.locale) for q in self.cn}
        self.presences = {}

    def avancer(self, duree):
        fin = self.t + duree
        while self.t < fin:
            super().avancer(MIN)
            for qui, signes in self.signes.items():
                for texte in () if qui in self.eteintes else signes.a_publier(self.t):
                    if '"vie"' in texte:
                        self.vies.append((qui, self.t))
                    for sujet, rep in self.c.recevoir_de_la_zone(self.cn[qui], texte, self.t):
                        if sujet.startswith("federation/v1/remise/"):
                            signes.recevoir(rep, self.t)
                        else:
                            assert json.loads(rep)["documents"]["resultats"][0]["code"] is None, rep


def test_panne_relais_puis_retour_par_le_hub():
    z = Machines()
    z.avancer(timedelta(minutes=40))
    assert {q for q, _ in z.vies} == {MAITRE, PRIMAIRE} and z.alertes == []
    z.eteintes.add(MAITRE)
    z.avancer(timedelta(minutes=40))
    assert z.role(PRIMAIRE) == "limite" and [a[0] for a in z.alertes] == ["relais_debut"]
    z.eteintes.clear()
    z.signes[MAITRE].connecte()
    retour = z.t
    z.avancer(timedelta(minutes=40))
    assert z.role(MAITRE) == "complet" and [a[0] for a in z.alertes] == ["relais_debut", "relais_fin"]
    assert min(t for q, t in z.vies if q == MAITRE and t > retour) <= retour + 3 * MIN


def test_un_principal_revenu_se_tait_tant_que_le_connecteur_n_est_pas_a_jour():
    z = Machines()
    z.avancer(timedelta(minutes=5))
    z.c.perdre(P)
    z.signes[MAITRE].connecte()
    avant = [t for q, t in z.vies if q == MAITRE]
    z.avancer(timedelta(minutes=40))
    assert [t for q, t in z.vies if q == MAITRE] == avant


def test_une_liste_par_minute_et_le_dernier_lot_fait_foi():
    z = Machines()
    s = z.signes[MAITRE]
    def listes(secondes):
        return sum("inventaire" in x for x in s.a_publier(z.t + timedelta(seconds=secondes)))
    assert [listes(n) for n in (0, 10, 59, 60, 70)] == [1, 0, 0, 1, 0]
    s.connecte()
    assert listes(71) == 1                                             # connexion neuve : sans attendre
    s.recevoir(json.dumps({"v": 1, "a_jour": True, "documents": []}), z.t)
    assert s._a_jour
    s.recevoir(json.dumps({"v": 1, "a_jour": False, "documents": []}), z.t)
    assert not s._a_jour                                               # le connecteur a perdu ses passerelles : le dernier lot fait foi


def test_a_jour_seulement_sur_le_dernier_lot(z, monkeypatch):
    monkeypatch.setattr("mqtt_agent_bus.federation.remise.MAX_DOCUMENTS", 1)
    dits = [r["a_jour"] for _, r in demander(z, principal(z))]
    assert len(dits) > 1 and dits == [False] * (len(dits) - 1) + [True]


def test_remise_hostile_ignoree_et_erreur_dite_une_seule_fois(caplog):
    z = Machines()
    s = z.signes[MAITRE]
    for texte in ("illisible", "[]", '{"v":1,"documents":[]}', '{"v":1,"a_jour":1,"documents":[]}',
                  json.dumps({"v": 1, "a_jour": True, "documents": [{"genre": "succession", "texte": "{}"}]})):
        s.recevoir(texte, z.t)
    assert not s._etat.pieces() and all('"vie"' not in x for x in s.a_publier(z.t))
    s._presence.signe = lambda *a: (_ for _ in ()).throw(l.ErreurFederation("certificat_revoque", "machine déclarée volée"))
    caplog.clear()
    for _ in range(5):
        s.a_publier(z.t)
    assert [r.getMessage() for r in caplog.records if "certificat_revoque" in r.getMessage()] == ["signes de vie arrêtés : certificat_revoque : machine déclarée volée"]


def test_passerelles_perdues_sans_que_le_hub_se_reconnecte():
    """Le lien entre hub et connecteur reste ouvert : le principal se tait dès la remise suivante."""
    z = Machines()
    z.avancer(timedelta(minutes=5))
    assert z.signes[MAITRE]._a_jour
    z.c.perdre(P)
    z.avancer(2 * MIN)
    assert not z.signes[MAITRE]._a_jour


@pytest.mark.integration
def test_reel_le_hub_demande_et_recoit(tmp_path, monkeypatch):
    """Vrais serveur MQTT, connecteur et hub : les règles d'accès laissent passer la demande et la remise, et le hub garde les documents."""
    r = Reseau(tmp_path)
    try:
        r.locale = avec_zone(r.locale, "zone-a", controleurs={A: lire_adresse("claude@serveur-a/principal", "x")})
        r.droits("a", "b")
        r.connecteur("a")
        s = Signes(r.ac[A].signataire("controleur-zone-a"), A, "zone-a", Etat(tmp_path / "signes.db"), r.locale)
        monkeypatch.setattr("mqtt_agent_bus.hub.preparer_signes", lambda chemin: s)
        monkeypatch.setattr("test_reseau.load_config", lambda env: load_config({**env, "MQTT_AGENT_BUS_SIGNES": "x.json"}))
        assert attendre(lambda: r.services["a"]._local.connecte)
        r.fils.append(Hub(r, "a"))
        attendus = set(inventaire(r.etats["a"], reseau.maintenant_utc()))
        assert attendus and attendre(lambda: set(inventaire(s._etat, reseau.maintenant_utc())) == attendus, 20)
    finally:
        r.fermer()
