"""Panne du principal, minute par minute : signes de vie, arbitre, relais, retour, avis. Sans réseau."""
from datetime import timedelta

import pytest
from test_federation import MAINTENANT
from test_panne import AC, ARBITRE_CERT, CERTS, MAITRE, PRIMAIRE, SECONDAIRE, H, O, Panne, Z
from test_releve import ADMIN

from mqtt_agent_bus.federation.connecteur import Connecteur
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.presence import Presence
from mqtt_agent_bus.federation.relais import DESCENTE, Inscrit, Passerelle, Table

MIN = timedelta(minutes=1)
P = f"{O}/{ARBITRE_CERT.cn}"
CONNECTEUR = Inscrit(f"{O}/connecteur-{Z}", frozenset({Z}))


class Zone:
    """Une passerelle arbitre et le connecteur de la zone. Les machines éteintes ne disent rien."""

    def __init__(self, reprise=True, avis=("administrateurs", "controleurs")):
        self.m = Panne()
        self.t = MAINTENANT
        self.p = Passerelle(ARBITRE_CERT, O, self.m.etat, self.m.locale, Table([CONNECTEUR]), self.t)
        self.c = Connecteur(AC.signataire(f"connecteur-{Z}"), O, Etat(":memory:"), self.m.locale, [P], self.t, avis)
        self.presences = {q: Presence(CERTS[q], O, Z, self.c._etat, self.m.locale, reprise) for q in (MAITRE, PRIMAIRE, SECONDAIRE)}
        self.eteintes, self.alertes, self.vies = set(), [], []
        self.poster(self.p.traiter(CONNECTEUR.cn, self.c.saluer(P, self.t), self.t).envois)

    def poster(self, envois):
        for sujet, texte in envois:
            assert sujet == DESCENTE + CONNECTEUR.cn
            assert self.c.recevoir(P, texte, self.t) is None

    def avancer(self, duree):
        fin = self.t + duree
        while self.t < fin:
            self.t += MIN
            for qui, presence in self.presences.items():
                texte = None if qui in self.eteintes else presence.signe(self.t, True)
                if texte:
                    self.vies.append((qui, self.t))
                    assert self.c.publier("vie", texte, self.t) is None
            for _, texte in self.c.prendre_envois():
                self.poster(self.p.traiter(CONNECTEUR.cn, texte, self.t).envois)
            self.poster(self.p.arbitrer(self.t))
            self.c.rafraichir(self.t)
            self.alertes += [(a.code, a.remplacant, a.motif) for a in self.c.prendre_alertes()]

    def role(self, qui):
        conf = self.c.vigueur.confiance
        return conf.role(conf.verifier(CERTS[qui].cert_pem, O, self.t), Z)


def test_tout_va_bien_rien_ne_bouge():
    z = Zone()
    z.avancer(2 * H)
    assert z.alertes == [] and not z.m.etat.documents("relais")
    assert len(z.vies) == 3 * 24                                      # une toutes les cinq minutes : un tiers du délai


def test_panne_relais_et_retour_automatique():
    z = Zone()
    z.avancer(H)
    z.eteintes.add(MAITRE)
    z.avancer(10 * MIN)                                               # le délai compte depuis le dernier signe de vie
    assert z.role(PRIMAIRE) is None
    z.avancer(10 * MIN)
    assert z.role(PRIMAIRE) == "limite" and z.alertes == [("relais_debut", "claude@machine-b/principal", "panne")]
    z.avancer(26 * H)                                                 # renouvelé, sans nouvel avis
    assert z.role(PRIMAIRE) == "limite" and len(z.alertes) == 1
    z.eteintes.clear()
    z.avancer(2 * MIN)
    assert (z.role(MAITRE), z.role(PRIMAIRE)) == ("complet", None)
    assert z.alertes[1:] == [("relais_fin", "claude@machine-b/principal", "panne")]
    z.avancer(3 * H)
    assert len(z.alertes) == 2 and z.role(MAITRE) == "complet"


def test_retour_a_la_main():
    z = Zone(reprise=False)
    z.avancer(H)
    z.eteintes.add(MAITRE)
    z.avancer(20 * MIN)
    z.eteintes.clear()
    z.avancer(H)
    assert z.role(PRIMAIRE) == "limite"
    z.presences[MAITRE].reprendre()
    z.avancer(H)
    assert z.role(PRIMAIRE) is None and z.role(MAITRE) == "complet"
    z.eteintes.add(MAITRE)                                            # la décision ne valait que pour ce retour
    z.avancer(20 * MIN)
    z.eteintes.clear()
    z.avancer(H)
    assert z.role(PRIMAIRE) == "limite"


def test_primaire_absent_aussi():
    z = Zone()
    z.avancer(H)
    z.eteintes |= {MAITRE, PRIMAIRE}
    z.avancer(20 * MIN)
    assert z.role(SECONDAIRE) == "limite"
    z.eteintes = {MAITRE}
    z.avancer(20 * MIN)
    assert (z.role(PRIMAIRE), z.role(SECONDAIRE)) == ("limite", None)
    assert [a[0] for a in z.alertes] == ["relais_debut", "relais_debut"]


def test_coupure_de_l_arbitre_ne_fait_pas_une_panne():
    z = Zone()
    z.avancer(H)
    z.t += 5 * H                                                      # l'arbitre n'a rien entendu
    z.p.coupure(z.t)
    z.poster(z.p.arbitrer(z.t + MIN))
    assert not z.m.etat.documents("relais")
    z.avancer(H)
    assert z.alertes == []


def test_sans_avis():
    z = Zone(avis=())
    z.avancer(H)
    z.eteintes.add(MAITRE)
    z.avancer(20 * MIN)
    assert z.role(PRIMAIRE) == "limite" and z.alertes == []


def test_principal_revenu_se_tait_tant_qu_il_n_a_rien_recu():
    z = Zone()
    assert z.presences[MAITRE].signe(z.t, False) is None
    assert z.presences[MAITRE].signe(z.t, True)


def test_principal_vole_ne_donne_plus_signe_de_vie():
    z = Zone()
    z.c.publier("vol", z.m.texte_vol(admin=ADMIN), z.t)
    with pytest.raises(Exception, match="volé"):
        z.presences[MAITRE].signe(z.t, True)


def test_chez_un_partenaire_ni_motif_ni_signes_de_vie_ordinaires():
    z = Zone()
    lointain = Inscrit(f"{O}/connecteur-zone-voisine", frozenset({"zone-voisine"}))
    voisine = Inscrit(f"{O}/passerelle-voisine", frozenset({Z}))
    p = Passerelle(ARBITRE_CERT, O, z.m.etat, z.m.locale, Table([CONNECTEUR, voisine, lointain]), z.t)
    texte = z.presences[MAITRE].signe(z.t + H, True)
    z.c.publier("vie", texte, z.t + H)
    [(_, montant)] = z.c.prendre_envois()
    assert [s for s, _ in p.traiter(CONNECTEUR.cn, montant, z.t + H).envois] == [DESCENTE + voisine.cn]
