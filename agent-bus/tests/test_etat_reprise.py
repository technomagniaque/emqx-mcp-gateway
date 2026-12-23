"""Un document dont le signataire est révoqué se reprend sous le même texte, signé par un autre."""
from __future__ import annotations

import base64
import json

import pytest
from federation_outils import Autorite
from test_federation import (
    CLES,
    GROUPE_G,
    MAINTENANT,
    V,
    _identifiants,
    _liste,
    _marque,
    code_de,
    confiance,
    signataire,
)

from mqtt_agent_bus.federation import attributions as at
from mqtt_agent_bus.federation import cles_ordres as co
from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import identifiants as idf
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation import revocations as r
from mqtt_agent_bus.federation.etat import Etat

A = "organisation-a"


def _corps(section, nom):
    return json.loads(next(c["document"] for c in V[section] if c["nom"] == nom))["corps"]


def _droits():
    return next(b for b in V["documents_droits"].values() if json.loads(json.loads(b)["corps"])["mandats"] == {A: 1}) \
        if isinstance(V["documents_droits"], dict) else next(
            c["document"] for c in V["documents_droits"] if c["attendu"]["valide"]
            and json.loads(json.loads(c["document"])["corps"])["mandats"] == {A: 1})


# genre -> (corps, comment le signer, comment le recevoir, premier signataire, repreneur)
GENRES = {
    "droits": (json.loads(_droits())["corps"], lambda c, q: d.signer_droits(c, [(A, signataire(q))]), "recevoir_droits", "controleur_a"),
    "attributions": (json.loads(GROUPE_G[0])["corps"], lambda c, q: at.signer_attribution(c, [(A, signataire(q))]),
                     "recevoir_attribution", "controleur_a"),
    "identifiants": (json.loads(_identifiants(1, {"mobile-g": 1})[1])["corps"], lambda c, q: idf.signer_identifiants(c, signataire(q)),
                     "recevoir_identifiants", "controleur_a"),
    "nominations": (_corps("nominations", "cle_c"), lambda c, q: nm.signer_nominations(c, signataire(q)), "recevoir_nominations", "controleur_a"),
    "cles-ordres": (json.loads(CLES["zone_a"])["corps"], lambda c, q: co.signer_cles_ordres(c, signataire(q)), "recevoir_cles_ordres",
                    "controleur_a"),
    "reglages": (_corps("reglages", "complets"), lambda c, q: rg.signer_reglages(c, [signataire(q)]), "recevoir_reglages", "admin_a_1"),
}


class Passerelle:
    def __init__(self, chemin, genre):
        self.chemin, self.genre, self.conf = chemin, genre, confiance()
        self.corps, self._signer, self._recevoir, self.voleur = GENRES[genre]
        self.voles = [self.signe(self.voleur)]

    def signe(self, qui):
        return self._signer(self.corps, qui)

    def avec(self, action):
        etat = Etat(self.chemin)          # redémarre à chaque fois
        try:
            return action(etat)
        finally:
            etat.fermer()

    def recevoir(self, brut):
        self.avec(lambda e: getattr(e, self._recevoir)(brut, self.conf, MAINTENANT))

    def revoquer(self, gardes=()):
        juges = ("admin_a_2", "admin_a_3") if self.voleur.startswith("admin") else ("admin_a",)
        for qui in juges:
            liste = _liste(1, qui, revoques=[_marque(self.voleur)], gardes=gardes)[1]
            self.conf = self.avec(lambda e, x=liste: e.recevoir_revocations(x, confiance(), MAINTENANT))

    @property
    def en_place(self):
        return self.avec(lambda e: e.documents(self.genre))

    @property
    def lignes(self):
        return self.avec(lambda e: (e._base.execute("SELECT mandats, version, empreinte FROM documents WHERE document LIKE ?",
                                                    (f"{self.genre}/%",)).fetchall(),
                                    e._base.execute("SELECT * FROM mandats ORDER BY titulaire").fetchall(),
                                    e._base.execute("SELECT * FROM preuves_admises ORDER BY preuve").fetchall()))


@pytest.fixture(params=GENRES)
def passerelle(request, tmp_path):
    p = Passerelle(tmp_path / "e.sqlite", request.param)
    p.recevoir(p.voles[0])
    return p


REPRENEUR = "admin_a_2"


def test_meme_texte_repris_apres_revocation(passerelle):
    p = passerelle
    p.revoquer()
    avant, repris = p.lignes, p.signe(REPRENEUR)
    p.recevoir(repris)
    assert p.en_place == [repris]
    assert p.lignes == avant                                   # ni mandat, ni version, ni preuve ne bouge
    assert code_de(lambda: p.recevoir(p.voles[0])) == "certificat_revoque"
    assert p.en_place == [repris]


def test_meme_texte_sans_effet_tant_que_le_signataire_vaut(passerelle):
    p = passerelle
    p.recevoir(p.signe(REPRENEUR))
    assert p.en_place == p.voles
    p.revoquer(gardes=[p.avec(lambda e: e._base.execute("SELECT empreinte FROM documents WHERE document LIKE ?",
                                                        (f"{p.genre}/%",)).fetchone()[0])])
    p.recevoir(p.signe(REPRENEUR))                             # gardé : il compte encore
    assert p.en_place == p.voles


def test_reprise_mal_signee(passerelle):
    p = passerelle
    p.revoquer()
    faux = json.loads(p.signe(REPRENEUR))
    cible = faux["signatures"][0] if "signatures" in faux else faux
    cible["sig"] = base64.b64encode(signataire(REPRENEUR).signer(b"autre chose")).decode()
    assert code_de(lambda: p.recevoir(l.ecrire_json(faux))) == "signature_invalide"
    assert p.en_place == p.voles


def test_reprise_des_reglages_au_seuil_de_deux(tmp_path):
    """Un seul secours ne reprend pas seul un texte que deux avaient signé."""
    p = Passerelle(tmp_path / "e.sqlite", "reglages")
    corps = l.ecrire_json({**json.loads(p.corps), "seuil": 2})
    p.recevoir(rg.signer_reglages(corps, [signataire("admin_a_1"), signataire("admin_a_2")]))
    p.revoquer()
    assert code_de(lambda: p.recevoir(rg.signer_reglages(corps, [signataire("admin_a_2")]))) == "seuil_non_atteint"
    repris = rg.signer_reglages(corps, [signataire("admin_a_2"), signataire("admin_a_3")])
    p.recevoir(repris)
    assert p.en_place == [repris]


def test_retraits_repris_avec_le_texte(tmp_path):
    """Le repreneur redit à son nom les retraits du signataire révoqué : ils ne tombent plus avec lui."""
    p = Passerelle(tmp_path / "e.sqlite", "droits")
    p.recevoir(p.voles[0])
    p.avec(lambda e: e._base.execute("INSERT INTO accords SELECT document, 'mort', (SELECT id FROM signataires LIMIT 1), empreinte FROM documents"))
    p.revoquer()
    assert p.avec(lambda e: e.accords_morts(p.conf, MAINTENANT)) == set()
    p.recevoir(p.signe(REPRENEUR))
    assert p.avec(lambda e: e.accords_morts(p.conf, MAINTENANT)) == {"mort"}


def test_liste_de_revocation_reprise_par_le_nouveau_certificat(tmp_path):
    """Même nom de signataire, certificat neuf."""
    ac = V["autorites_jetables"][A]
    neuf = Autorite.relire(ac["cert_pem"], ac["cle_privee_jetable_pem"]).signataire("controleur-zone-a")
    brut = _liste(1, "controleur_a", revoques=[_marque("telephone_g")])[1]
    repris = r.signer_revocations(json.loads(brut)["corps"], neuf)
    etat = Etat(tmp_path / "e.sqlite")
    etat.recevoir_revocations(brut, confiance(), MAINTENANT)
    etat.recevoir_revocations(repris, confiance(), MAINTENANT)
    assert etat.documents("revocations") == [brut]
    etat.recevoir_revocations(_liste(1, "admin_a", revoques=[_marque("controleur_a")])[1], confiance(), MAINTENANT)
    etat.recevoir_revocations(repris, confiance(), MAINTENANT)
    assert repris in etat.documents("revocations") and brut not in etat.documents("revocations")
    assert code_de(lambda: etat.recevoir_revocations(brut, confiance(), MAINTENANT)) == "certificat_revoque"
