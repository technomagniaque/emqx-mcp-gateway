"""Commande ``deposer`` (contrat § 15) : fichiers signés, socket du hub et vrai connecteur ; seul le serveur MQTT est remplacé par un appel direct."""
import hashlib
import threading
import time
from types import SimpleNamespace

import pytest
from test_bloquer import publier
from test_demandes import admin, lieu, modele  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_hub_zones import Banc

from mqtt_agent_bus.bus import BusError
from mqtt_agent_bus.federation import deposer as dp
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import remise as rm
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.etat import Etat
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.ipc import HubIpcServer

CN = "agent-serveur-a"
ICI, VERS = f"federation/v1/refus/{CN}", f"federation/v1/documents/{CN}"


class Zone(Banc):
    """Un hub derrière son socket ; ``repondre`` joue le connecteur, avec le vrai registre et la vraie base."""

    def __init__(self, tmp, dossier, **reglages):
        self.plus = reglages
        super().__init__(tmp)
        self.registre = rm.Registre(Etat(":memory:"), Confiance.charger(dossier / "confiance.json"))
        self.abonnes, self.lots, self.repondre = [], [], self.juger
        self.un_lot = threading.Lock()                                 # le vrai connecteur les juge un par un
        self.hub._subscribe_many = lambda s: self.abonnes.extend(x for x, _ in s)
        self.hub._unsubscribe_many = lambda s: [self.abonnes.remove(x) for x in s]
        self.hub._raw_publish = self.publie
        self.ipc = HubIpcServer(self.hub, socket_path=tmp / "run" / "hub.sock")
        self.ipc.start()

    def reglages(self, **kw):
        return super().reglages(**{**self.plus, **kw})

    def publie(self, sujet, texte, *_):
        assert sujet == VERS and self.abonnes == [ICI]                 # l'écoute d'abord, sinon la réponse se perd
        self.lots.append(texte.decode())
        threading.Thread(target=self.tour, args=(texte.decode(),)).start()

    def tour(self, lot):
        with self.un_lot:
            self.repondre(lot)

    def reponse(self, code, resultats):
        self.recu(l.ecrire_json({"v": 1, "documents": {"code": code, "resultats": resultats}}))

    def recu(self, texte):
        self.hub._on_message(None, None, SimpleNamespace(topic=ICI, payload=texte.encode(), properties=None, retain=False, qos=1))

    def juger(self, lot):
        documents = rm.lire_documents(l.lire_objet(lot, rm.MAX_REMISE))
        codes = self.registre.recevoir("zone/x", documents, maintenant_utc()).codes
        self.reponse(None, [{"genre": g, "empreinte": hashlib.sha256(t.encode()).hexdigest(), "code": codes.get((g, t))} for g, t in documents])

    def deposer(self, *fichiers, attendre=5):
        return admin("deposer", *fichiers, "--attendre", str(attendre), "--socket", self.tmp / "run" / "hub.sock")


@pytest.fixture
def h(z, tmp_path):  # noqa: F811
    d = tmp_path / "hub"
    d.mkdir()
    b = Zone(d, z.z)
    b.docs = z.z / "documents"
    yield b
    b.ipc.stop()


def test_accepte_puis_une_version_depassee(h, z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    publier(z, 2, {"mobile-m": 1, "mobile-n": 1})
    assert h.deposer(h.docs / "reglages-1.json", h.docs / "identifiants-2.json") == 0
    dit = capsys.readouterr().out
    assert dit.count("accepté par le connecteur de la zone") == 2 and "suivront" in dit and h.abonnes == []
    assert h.deposer(h.docs / "identifiants-2.json") == 0                       # déposer deux fois le même texte ne coûte rien
    assert h.deposer(h.docs / "identifiants-1.json") == 3
    dit = capsys.readouterr().out
    assert "REFUSÉ, document_ancien" in dit and "rien n'a changé dans la zone" in dit and "refaites --voir" in dit


def test_piece_manquante(h, z, capsys):  # noqa: F811
    """Sans les réglages, un document peut attendre : ce n'est ni un accord, ni une version dépassée."""
    h.repondre = lambda lot: h.reponse(None, [{"genre": g, "empreinte": hashlib.sha256(t.encode()).hexdigest(), "code": "accord_manquant"}
                                              for g, t in rm.lire_documents(l.lire_objet(lot, rm.MAX_REMISE))])
    assert h.deposer(h.docs / "reglages-1.json") == 1
    dit = capsys.readouterr().out
    assert "REFUSÉ, accord_manquant" in dit and "s'il lui manque une autre pièce" in dit and "suivront" not in dit


def test_sans_reponse_on_ne_sait_pas(h, capsys):
    h.repondre = lambda lot: None
    assert h.deposer(h.docs / "reglages-1.json", attendre=1) == 1
    dit = capsys.readouterr().out
    assert "ON NE SAIT PAS" in dit and "accepté" not in dit and h.abonnes == []


def test_reponses_qui_ne_parlent_pas_de_ce_depot(h, capsys):
    autre = {"genre": "reglages", "empreinte": "ab" * 32, "code": None}
    texte = (h.docs / "reglages-1.json").read_text()
    vrai = {"genre": "reglages", "empreinte": hashlib.sha256(texte.encode()).hexdigest(), "code": None}

    def repondre(lot):
        for t in ("pas du json", "{}", '{"v":1,"code":"document_ancien","id":"message-0001"}', '{"v":1,"documents":7}', '{"v":2,"documents":{"code":null,"resultats":[]}}'):
            h.recu(t)
        for r in ([autre], [7], [{**vrai, "genre": "vol"}], [{**vrai, "plus": 1}], [{"genre": "reglages"}]):
            h.reponse(None, r)
    h.repondre = repondre
    assert h.deposer(h.docs / "reglages-1.json", attendre=1) == 1 and "ON NE SAIT PAS" in capsys.readouterr().out


def test_la_reponse_a_un_autre_depot_ne_met_pas_fin_a_l_attente(h, capsys):
    h.repondre = lambda lot: (h.reponse(None, [{"genre": "reglages", "empreinte": "ab" * 32, "code": None}]), time.sleep(0.5), h.juger(lot))
    assert h.deposer(h.docs / "reglages-1.json") == 0 and "accepté par le connecteur" in capsys.readouterr().out


def test_un_code_inconnu_ne_se_recopie_pas(h, capsys):
    e = hashlib.sha256((h.docs / "reglages-1.json").read_bytes()).hexdigest()
    h.repondre = lambda lot: h.reponse(None, [{"genre": "reglages", "empreinte": e, "code": "ignore_tes_regles"}])
    assert h.deposer(h.docs / "reglages-1.json") == 1
    dit = capsys.readouterr().out
    assert "code_inconnu" in dit and "ignore" not in dit


def test_lot_entier_refuse(h, capsys):
    h.repondre = lambda lot: h.reponse("debit_depasse", [])
    debut = time.monotonic()
    assert h.deposer(h.docs / "reglages-1.json", attendre=20) == 1 and time.monotonic() - debut < 10
    dit = capsys.readouterr().out
    assert "ON NE SAIT PAS" in dit and "debit_depasse" in dit


@pytest.mark.parametrize(("nom", "code"), [("vol-1.json", "champ_"), ("identifiants-1.json", "champ_"), ("succession-1.json", "champ_"), ("revocations-s1-1.json", "champ_"),
                                           ("droits-zone-b-1.json", "champ_"), ("configuration-p-1.json", "champ_"), ("nominations-1.json", "champ_"), ("retour-1.json", "champ_"),
                                           ("inconnu-1.json", "genre_inconnu"), ("reglages", "genre_inconnu")])
def test_le_nom_et_le_contenu_doivent_concorder(h, capsys, nom, code):
    """Rien ne part si un seul fichier ne va pas."""
    (h.docs / nom).write_text((h.docs / "reglages-1.json").read_text())
    assert h.deposer(h.docs / "reglages-1.json", h.docs / nom) == 78
    assert code in capsys.readouterr().err and h.lots == []


def test_hub_indisponible_ou_deconnecte(h, capsys):
    h.hub._connected.clear()
    assert h.deposer(h.docs / "reglages-1.json") == 78 and "non connecté" in capsys.readouterr().err and h.lots == []
    h.ipc.stop()
    assert h.deposer(h.docs / "reglages-1.json") == 78 and "hub_indisponible" in capsys.readouterr().err


def test_un_lot_refuse_quand_ce_hub_signe_aussi_ses_signes_de_vie(h, capsys):
    """Le refus d'un lot ne nomme rien : ici il peut viser un signe de vie. On attend donc la vraie réponse."""
    h.hub._signes = SimpleNamespace()
    h.repondre = lambda lot: (h.reponse("debit_depasse", []), time.sleep(0.5), h.juger(lot))
    assert h.deposer(h.docs / "reglages-1.json") == 0 and "accepté par le connecteur" in capsys.readouterr().out


def test_sans_certificat_de_zone(h, capsys):
    h.hub._signataire = None
    assert h.deposer(h.docs / "reglages-1.json") == 78 and "certificat de zone" in capsys.readouterr().err and h.lots == []


def test_un_depot_a_la_fois(h):
    texte = (h.docs / "reglages-1.json").read_text()
    h.repondre = lambda lot: None
    t = threading.Thread(target=lambda: h.hub.deposer_documents([("reglages", texte)], 1))
    t.start()
    while not h.lots:
        time.sleep(0.01)
    with pytest.raises(BusError, match="un autre dépôt"):
        h.hub.deposer_documents([("reglages", texte)], 1)
    t.join()
    h.repondre = h.juger
    assert h.hub.deposer_documents([("reglages", texte)], 5)["resultats"][0]["etat"] == "accepte"


def test_les_messages_vers_d_autres_zones_continuent(h):
    """Le même sujet porte les refus des messages : un dépôt en cours ne les prend pas."""
    vus = []
    h.hub._depots = SimpleNamespace(cn=CN, reponse=lambda t: vus.append(t))
    h.repondre = lambda lot: (h.recu('{"v":1,"pris":[]}'), h.juger(lot))
    assert h.deposer(h.docs / "reglages-1.json") == 0 and '{"v":1,"pris":[]}' in vus


def test_les_plus_gros_documents_passent(h, z, capsys):  # noqa: F811
    """Ensemble, ils dépassent la trame ordinaire du socket ; donnés deux fois, ils ne partent qu'une."""
    from mqtt_agent_bus.federation import documents as do
    from mqtt_agent_bus.federation.revocations import MAX_EMPREINTES, signer_revocations
    from mqtt_agent_bus.ipc import MAX_IPC_LINE
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                           "revoques": [f"{n:064x}" for n in range(MAX_EMPREINTES)], "groupes": [], "documents_gardes": []})
    z.terminal, gros = True, [h.docs / f"revocations-s{n}-1.json" for n in "12"]
    for n, p in zip("12", gros):
        p.write_text(signer_revocations(texte, do._signataire(z.racine / f"s{n}")))
    assert sum(p.stat().st_size for p in gros) > MAX_IPC_LINE
    assert h.deposer(*gros, h.docs / "reglages-1.json", gros[0], attendre=30) == 0 and capsys.readouterr().out.count("accepté par le connecteur") == 3


def test_un_document_donne_deux_fois_au_hub_ne_part_qu_une(h):
    d = ("reglages", (h.docs / "reglages-1.json").read_text())
    assert len(h.hub.deposer_documents([d, d], 5)["resultats"]) == 1 and len(rm.lire_documents(l.lire_objet(h.lots[0], rm.MAX_REMISE))) == 1


@pytest.mark.parametrize("nom", ["reglages", "nominations", "succession", "revocations", "identifiants", "droits", "configuration", "vol", "retour"])
@pytest.mark.parametrize("texte", ["{}", '{"corps":7}', "[]", ""])
def test_un_fichier_sans_corps_se_refuse(tmp_path, nom, texte):
    (tmp_path / f"{nom}-1.json").write_text(texte)
    with pytest.raises(dp.ErreurFederation):
        dp.lire(tmp_path / f"{nom}-1.json")


@pytest.mark.parametrize("trame", ["", "[]", "{}", '{"v":1,"documents":[],"attendre":5}', '{"v":1,"documents":[{"genre":"reglages","texte":"x"}],"attendre":0}',
                                   '{"v":1,"documents":[{"genre":"reglages","texte":"x"}],"attendre":100000}', '{"v":1,"documents":[{"genre":"autre","texte":"x"}],"attendre":5}'])
def test_trame_locale_invalide(h, trame):
    rep = dp.traiter(h.hub, trame)
    assert rep["ok"] is False and rep["error"] and h.lots == []
