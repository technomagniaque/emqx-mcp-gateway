"""Hub et autres zones, sans réseau : provenance, réponses, envois. Signatures réelles."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from federation_outils import Autorite

from mqtt_agent_bus.bus import MAX_DATA_LEN
from mqtt_agent_bus.config import ConfigError, load_config
from mqtt_agent_bus.federation import enveloppe as e
from mqtt_agent_bus.federation import reseau
from mqtt_agent_bus.federation.depots import RENVOI, VIE
from mqtt_agent_bus.federation.etat import Sortie
from mqtt_agent_bus.federation.membres import lire_cn
from mqtt_agent_bus.federation.relais import Inscrit, Resultat
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.mcp_core import ToolError
from mqtt_agent_bus.signature_ordres import SignataireMessages
from mqtt_agent_bus.tools import build_agent_tools

C1, C2 = "connecteur-zone-a", "connecteur-secours"
AILLEURS = {"zone_origine": "zone-b", "de": "claude@serveur-b/x", "sujet": "questions/x", "enveloppe_id": "message-0001", "cle": "organisation-b/zone-b/message-0001"}


class Banc:
    def __init__(self, tmp):
        self.tmp, self.ac, self.envois = tmp, Autorite("AC a"), []
        (tmp / "ac.pem").write_text(self.ac.pem)
        self.signataires = {cn: self.signataire(cn) for cn in (C1, C2, "agent-serveur-a", "agent-intrus")}
        self.hub = MachineHub(load_config(self.reglages()))
        self.hub._connected.set()
        self.hub._raw_publish = lambda sujet, texte, *a: self.envois.append((sujet, texte.decode()))
        self.vue, self.outils = self.agent("un")
        self.envois.clear()

    def reglages(self, **kw):
        return {"MQTT_HOST": "broker.test", "AGENT_HOST": "serveur-a", "MQTT_CA_FILE": str(self.tmp / "ac.pem"),
                "MQTT_CERT_FILE": str(self.tmp / "agent-serveur-a.pem"), "MQTT_KEY_FILE": str(self.tmp / "agent-serveur-a.key"),
                "MQTT_AGENT_BUS_CONNECTEURS": f"{C1},{C2}", "MQTT_AGENT_BUS_ZONE": "organisation-a/zone-a",
                "MQTT_AGENT_BUS_AUDIT_LOG": str(self.tmp / "audit.jsonl"), **kw}

    def signataire(self, cn):
        s = self.ac.signataire(cn)
        (self.tmp / f"{cn}.pem").write_text(s.cert_pem)
        (self.tmp / f"{cn}.key").write_text(s.cle_pem)
        return SignataireMessages(str(self.tmp / f"{cn}.pem"), str(self.tmp / f"{cn}.key"))

    def agent(self, nom):
        _, vue, _ = self.hub.register_local_agent("claude", nom)
        return vue, {t.name: t.handler for t in build_agent_tools(vue, None, None)}

    def recevoir(self, cn=C1, ident="m1", vers="un", signer=True, **ailleurs):
        m = {"id": ident, "from": "connecteur@zone-a/federation", "to": f"claude@serveur-a/{vers}", "text": "t", "thread": "fil-1", "reply_to": None,
             "data": {"federation": {**AILLEURS, **ailleurs}}, "sent_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if signer:
            m["signature"] = self.signataires[cn].signer(m)
        self.hub._on_agent_message(SimpleNamespace(topic=f"agents/msg/serveur-a/claude/{vers}/{cn}", payload=json.dumps(m).encode()))

    def pris(self):
        return [json.loads(t)["pris"] for s, t in self.envois if s == "federation/v1/depot/agent-serveur-a" and "pris" in json.loads(t)]


@pytest.fixture
def b(tmp_path):
    return Banc(tmp_path)


def test_pris_a_la_lecture_puis_a_chaque_renvoi(b):
    b.recevoir()
    assert b.vue.read_inbox(peek=True)[0]["zone"]["verifiee"] and b.pris() == []
    b.vue.read_inbox()
    b.recevoir()
    assert b.pris() == [[AILLEURS["cle"]]] * 2 and b.vue.read_inbox() == []
    b.hub._connected.clear()
    b.recevoir()
    assert len(b.pris()) == 2


@pytest.mark.parametrize("autre", [{"cle": "organisation-b/zone-b/autre-0001"}, {"cn": C2}])
@pytest.mark.parametrize("lu", [False, True])
def test_meme_identifiant_mais_autre_cle_ou_autre_connecteur(b, autre, lu):
    second, _ = b.agent("deux")
    b.recevoir()
    if lu:
        b.vue.read_inbox()
    avant = b.pris()
    b.recevoir(vers="deux", **autre)
    [m] = second.read_inbox()
    assert m["zone"] == {"verifiee": False, "raison": "provenance non vérifiée"} and b.pris() == avant


@pytest.mark.parametrize("faux", [{"cn": "agent-intrus"}, {"signer": False}, {"cle": None}])
def test_provenance_non_verifiee_sans_reponse_possible(b, faux):
    b.recevoir(**faux)
    [m] = b.vue.read_inbox()
    assert m["zone"]["verifiee"] is False and b.pris() == []
    with pytest.raises(ToolError, match="provenance"):
        b.outils["agent_reply"](message_id=m["id"], text="oui")
    assert b.envois == []


def test_avis_verifie_sans_reponse_possible(b):
    b.recevoir(avis={"id": "x", "code": "sujet_refuse", "definitif": True})
    with pytest.raises(ToolError, match="avis"):
        b.outils["agent_reply"](message_id=b.vue.read_inbox()[0]["id"], text="oui")


def test_reponse_repart_vers_la_zone(b):
    b.recevoir()
    r = b.outils["agent_reply"](message_id="m1", text="oui", data={"n": 1})
    m = e.lire_message(b.envois[-1][1])
    assert (m.id, m.zone_destination, m.sujet, m.fil, m.reponse_a, m.texte, m.donnees, m.nature) == (
        r["id"], "zone-b", "questions/x", "fil-1", "message-0001", "oui", {"n": 1}, "donnee")
    assert str(m.vers) == "claude@serveur-b/x" and str(m.de) == "claude@serveur-a/un"


@pytest.mark.parametrize("champs, raison", [
    ({"zone": "zone-b"}, "obligatoires"), ({"sujet": "questions/x"}, "obligatoires"), ({"zone": "", "sujet": "questions/x"}, "obligatoires"),
    ({"zone": "zone-b", "sujet": "questions/x", "data": "x" * MAX_DATA_LEN}, "trop volumineux"),
    ({"zone": "zone-b", "sujet": "questions/x", "data": {"relayer_ordre": "m1"}}, "ordre")])
def test_envoi_refuse(b, champs, raison):
    with pytest.raises(ToolError, match=raison):
        b.outils["agent_send"](to="claude@serveur-b", text="t", **champs)
    assert b.envois == [] and b.hub._depots._depots == {}


def test_envoi_a_la_taille_limite_et_fil(b):
    for data, fil in (("x" * (MAX_DATA_LEN - 2), "fil-9"), ({"n": 1}, None), (None, None)):
        r = b.outils["agent_send"](to="claude@serveur-b", text="t", zone="zone-b", sujet="questions/x", data=data, thread=fil)
        assert r["thread"] == (fil or r["id"]) and e.lire_message(b.envois[-1][1]).donnees == data


def test_envoi_hors_ligne_ou_zone_non_reglee(b):
    champs = {"to": "claude@serveur-b", "text": "t", "zone": "zone-b", "sujet": "questions/x"}
    b.hub._connected.clear()
    with pytest.raises(ToolError, match="hors ligne"):
        b.outils["agent_send"](**champs)
    b.hub._last_error = "certificat refusé"
    with pytest.raises(ToolError, match="certificat refusé"):
        b.outils["agent_send"](**champs)
    b.hub._depots = None
    with pytest.raises(ToolError, match="MQTT_AGENT_BUS_ZONE"):
        b.outils["agent_send"](**champs)


def test_zone_sans_certificat_refusee_au_demarrage(b):
    for absent in ({"MQTT_CERT_FILE": ""}, {"MQTT_KEY_FILE": ""}, {"MQTT_AGENT_BUS_ZONE": "zone-a"}):
        with pytest.raises(ConfigError):
            MachineHub(load_config(b.reglages(**absent)))


def test_renvois_et_nouvelles_du_connecteur(b):
    r = b.outils["agent_send"](to="claude@serveur-b", text="t", zone="zone-b", sujet="questions/x")
    depot, t0 = b.envois.pop()[1], datetime.now(timezone.utc)
    b.hub._depots._horloge = lambda: t0 + RENVOI
    b.hub._connected.clear()
    b.hub._suivre_depots()
    assert b.envois == []
    b.hub._connected.set()
    b.hub._suivre_depots()
    assert [t for _, t in b.envois] == [depot]
    b.hub._dispatch_mqtt(SimpleNamespace(topic="federation/v1/refus/agent-serveur-a", properties=None,
                                         payload=json.dumps({"v": 1, "code": "droits_absents", "id": r["id"]}).encode()))
    [m] = b.vue.read_inbox()
    assert m["text"].startswith("pas encore remis") and not m["zone"]["avis"]["definitif"] and m["reply_to"] == r["id"]
    b.hub._depots._horloge = lambda: t0 + VIE
    b.hub._suivre_depots()
    [m] = b.vue.read_inbox()
    assert m["text"].startswith("message non remis") and m["zone"]["avis"] == {"id": r["id"], "code": "expire", "definitif": True}


@pytest.mark.parametrize("code, attendu", [(None, ["pris"]), ("rejeu", ["pris"]), ("sujet_refuse", ["code", "pris"]), ("droits_absents", ["code"]),
                                          ("file_pleine", ["code"])])
def test_le_connecteur_ne_dit_pas_pris_sur_un_refus_passager(b, code, attendu):
    b.outils["agent_send"](to="claude@serveur-b", text="t", zone="zone-b", sujet="questions/x")
    texte, dits = b.envois[-1][1], []
    s = object.__new__(reseau.ServiceConnecteur)
    s._horloge = reseau.maintenant_utc
    s._local = SimpleNamespace(publier=lambda sujet, t: dits.append((sujet, json.loads(t))))
    s._c = SimpleNamespace(confirmer=lambda *a: False, deposer=lambda *a: code, prendre_envois=lambda: [], garder_alertes=lambda t: None)
    s._lire(s._local, "federation/v1/depot/agent-serveur-a", texte, datetime.now(timezone.utc))
    assert [next(k for k in ("code", "pris") if k in t) for _, t in dits] == attendu and {x for x, _ in dits} == {"federation/v1/refus/agent-serveur-a"}
    m = e.lire_message(texte)
    assert all(t.get("id", m.id) == m.id and t.get("pris", [m.cle_rejeu]) == [m.cle_rejeu] for _, t in dits)
    dits.clear()
    s._lire(s._local, "federation/v1/depot/agent-serveur-a", "illisible", datetime.now(timezone.utc))
    assert [t for _, t in dits] == ([{"v": 1, "code": code}] if "code" in attendu else [])


def test_un_bus_sans_zones_ne_recoit_aucun_champ_nouveau():
    recus = []
    bus = SimpleNamespace(send=lambda **kw: recus.append(kw) or {})
    outils = {t.name: t.handler for t in build_agent_tools(bus, None, None)}
    outils["agent_send"](to="claude@*", text="t")
    assert recus == [{"to": "claude@*", "text": "t", "thread": None, "data": None}]


@pytest.mark.parametrize("m, fil, bloc", [
    ({"fil": "fil-7", "reponse_a": "m-1", "donnees": {"n": 1}, "federation": {"de": "x"}}, "fil-7", {"de": "x"}),
    ({"avis": {"code": "expire"}}, None, {"avis": {"code": "expire"}})])
def test_message_de_bus(b, m, fil, bloc):
    t = datetime.now(timezone.utc)
    s = Sortie(1, "zone/serveur-a", json.dumps({"v": 1, "vers": "claude@serveur-a", "texte": "t", **m}), "cle-1")
    sujet, texte = reseau.message_de_bus(s, C1, "zone-a", b.signataires[C1], "agents", t)
    corps = json.loads(texte)
    assert sujet == f"agents/msg/serveur-a/claude/*/{C1}" and corps["thread"] == (fil or corps["id"]) and corps["reply_to"] == m.get("reponse_a")
    assert corps["data"] == {"federation": {**bloc, "cle": "cle-1"}, "donnees": m.get("donnees")}
    assert json.loads(reseau.message_de_bus(s, C1, "zone-a", b.signataires[C1], "agents", t)[1])["id"] == corps["id"]      # le même à chaque renvoi


class Guichet:
    """``ServicePasserelle`` avec un lien et un cœur factices : seulement qui reçoit quoi."""

    def __init__(self):
        self.dits, self.renvois, self.traites = [], [], []
        self.s = s = object.__new__(reseau.ServicePasserelle)
        s._etat = SimpleNamespace(reprise=SimpleNamespace(active=False, perdre=lambda cn: None))
        self.lien, self.voisin = (SimpleNamespace(nom=n, connecte=True, publier=lambda sujet, texte, n=n: self.dits.append((n, sujet, texte)))
                                  for n in ("ici", "passerelle-2"))
        s._lien, s._vers, s._presents, s._cn = self.lien, {"passerelle-2": self.voisin}, {}, "passerelle-1"
        s._renvoyer = lambda choisir: self.renvois.append([x for x in ("telephone-x", "telephone-y") if choisir((None, reseau.DESCENTE + x))])
        def inscrit(cn):
            return Inscrit(f"organisation-a/{cn}", frozenset({"zone-a"}), "organisation-a/principal" if cn.startswith("telephone-") else None)
        s._p = SimpleNamespace(nom="organisation-a/passerelle-1", accueillir=lambda cn, t: [], annoncer=lambda: [], presences=SimpleNamespace(arrive=lambda m: None, parti=lambda cn: None), table=SimpleNamespace(membre=lambda cn: SimpleNamespace(type=lire_cn(cn).type), ligne=inscrit),
                               traiter=lambda cn, texte, t: self.traites.append(cn) or Resultat(
                                   "x", *((reseau.DESCENTE + cn, k) if k != "envois" else () for k in ("avis", "envois", "pris"))))
        s._table, s._annonces = s._p.table, {}

    def lire(self, sujet, texte, lien=None):
        self.s._lire(lien or self.lien, sujet, texte, None)
        dits, self.dits[:] = list(self.dits), []
        return dits


@pytest.mark.parametrize("cn, annonce, pris", [("telephone-x", "1", False), ("telephone-x", "1 pris", True), ("connecteur-zone-a", "1", True)])
def test_pris_seulement_a_qui_l_a_annonce(cn, annonce, pris):
    g, vers, nom = Guichet(), reseau.DESCENTE + cn, f"OU=principal,CN={cn}" if cn == "telephone-x" else cn
    assert g.lire(reseau.MONTEE + nom, "m") == []                                 # absent : rien ne part
    g.lire(reseau.PRESENCE + nom, annonce)
    g.lire(reseau.PRESENCE + nom, annonce)
    assert g.renvois == [[cn] if cn == "telephone-x" else []]                      # une fois, et seulement ses messages
    assert g.lire(reseau.MONTEE + nom, "m") == [("ici", vers, "avis"), *([("ici", vers, "pris")] if pris else [])]
    g.lire(reseau.PRESENCE + nom, "0")
    assert g.lire(reseau.MONTEE + nom, "m") == []


@pytest.mark.parametrize("nom", ["telephone-x", "OU=serveur-g,CN=telephone-x", "CN=telephone-x"])
def test_un_telephone_sous_un_autre_nom_n_est_ni_present_ni_lu(nom):
    """Le CN seul, son ancien sujet, ne donne rien : cette écoute ne dit pas quelle autorité l'a donné."""
    g = Guichet()
    g.lire(reseau.PRESENCE + nom, "1 pris")
    assert g.lire(reseau.MONTEE + nom, "m") == [] and not (g.traites or g.renvois or g.s._presents or g.s._annonces)


def test_une_voisine_recoit_pris_par_le_lien_ouvert_vers_elle():
    g = Guichet()
    dits = g.lire(reseau.DESCENTE + "passerelle-1", "m", g.voisin)
    assert g.traites == ["passerelle-2"] and dits == [("passerelle-2", reseau.MONTEE + "passerelle-1", x) for x in ("avis", "pris")]
