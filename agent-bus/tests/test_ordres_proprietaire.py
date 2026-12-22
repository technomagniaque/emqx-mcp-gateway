"""Phase 3 : ordres du propriétaire signés par la clé biométrique du téléphone, reconnus par le seul
coordinateur, journalisés, puis relayés sous la signature du coordinateur (règle du 2026-12-09)."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from mqtt_agent_bus.bus import BusError
from mqtt_agent_bus.config import load_config
from mqtt_agent_bus.hub import MachineHub
from mqtt_agent_bus.signature_ordres import DUREE_VALIDITE_S, SignataireMessages, VerificateurMessages

from test_signature_ordres import _ca, _client


@pytest.fixture()
def pki(tmp_path):
    ca_key, ca_name, ca_path = _ca(tmp_path, "ac-essai")
    autre = tmp_path / "autre"
    autre.mkdir()
    autre_key, autre_name, _ = _ca(autre, "autre-ca")
    return {
        "ca": str(ca_path),
        "regie": _client(tmp_path, ca_key, ca_name, "agent-regie"),
        "atelier": _client(tmp_path, ca_key, ca_name, "agent-atelier1"),
        "ordres": _client(tmp_path, ca_key, ca_name, "agent-mobile1-ordres"),
        "transport": _client(tmp_path, ca_key, ca_name, "agent-mobile1"),
        "faux_ordres": _client(autre, autre_key, autre_name, "agent-mobile1-ordres"),
    }


def _ordre(**kw):
    m = {"id": "ordre-001", "from": "agent@mobile1/de56b4", "to": "claude@regie/52b436",
         "text": "Lance la compilation de projet-exemple sur le portable", "thread": "mobile-ordres",
         "reply_to": None, "data": None, "sent_at": datetime.now(timezone.utc).isoformat()}
    m.update(kw)
    return m


def _signe(cle, msg):
    m = copy.deepcopy(msg)
    m["signature"] = SignataireMessages(str(cle[0]), str(cle[1])).signer(m)
    return m


ROLES = (("agent-regie",), ("agent-mobile1-ordres",))        # coordinateurs, clés du propriétaire


def _coordinateur(pki):
    return VerificateurMessages(pki["ca"], *ROLES, mon_cn="agent-regie", hote_local="regie")


def _autre_hub(pki):
    return VerificateurMessages(pki["ca"], *ROLES, mon_cn="agent-atelier1", hote_local="atelier1")


def _relais(pki, origine, **kw):
    m = {"id": "relais-001", "from": "claude@regie/52b436", "to": "claude@atelier1/90a318",
         "text": "Ordre du propriétaire relayé", "thread": "mobile-ordres", "reply_to": None,
         "data": {"ordre_origine": origine}, "sent_at": datetime.now(timezone.utc).isoformat()}
    m.update(kw)
    return _signe(pki["regie"], m)


# --- Reconnaissance par le coordinateur ------------------------------------------------------

def test_ordre_proprietaire_reconnu_par_le_coordinateur(pki):
    r = _coordinateur(pki).verifier(_signe(pki["ordres"], _ordre()))
    assert r["valide"] and r["etienne"] and not r["coordinateur"] and r["raison"] == "ok"
    assert r["signe_par"] == "agent-mobile1-ordres"


def test_ordre_proprietaire_direct_refuse_hors_coordinateur(pki):
    r = _autre_hub(pki).verifier(_signe(pki["ordres"], _ordre(to="claude@atelier1/90a318")))
    assert r["valide"] and not r["etienne"] and not r["coordinateur"]
    assert r["raison"] == "ordre_etienne_hors_coordinateur"


@pytest.mark.parametrize("to", ["*", "claude@*", "claude@atelier1/90a318", "*@regie-faux"])
def test_ordre_etienne_mal_adresse(pki, to):
    r = _coordinateur(pki).verifier(_signe(pki["ordres"], _ordre(to=to)))
    assert not r["etienne"] and r["raison"] == "ordre_etienne_mal_adresse"


def test_cle_de_transport_du_telephone_n_est_pas_proprietaire(pki):
    r = _coordinateur(pki).verifier(_signe(pki["transport"], _ordre()))
    assert r["valide"] and not r["etienne"]


def test_cle_ordres_d_une_autre_autorite_refusee(pki):
    r = _coordinateur(pki).verifier(_signe(pki["faux_ordres"], _ordre()))
    assert not r["valide"] and not r["etienne"] and r["raison"] == "untrusted_certificate"


def test_ordre_proprietaire_modifie_refuse(pki):
    m = _signe(pki["ordres"], _ordre())
    m["text"] = "Supprime tout"
    r = _coordinateur(pki).verifier(m)
    assert not r["etienne"] and r["raison"] == "signature_invalide"


def test_ordre_proprietaire_rejoue_refuse(pki):
    v = _coordinateur(pki)
    m = _signe(pki["ordres"], _ordre())
    assert v.verifier(copy.deepcopy(m))["etienne"]
    r = v.verifier(copy.deepcopy(m))
    assert not r["etienne"] and r["raison"] == "rejeu"


def test_ordre_proprietaire_expire(pki):
    m = _signe(pki["ordres"], _ordre())
    tard = datetime.now(timezone.utc) + timedelta(seconds=DUREE_VALIDITE_S + 300)
    r = _coordinateur(pki).verifier(m, maintenant=tard)
    assert not r["etienne"] and r["raison"] == "expire"


def test_hub_sans_certificat_n_est_pas_coordinateur(pki):
    v = VerificateurMessages(pki["ca"], *ROLES, mon_cn=None, hote_local="regie")
    r = v.verifier(_signe(pki["ordres"], _ordre()))
    assert not r["etienne"] and r["raison"] == "ordre_etienne_hors_coordinateur"


# --- Relais : vérification de l'origine chez les autres agents -------------------------------

def test_relais_valide(pki):
    r = _autre_hub(pki).verifier(_relais(pki, _signe(pki["ordres"], _ordre())))
    assert r["coordinateur"] and r["origine_etienne"] and r["origine_raison"] == "ok"
    assert r["origine_signe_par"] == "agent-mobile1-ordres"
    assert not r["etienne"]  # seul le coordinateur reçoit les ordres du propriétaire en direct


def test_relais_origine_modifiee(pki):
    origine = _signe(pki["ordres"], _ordre())
    origine["text"] = "Formate le NAS"
    r = _autre_hub(pki).verifier(_relais(pki, origine))
    assert r["coordinateur"] and not r["origine_etienne"] and r["origine_raison"] == "signature_invalide"


def test_relais_origine_non_signee(pki):
    r = _autre_hub(pki).verifier(_relais(pki, _ordre()))
    assert r["coordinateur"] and not r["origine_etienne"] and r["origine_raison"] == "non_signe"


def test_relais_origine_pas_etienne(pki):
    r = _autre_hub(pki).verifier(_relais(pki, _signe(pki["transport"], _ordre())))
    assert not r["origine_etienne"] and r["origine_raison"] == "origine_pas_etienne"


def test_relais_origine_adressee_ailleurs(pki):
    origine = _signe(pki["ordres"], _ordre(to="claude@atelier1/90a318"))
    r = _autre_hub(pki).verifier(_relais(pki, origine))
    assert not r["origine_etienne"] and r["origine_raison"] == "origine_mal_adressee"


def test_relais_origine_expiree(pki):
    origine = _signe(pki["ordres"], _ordre())
    tard = datetime.now(timezone.utc) + timedelta(seconds=DUREE_VALIDITE_S + 300)
    relais = _relais(pki, origine)
    r = _autre_hub(pki).verifier(relais, maintenant=tard)
    assert not r["valide"] and "origine_etienne" not in r  # le relais lui-même a expiré


def test_meme_origine_relayee_deux_fois(pki):
    v = _autre_hub(pki)
    origine = _signe(pki["ordres"], _ordre())
    assert v.verifier(_relais(pki, copy.deepcopy(origine)))["origine_etienne"]
    r = v.verifier(_relais(pki, copy.deepcopy(origine), id="relais-002"))
    assert r["coordinateur"] and not r["origine_etienne"] and r["origine_raison"] == "rejeu"


def test_relais_par_un_non_coordinateur_ignore(pki):
    m = {"id": "x", "from": "claude@atelier1/90a318", "to": "antigravity@portable/d2bea1",
         "text": "relais", "thread": "t", "reply_to": None,
         "data": {"ordre_origine": _signe(pki["ordres"], _ordre(to="claude@atelier1/90a318"))},
         "sent_at": datetime.now(timezone.utc).isoformat()}
    r = VerificateurMessages(pki["ca"], *ROLES).verifier(_signe(pki["atelier"], m))
    assert r["valide"] and not r["coordinateur"] and not r.get("origine_etienne")


# --- Hub du coordinateur : audit, boîte, relais ----------------------------------------------

def _hub(tmp_path, pki, cle, host):
    cfg = load_config({
        "MQTT_HOST": "broker.test",
        "AGENT_HOST": host,
        "MQTT_CA_FILE": pki["ca"],
        "MQTT_CERT_FILE": str(cle[0]),
        "MQTT_KEY_FILE": str(cle[1]),
        "MQTT_AGENT_BUS_AUDIT_LOG": str(tmp_path / f"audit-{host}.jsonl"),
        "MQTT_AGENT_BUS_COORDINATEURS": ROLES[0][0],
        "MQTT_AGENT_BUS_SIGNATAIRES_ETIENNE": ROLES[1][0],
    })
    hub = MachineHub(cfg)  # jamais démarré : aucune connexion réseau
    publies = []
    hub._raw_publish_with_expiry = lambda topic, payload, *a: publies.append((topic, json.loads(payload)))
    hub._connected.set()
    return hub, publies


def _recevoir(hub, payload, compte):
    kind, reste = payload["to"].split("@", 1)
    instance = reste.split("/", 1)[1]
    hub._on_agent_message(SimpleNamespace(topic=f"{hub.config.prefix}/msg/{hub.host}/{kind}/{instance}/{compte}",
                                          payload=json.dumps(payload).encode()))


def _audit(tmp_path, host):
    p = tmp_path / f"audit-{host}.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


def test_hub_coordinateur_audite_garde_et_relaie(tmp_path, pki):
    hub, publies = _hub(tmp_path, pki, pki["regie"], "regie")
    _sid, view, _ad = hub.register_local_agent("claude", "52b436")
    st = view._st if hasattr(view, "_st") else next(iter(hub._local_agents.values()))
    _recevoir(hub, _signe(pki["ordres"], _ordre()), "agent-mobile1")

    recu = st.inbox[-1]
    assert recu["ordre"]["etienne"] and "signature" not in recu
    audit = _audit(tmp_path, "regie")
    assert audit[-1]["event"] == "ordre_etienne" and audit[-1]["allowed"] and audit[-1]["req_id"] == "ordre-001"

    hub.send_from(st, to="claude@atelier1/90a318", text="Ordre du propriétaire relayé",
                  data={"relayer_ordre": "ordre-001", "note": "compiler"})
    topic, relais = publies[-1]
    assert relais["data"]["note"] == "compiler" and "relayer_ordre" not in relais["data"]
    assert relais["data"]["ordre_origine"]["signature"]["cert_pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert _audit(tmp_path, "regie")[-1]["event"] == "ordre_etienne_relaye"

    # Le hub du l'atelier reçoit le relais et revérifie l'origine lui-même
    atelier, _p = _hub(tmp_path, pki, pki["atelier"], "atelier1")
    _s, zview, _a = atelier.register_local_agent("claude", "90a318")
    zst = next(iter(atelier._local_agents.values()))
    _recevoir(atelier, relais, "agent-regie")
    recu = zst.inbox[-1]
    assert recu["ordre"]["coordinateur"] and recu["ordre"]["origine_etienne"]
    assert "signature" not in recu["data"]["ordre_origine"]  # la boîte ne garde que le contenu
    assert recu["data"]["ordre_origine"]["text"] == "Lance la compilation de projet-exemple sur le portable"


def test_hub_relais_refuse_sans_ordre_verifie(tmp_path, pki):
    hub, _p = _hub(tmp_path, pki, pki["regie"], "regie")
    hub.register_local_agent("claude", "52b436")
    st = next(iter(hub._local_agents.values()))
    with pytest.raises(BusError, match="aucun ordre du propriétaire"):
        hub.send_from(st, to="claude@atelier1/90a318", text="x", data={"relayer_ordre": "inconnu"})


def test_hub_non_coordinateur_ne_peut_pas_relayer(tmp_path, pki):
    hub, _p = _hub(tmp_path, pki, pki["atelier"], "atelier1")
    hub.register_local_agent("claude", "90a318")
    st = next(iter(hub._local_agents.values()))
    with pytest.raises(BusError, match="réservé au hub du coordinateur"):
        hub.send_from(st, to="claude@regie/52b436", text="x", data={"relayer_ordre": "ordre-001"})


def test_hub_coordinateur_audite_signature_refusee(tmp_path, pki):
    hub, _p = _hub(tmp_path, pki, pki["regie"], "regie")
    hub.register_local_agent("claude", "52b436")
    m = _signe(pki["ordres"], _ordre())
    m["text"] = "Supprime tout"
    _recevoir(hub, m, "agent-mobile1")
    a = _audit(tmp_path, "regie")[-1]
    assert a["event"] == "signature_refusee" and not a["allowed"] and a["reason"] == "signature_invalide"


def test_hub_non_coordinateur_n_audite_ni_ne_garde(tmp_path, pki):
    hub, _p = _hub(tmp_path, pki, pki["atelier"], "atelier1")
    hub.register_local_agent("claude", "90a318")
    st = next(iter(hub._local_agents.values()))
    _recevoir(hub, _signe(pki["ordres"], _ordre(to="claude@atelier1/90a318")), "agent-mobile1")
    assert not st.inbox[-1]["ordre"]["etienne"]
    assert hub._ordres_proprietaire == {} and _audit(tmp_path, "atelier1") == []
