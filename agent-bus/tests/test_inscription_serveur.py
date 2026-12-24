"""Serveur HTTPS d'inscription, joint par de vraies connexions TLS sur la machine locale (IPv4 et IPv6)."""
from __future__ import annotations

import base64
import http.client
import json
import logging
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

import inscription_outils
from federation_outils import Autorite, pem_cle
from inscription_outils import ZONE, Essai
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.inscription import serveur as srv
from mqtt_agent_bus.inscription.autorite import AutoriteAppareils
from mqtt_agent_bus.inscription.service import signer_recuperation


@pytest.fixture
def e(monkeypatch):
    return Essai()


@pytest.fixture
def lancer(e, tmp_path):
    ouverts = []

    def faire(hote="::", **kw):
        autorite = AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle))
        cert, cle = autorite.emettre_serveur(["localhost", "127.0.0.1", "::1"], MAINTENANT())
        (tmp_path / "tls.pem").write_text(cert)
        (tmp_path / "tls.key").write_text(cle)
        s = srv.Serveur((hote, 0), e.service, srv.contexte_tls(tmp_path / "tls.pem", tmp_path / "tls.key", e.appareils.pem),
                        **{"horloge": MAINTENANT, **kw})
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        ouverts.append(s)
        return s
    yield faire
    for s in ouverts:
        s.shutdown()
        s.server_close()


def MAINTENANT():
    return inscription_outils.MAINTENANT


def client_tls(e, cert=None, tmp=None, version=None):
    c = ssl.create_default_context(cadata=e.appareils.pem)
    c.verify_flags &= ~ssl.VERIFY_X509_STRICT
    if version:
        c.minimum_version, c.maximum_version = ssl.TLSVersion.TLSv1_2, version
    if cert:
        (tmp / "c.pem").write_text(cert[0])
        (tmp / "c.key").write_bytes(cert[1] if isinstance(cert[1], bytes) else cert[1].encode())
        c.load_cert_chain(tmp / "c.pem", tmp / "c.key")
    return c


def appeler(s, ctx, chemin, corps, hote="127.0.0.1", methode="POST", entetes=None):
    c = http.client.HTTPSConnection(hote, s.server_address[1], context=ctx, timeout=10)
    try:
        c.request(methode, chemin, corps.encode(), {"Content-Type": "application/json", **(entetes or {})})
        r = c.getresponse()
        return r.status, json.loads(r.read()), dict(r.getheaders())
    finally:
        c.close()


OUVRIR, INSCRIRE, RENOUVELER, CREER, RECUPERER = ("/v1/invitation/ouvrir", "/v1/invitation/inscrire", "/v1/renouveler",
                                                  "/v1/invitation/creer", "/v1/invitation/recuperer")


def attendre(condition):
    fin = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < fin, "condition jamais remplie"
        time.sleep(0.01)


def corps_ouvrir(code="ZZZZ"):
    return l.ecrire_json({"v": 2, "id": code[:4], "nonce": base64.b64encode(b"n" * 32).decode()})


@pytest.fixture(autouse=True)
def horloge_reelle(monkeypatch):
    """OpenSSL juge les dates avec l'heure de la machine : tout l'essai s'y place."""
    import attestation_outils
    import federation_outils
    maintenant = datetime.now(timezone.utc).replace(microsecond=0)
    for m in (federation_outils, inscription_outils, attestation_outils):
        if hasattr(m, "MAINTENANT"):
            monkeypatch.setattr(m, "MAINTENANT", maintenant)


@pytest.mark.parametrize("hote", ["127.0.0.1", "::1"])
def test_parcours_complet_en_tls(e, lancer, tmp_path, hote):
    s, ctx, quand = lancer(), client_tls(e), MAINTENANT()
    statut, i, entetes = appeler(s, ctx, CREER, e.demande(quand=quand), hote)
    assert statut == 200 and entetes["Cache-Control"] == "no-store"
    demande = signer_recuperation(l.ecrire_json({"v": 1, "zone": ZONE, "invitation": e.code[:4], "emis": l.ecrire_date(quand)}), e.controleur)
    assert appeler(s, ctx, RECUPERER, demande, hote)[0] == 409
    requete = e.requete(e.code, e.corps_telephone(e.ouvrir(e.code, quand)))
    statut, r, _ = appeler(s, ctx, INSCRIRE, requete, hote)
    assert statut == 200 and r["machine"] == "mobile-a1"
    recu = json.loads(requete)
    assert appeler(s, ctx, RECUPERER, demande, hote)[:2] == (200, {"corps": recu["corps"], "temoin": recu["temoin"]})
    mtls = client_tls(e, (r["certificats"]["tls"], pem_cle(e.cle_tls)), tmp_path)
    statut, n, _ = appeler(s, mtls, RENOUVELER, '{"roles":["tls","ordres"]}', hote)
    assert statut == 200 and n["certificats"] == r["certificats"]


def test_renouveler_exige_un_certificat_de_cette_autorite(e, lancer, tmp_path):
    s = lancer()
    assert appeler(s, client_tls(e), RENOUVELER, '{"roles":["tls"]}')[:2] == (
        403, {"erreur": "appareil_revoque", "message": srv.SANS_CERTIFICAT})
    intrus = e.autre.signataire("telephone-mobile-a1")
    with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
        appeler(s, client_tls(e, (intrus.cert_pem, intrus.cle_pem), tmp_path), RENOUVELER, '{"roles":["tls"]}')


def test_tls_1_3_seulement(e, lancer):
    s = lancer()
    with pytest.raises((ssl.SSLError, ConnectionError)):
        appeler(s, client_tls(e, version=ssl.TLSVersion.TLSv1_2), OUVRIR, corps_ouvrir())


@pytest.mark.parametrize("methode,chemin,entetes,statut", [
    ("GET", OUVRIR, {}, 405), ("PUT", OUVRIR, {}, 405), ("POST", "/", {}, 404), ("POST", OUVRIR + "/", {}, 404),
    ("POST", OUVRIR + "?x=1", {}, 404), ("POST", OUVRIR, {"Content-Type": "text/plain"}, 400),
    ("POST", OUVRIR, {"Origin": "https://site.example"}, 400), ("POST", OUVRIR, {"Transfer-Encoding": "chunked"}, 400),
    ("POST", OUVRIR, {"Content-Length": "-1"}, 400), ("POST", OUVRIR, {"Content-Length": "65537"}, 413),
    ("POST", OUVRIR, {"Content-Length": "٣"}, 400)])
def test_requete_http_refusee(e, lancer, methode, chemin, entetes, statut):
    s = lancer()
    entetes = {k: v.encode() for k, v in entetes.items()}
    r = appeler(s, client_tls(e), chemin, corps_ouvrir(), methode=methode, entetes=entetes)
    assert r[0] == statut and r[1]["erreur"] == "requete_invalide"


@pytest.mark.parametrize("corps", ["", "[]", "{", '{"v":2}', '{"v":2,"v":2}'])
def test_corps_refuse(e, lancer, corps):
    statut, r, _ = appeler(lancer(), client_tls(e), OUVRIR, corps)
    assert (statut, r["erreur"]) == (400, "requete_invalide")


def test_code_http_par_refus(e, lancer):
    s = lancer()
    assert appeler(s, client_tls(e), OUVRIR, corps_ouvrir())[0] == 404
    i = e.inviter(quand=MAINTENANT())
    faux = e.requete(i["code"][:5] + "ZZZZ-ZZZZ-ZZZZ", {"id": i["code"][:4]})
    assert appeler(s, client_tls(e), INSCRIRE, faux)[:2] == (
        403, {"erreur": "preuve_invalide", "message": "le code d'invitation ne correspond pas"})


def test_panne_interne_sans_detail(e, lancer, monkeypatch, caplog):
    def casse(*_):
        raise RuntimeError("chemin /secret/interne")
    monkeypatch.setattr(e.service, "ouvrir", casse)
    with caplog.at_level(logging.ERROR):
        statut, r, _ = appeler(lancer(), client_tls(e), OUVRIR, corps_ouvrir())
    assert statut == 500 and r["erreur"] == "erreur_interne" and "secret" not in json.dumps(r)
    assert "RuntimeError" in caplog.text


def test_journal_sans_code_ni_preuve(e, lancer, caplog):
    i = e.inviter(quand=MAINTENANT())
    with caplog.at_level(logging.DEBUG):
        s = lancer()
        appeler(s, client_tls(e), OUVRIR, corps_ouvrir(i["code"]))
        appeler(s, client_tls(e), INSCRIRE, e.requete(i["code"][:5] + "ZZZZ-ZZZZ-ZZZZ", {"id": i["code"][:4]}))
    assert "preuve_invalide" in caplog.text and "ZZZZ" not in caplog.text and i["code"][5:9] not in caplog.text


@pytest.mark.parametrize("brut", [b"BREW /v1/renouveler HTTP/1.1\r\n\r\n", b"n'importe quoi\r\n\r\n",
                                  b"POST /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n",
                                  b"POST /v1/renouveler HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
                                  b"Content-Length: 3\r\n\r\n{}", b"POST /v1/renouveler HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"])
def test_requete_illisible(e, lancer, brut):
    s = lancer()
    with client_tls(e).wrap_socket(socket.create_connection(("127.0.0.1", s.server_address[1])), server_hostname="127.0.0.1") as c:
        c.settimeout(10)
        c.sendall(brut)
        tete, _, corps = b"".join(iter(lambda: c.recv(65536), b"")).partition(b"\r\n\r\n")
    assert json.loads(corps)["erreur"] == "requete_invalide" and b"BREW" not in tete + corps and b"Python" not in tete


def test_corps_plus_court_qu_annonce(e, lancer, monkeypatch):
    """Jamais jugé à moitié : la connexion est fermée sans réponse."""
    s, juges = lancer(), []
    monkeypatch.setattr(e.service, "ouvrir", lambda *a: juges.append(a) or {})
    with client_tls(e).wrap_socket(socket.create_connection(("127.0.0.1", s.server_address[1])), server_hostname="127.0.0.1") as c:
        c.sendall(b"POST /v1/invitation/ouvrir HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{}")
    attendre(lambda: not s._places._prises)
    assert juges == []


def test_une_adresse_ne_prend_pas_toutes_les_places(e, lancer):
    s = lancer(connexions=8, delai=5.0)
    muets = [socket.create_connection(("127.0.0.1", s.server_address[1])) for _ in range(6)]
    assert appeler(s, client_tls(e), OUVRIR, corps_ouvrir(), "::1")[0] == 404
    assert s._places._prises["127.0.0.1"] == 2
    [m.close() for m in muets]


def test_echange_de_cles_hybride(e, lancer):
    """Post-quantique : OpenSSL 3.5 le négocie d'office entre deux versions récentes."""
    s = lancer()
    sortie = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{s.server_address[1]}", "-brief"], input=b"",
                            capture_output=True, timeout=10).stderr
    assert b"X25519MLKEM768" in sortie


@pytest.mark.parametrize("nom", ["", "*.example", "a b", "-x.example", "é.example", "a..b", "x\n.example"])
def test_nom_de_serveur_refuse(e, nom):
    with pytest.raises(ValueError):
        AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle)).emettre_serveur([nom], MAINTENANT())


def test_certificat_du_serveur_n_est_pas_un_membre(e):
    pem = AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle)).emettre_serveur(["passerelle.example"], MAINTENANT())[0]
    with pytest.raises(ErreurFederation):
        e.confiance.verifier(pem, inscription_outils.ORG, MAINTENANT())


def test_debit_limite(e, lancer):
    s = lancer(limite=srv.Limite(par_adresse=3, globale=100))
    codes = [appeler(s, client_tls(e), OUVRIR, corps_ouvrir())[:2] for _ in range(4)]
    assert [c for c, _ in codes] == [404, 404, 404, 429] and codes[-1][1]["erreur"] == "trop_de_demandes"
    assert appeler(s, client_tls(e), OUVRIR, corps_ouvrir(), "::1")[0] == 404      # autre adresse


def test_limite_par_prefixe_puis_recharge():
    t = [0.0]
    x = srv.Limite(par_adresse=2, globale=5, periode=60, temps=lambda: t[0])
    assert [x.permet("2001:db8::1"), x.permet("2001:db8::ffff"), x.permet("2001:db8::2")] == [True, True, False]
    assert x.permet("2001:db8:0:1::1")
    assert [x.permet("192.0.2.1"), x.permet("::ffff:192.0.2.1"), x.permet("192.0.2.1")] == [True, True, False]
    assert not x.permet("192.0.2.9")                                              # limite globale
    t[0] = 30
    assert x.permet("2001:db8::1") and not x.permet("2001:db8::1")


def test_limite_par_site_ipv6():
    """Un abonné reçoit souvent un /56 ou un /48, donc des centaines de /64 : il ne vide pas la limite de tous."""
    x = srv.Limite(par_adresse=5, par_site=20, globale=100, temps=lambda: 0.0)
    assert sum(x.permet(f"2001:db8:7:{n:x}::1") for n in range(1000)) == 20
    assert x.permet("2001:db8:8::1") and x.permet("192.0.2.1")
    assert sum(x.permet("192.0.2.77") for _ in range(50)) == 5 and x.permet("192.0.2.78")      # IPv4 : pas de site


def test_renouvellement_possible_pendant_une_attaque(e, lancer, tmp_path):
    s = lancer(limite=srv.Limite(par_adresse=2, globale=2))
    i = e.inviter()
    r = e.inscrire(i["code"])
    codes = [appeler(s, client_tls(e), OUVRIR, corps_ouvrir())[0] for _ in range(3)]
    assert codes == [404, 404, 429]
    mtls = client_tls(e, (r["certificats"]["tls"], pem_cle(e.cle_tls)), tmp_path)
    assert appeler(s, mtls, RENOUVELER, '{"roles":["tls"]}')[0] == 200


def test_un_membre_n_use_que_sa_propre_limite(e, lancer, tmp_path):
    s = lancer(limite_membres=srv.Limite(par_adresse=2, globale=100))
    contextes = []
    for nom in ("mobile-a1", "mobile-a2"):
        r = e.inscrire(e.inviter(identifiant=nom)["code"])
        dossier = tmp_path / nom
        dossier.mkdir()
        contextes.append(client_tls(e, (r["certificats"]["tls"], pem_cle(e.cle_tls)), dossier))
    assert [appeler(s, contextes[0], RENOUVELER, '{"roles":["tls"]}')[0] for _ in range(3)] == [200, 200, 429]
    assert appeler(s, contextes[1], RENOUVELER, '{"roles":["tls"]}')[0] == 200
    assert appeler(s, client_tls(e), OUVRIR, corps_ouvrir())[0] == 404


def test_places_par_site():
    p = srv.Places(64)
    prises = [n for n in range(100) if p.prendre(f"2001:db8:7:{n:x}::1")]
    assert len(prises) == 16 and p.prendre("2001:db8:8::1")
    assert sum(p.prendre("2001:db8:9::1") for _ in range(100)) == 8                   # un seul /64 n'occupe pas tout son /48
    assert sum(p.prendre("192.0.2.1") for _ in range(100)) == 16
    for n in prises:
        p.rendre(f"2001:db8:7:{n:x}::1")
    assert p.prendre("2001:db8:7::1") and sum(p.prendre(f"198.51.100.{n}") for n in range(200)) == 64 - 1 - 8 - 16 - 1
    assert all(srv.Places(1).prendre(a) for a in ("::1", "192.0.2.1"))


def test_limite_memoire_bornee():
    t = [0.0]
    x = srv.Limite(par_adresse=2, globale=10**9, periode=60, temps=lambda: t[0], max_adresses=100)
    for n in range(500):
        x.permet(f"2001:db8:0:{n:x}::1")
    assert len(x) <= 100


def test_une_adresse_refusee_n_use_pas_la_limite_globale():
    x = srv.Limite(par_adresse=1, globale=3, temps=lambda: 0.0)
    x.permet("192.0.2.1")
    assert not any(x.permet("192.0.2.1") for _ in range(10))
    assert x.permet("192.0.2.2") and x.permet("192.0.2.3") and not x.permet("192.0.2.4")


def test_connexion_lente_coupee_sans_bloquer_les_autres(e, lancer):
    s = lancer(delai=1.0)
    muet = socket.create_connection(("127.0.0.1", s.server_address[1]))            # n'entame même pas le TLS
    lent = client_tls(e).wrap_socket(socket.create_connection(("127.0.0.1", s.server_address[1])), server_hostname="127.0.0.1")
    debut = time.monotonic()
    assert appeler(s, client_tls(e), OUVRIR, corps_ouvrir())[0] == 404
    assert time.monotonic() - debut < 0.9
    lent.settimeout(5)
    with pytest.raises(OSError):                                                   # goutte à goutte : le délai est total
        for _ in range(60):
            lent.sendall(b"P")
            time.sleep(0.05)
        if lent.recv(1) == b"":
            raise ConnectionError
    muet.settimeout(5)
    assert muet.recv(1) == b""
    muet.close()
    lent.close()


def test_connexions_simultanees_bornees(e, lancer):
    s = lancer(delai=3.0, connexions=2)
    muets = [socket.create_connection(("127.0.0.1", s.server_address[1])) for _ in range(2)]
    time.sleep(0.2)
    with pytest.raises((OSError, http.client.HTTPException)):
        appeler(s, client_tls(e), OUVRIR, corps_ouvrir())
    [m.close() for m in muets]
    fin = time.monotonic() + 5
    while time.monotonic() < fin:
        try:
            assert appeler(s, client_tls(e), OUVRIR, corps_ouvrir())[0] == 404
            return
        except (OSError, http.client.HTTPException):
            time.sleep(0.05)
    pytest.fail("les places ne sont pas rendues")


def test_certificat_du_serveur(e):
    from mqtt_agent_bus.federation.certificats import lire_certificat
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    a = AutoriteAppareils(e.appareils.pem, pem_cle(e.appareils.cle))
    c = lire_certificat(a.emettre_serveur(["passerelle.example", "2001:db8::1"], MAINTENANT())[0])
    noms = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert noms.get_values_for_type(x509.DNSName) == ["passerelle.example"]
    assert [str(x) for x in noms.get_values_for_type(x509.IPAddress)] == ["2001:db8::1"]
    assert list(c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    assert c.not_valid_after_utc - MAINTENANT() == timedelta(days=90)


def test_certificat_de_l_ancienne_autorite_admis_pendant_le_passage(e, tmp_path):
    """Le service est passé à l'autorité suivante ; un appareil se renouvelle encore avec le certificat de la première."""
    suivante = Autorite("appareils a, suivante")
    texte = json.loads(e.texte_confiance)
    texte["organisations"][inscription_outils.ORG]["ac_appareils_pem"] += suivante.pem
    e.texte_confiance = json.dumps(texte)
    e.confiance = type(e.confiance).lire(e.texte_confiance)
    certificat = e.inscrire(e.inviter()["code"])["certificats"]["tls"]
    e.appareils = suivante
    e.service = e.demarrer()
    cert, cle = AutoriteAppareils(suivante.pem, pem_cle(suivante.cle)).emettre_serveur(["127.0.0.1"], MAINTENANT())
    (tmp_path / "tls.pem").write_text(cert)
    (tmp_path / "tls.key").write_text(cle)
    s = srv.Serveur(("::", 0), e.service, srv.contexte_tls(tmp_path / "tls.pem", tmp_path / "tls.key",
                                                          e.confiance.pem_des_appareils(inscription_outils.ORG)), horloge=MAINTENANT)
    threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        code, r, _ = appeler(s, client_tls(e, (certificat, pem_cle(e.cle_tls)), tmp_path), "/v1/renouveler", '{"roles":["tls"]}')
    finally:
        s.shutdown()
        s.server_close()
    assert code == 200 and r["certificats"]["tls"] == certificat
