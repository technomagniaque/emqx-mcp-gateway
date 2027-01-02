"""Attestation de clé Android : cas permis et hostiles, sur des chaînes synthétiques."""
from __future__ import annotations

import random
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import attestation_outils as o
from federation_outils import MAINTENANT
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.inscription import attestation as aa

T = o.Telephone()
VIDE = {"entries": {}}


def politique(niveaux=(aa.STRONGBOX, aa.TEE), empreintes=(o.EMPREINTE, o.AUTRE_EMPREINTE)):
    return aa.Politique({o.PAQUET: frozenset(empreintes)}, frozenset(niveaux))


def verifier(pem, role="tls", *, statut=VIDE, defi=o.DEFI, racines=None, **kw):
    return aa.verifier_android(pem, role, defi=defi, politique=politique(**kw), racines=racines or [T.racine], statut=statut,
                       maintenant=MAINTENANT)


def refuse(pem, texte, role="tls", **kw):
    with pytest.raises(ErreurFederation) as e:
        verifier(pem, role, **kw)
    assert e.value.code == "attestation_refusee" and texte in e.value.message, e.value


@pytest.mark.parametrize("role", ["tls", "ordres"])
@pytest.mark.parametrize("niveau,nom", [(aa.STRONGBOX, "strongbox"), (aa.TEE, "tee")])
def test_cle_acceptee(role, niveau, nom):
    a = verifier(T.chaine(o.description(role, niveau=niveau)), role)
    assert a.cle == T.cle.public_key() and a.niveau == nom


def test_seconde_empreinte_de_signature_acceptee():
    """Changement de clé de signature de l'application : l'ancienne et la nouvelle sont admises ensemble."""
    verifier(T.chaine(o.description(application=o.identite(empreintes=[o.AUTRE_EMPREINTE]))))
    verifier(T.chaine(o.description(application=o.identite(empreintes=[o.EMPREINTE, o.AUTRE_EMPREINTE]))))


def test_strongbox_exige_par_l_organisation():
    verifier(T.chaine(o.description()), niveaux=[aa.STRONGBOX])
    refuse(T.chaine(o.description(niveau=aa.TEE)), "niveau matériel", niveaux=[aa.STRONGBOX])


@pytest.mark.parametrize("niveaux", [(), (aa.LOGICIEL,), (aa.LOGICIEL, aa.TEE)])
def test_politique_sans_materiel_impossible(niveaux):
    with pytest.raises(ValueError):
        politique(niveaux)


@pytest.mark.parametrize("applications", [{}, {o.PAQUET: frozenset()}, {o.PAQUET: frozenset({"5A" * 32})}])
def test_politique_sans_application_epinglee_impossible(applications):
    with pytest.raises(ValueError):
        aa.Politique(applications, frozenset({aa.TEE}))


REFUS = {
    "logicielle": ({"niveau": aa.LOGICIEL}, "niveau matériel"),
    "cle_logicielle_attestee_par_le_materiel": ({"niveau_cle": aa.LOGICIEL}, "niveau matériel"),
    "niveaux_differents": ({"niveau_cle": aa.TEE}, "niveau matériel"),
    "autre_defi": ({"defi": b"\x01" * 32}, "défi"),
    "defi_vide": ({"defi": b""}, "défi"),
    "deverrouille": ({"ajouter": {aa.TAG_ROOT_OF_TRUST: o.racine_de_confiance(verrouille=False)}}, "démarrage"),
    "demarrage_auto_signe": ({"ajouter": {aa.TAG_ROOT_OF_TRUST: o.racine_de_confiance(etat=1)}}, "démarrage"),
    "demarrage_non_verifie": ({"ajouter": {aa.TAG_ROOT_OF_TRUST: o.racine_de_confiance(etat=2)}}, "démarrage"),
    "demarrage_absent": ({"retirer": [aa.TAG_ROOT_OF_TRUST]}, "démarrage"),
    "demarrage_tronque": ({"ajouter": {aa.TAG_ROOT_OF_TRUST: o.suite(o.octets(b""))}}, "illisible"),
    "importee": ({"ajouter": {aa.TAG_ORIGIN: o.entier(2)}}, "générée"),
    "origine_absente": ({"retirer": [aa.TAG_ORIGIN]}, "générée"),
    "courbe_p384": ({"ajouter": {aa.TAG_EC_CURVE: o.entier(2)}}, "P-256"),
    "algorithme_rsa": ({"ajouter": {aa.TAG_ALGORITHM: o.entier(1)}}, "P-256"),
    "taille_384": ({"ajouter": {aa.TAG_KEY_SIZE: o.entier(384)}}, "P-256"),
    "usage_chiffrement": ({"ajouter": {aa.TAG_PURPOSE: o.ensemble(o.entier(2), o.entier(6))}}, "usages"),
    "usage_sans_signature": ({"ajouter": {aa.TAG_PURPOSE: o.ensemble(o.entier(3))}}, "usages"),
    "tls_sans_digest_none": ({"ajouter": {aa.TAG_DIGEST: o.ensemble(o.entier(4))}}, "condensés"),
    "condense_en_trop": ({"ajouter": {aa.TAG_DIGEST: o.ensemble(o.entier(0), o.entier(2), o.entier(4))}}, "condensés"),
    "tls_avec_authentification": ({"retirer": [aa.TAG_NO_AUTH_REQUIRED]}, "arrière-plan"),
    "autre_application": ({"application": o.identite(["org.exemple.intrus"])}, "application"),
    "deux_applications": ({"application": o.identite([o.PAQUET, "org.exemple.intrus"])}, "application"),
    "autre_signature": ({"application": o.identite(empreintes=["ab" * 32])}, "signature"),
    "signature_connue_et_inconnue": ({"application": o.identite(empreintes=[o.EMPREINTE, "ab" * 32])}, "signature"),
    "aucune_signature": ({"application": o.identite(empreintes=[])}, "signature"),
    "application_absente": ({"logiciel": {}}, "application"),
    "application_tronquee": ({"application": o.suite()}, "illisible"),
    "etiquette_en_double": ({"double": [aa.TAG_ORIGIN]}, "illisible"),
    "champ_vide": ({"ajouter": {aa.TAG_ORIGIN: b""}}, "illisible"),
    "ensemble_qui_n_en_est_pas_un": ({"ajouter": {aa.TAG_PURPOSE: o.entier(2)}}, "illisible"),
}


@pytest.mark.parametrize("nom", REFUS)
def test_description_refusee(nom):
    options, texte = REFUS[nom]
    refuse(T.chaine(o.description(**options)), texte)


@pytest.mark.parametrize("options,texte", [
    ({"retirer": [aa.TAG_USER_AUTH_TYPE], "ajouter": {aa.TAG_NO_AUTH_REQUIRED: o.NUL}}, "biométrie"),
    ({"retirer": [aa.TAG_USER_AUTH_TYPE]}, "biométrie"),
    ({"ajouter": {aa.TAG_NO_AUTH_REQUIRED: o.NUL}}, "biométrie"),
    ({"ajouter": {aa.TAG_USER_AUTH_TYPE: o.entier(3)}}, "biométrie"),
    ({"ajouter": {aa.TAG_AUTH_TIMEOUT: o.entier(30)}}, "biométrie"),
    ({"ajouter": {aa.TAG_DIGEST: o.ensemble(o.entier(0), o.entier(4))}}, "condensés")])
def test_cle_d_ordres_refusee(options, texte):
    refuse(T.chaine(o.description("ordres", **options)), texte, "ordres")


def test_une_cle_tls_ne_devient_pas_une_cle_d_ordres():
    refuse(T.chaine(o.description("tls", ajouter={aa.TAG_DIGEST: o.ensemble(o.entier(4))})), "biométrie", "ordres")


def test_les_garanties_ecrites_du_cote_logiciel_ne_comptent_pas():
    """La liste logicielle est remplie par Android, donc par un système compromis."""
    logiciel = {aa.TAG_APPLICATION: o.octets(o.identite()), aa.TAG_ORIGIN: o.entier(0),
                aa.TAG_ROOT_OF_TRUST: o.racine_de_confiance()}
    refuse(T.chaine(o.description(retirer=[aa.TAG_ORIGIN], logiciel=logiciel)), "générée")
    refuse(T.chaine(o.description(retirer=[aa.TAG_ROOT_OF_TRUST], logiciel=logiciel)), "démarrage")


# --- chaîne ---------------------------------------------------------------------------------
@pytest.mark.parametrize("ext_vraie,texte", [
    (o.description(application=o.identite(["org.exemple.intrus"])), "ailleurs que dans la feuille"),
    (None, "autorité")])
def test_fausse_attestation_signee_par_une_cle_du_telephone(ext_vraie, texte):
    """Défaut du § 9 : une clé réellement attestée signe une fausse description placée en tête."""
    fausse = o.certificat("Android Keystore Key", ec.generate_private_key(ec.SECP256R1()).public_key(),
                          "Android Keystore Key", T.cle, ext=o.description())
    refuse(o.en_pem(fausse, *T.certificats(ext_vraie)), texte)


@pytest.mark.parametrize("options,texte", [
    ({"puce_ac": None}, "autorité"), ({"puce_ac": False}, "autorité"), ({"puce_signe": False}, "autorité"),
    ({"longueur_inter": 0}, "plus longue"), ({"puce_ext": o.description()}, "ailleurs que dans la feuille"),
    ({"fin_inter": MAINTENANT - timedelta(hours=1)}, "validité")])
def test_emetteur_refuse(options, texte):
    refuse(T.chaine(o.description(), **options), texte)


@pytest.mark.parametrize("options", [{"puce_signe": None}, {"longueur_inter": 1}])
def test_emetteur_accepte(options):
    verifier(T.chaine(o.description(), **options))


def test_racine_inconnue():
    refuse(o.Telephone().chaine(o.description()), "racine")


def test_racine_de_meme_nom_mais_d_une_autre_cle():
    autre = o.Telephone()
    refuse(o.en_pem(*autre.certificats(o.description())[:3], T.racine), "rompue")


def test_feuille_signee_par_une_autre_cle():
    certs = T.certificats(o.description())
    certs[0] = o.certificat("Android Keystore Key", T.cle.public_key(), "puce", ec.generate_private_key(ec.SECP256R1()),
                            ext=o.description())
    refuse(o.en_pem(*certs), "rompue")


@pytest.mark.parametrize("etat", ["REVOKED", "SUSPENDED"])
def test_certificat_retire_par_google(etat):
    refuse(T.chaine(o.description(), serie_inter=0xABCDEF1234), "révoqué", statut={"entries": {"abcdef1234": {"status": etat}}})


@pytest.mark.parametrize("statut", [{}, {"entries": []}, [], None])
def test_liste_de_revocation_illisible(statut):
    """Une liste vide par erreur laisserait passer un certificat volé."""
    refuse(T.chaine(o.description()), "révocation", statut=statut)


def test_cle_de_la_feuille_p384():
    refuse(T.chaine(o.description(), cle=ec.generate_private_key(ec.SECP384R1())), "P-256")


def test_sans_extension_d_attestation():
    refuse(T.chaine(None), "attestation absente")


@pytest.mark.parametrize("pem", ["", "pas un PEM", None, 3, "é", "A" * (aa.MAX_CHAINE + 1), o.en_pem(T.racine),
                                 o.en_pem(*[T.racine] * (aa.MAX_CERTIFICATS + 1))])
def test_chaine_illisible(pem):
    refuse(pem, "chaîne")


def test_role_inconnu():
    with pytest.raises(KeyError):
        verifier(T.chaine(o.description()), "autre")


def test_octets_abimes_toujours_refuses_proprement():
    """La description vient d'un appareil inconnu : aucune autre exception que le refus prévu."""
    hasard, bonne, acceptees = random.Random(7), o.description(), 0
    for _ in range(1500):
        abimee = bytearray(bonne)
        for _ in range(hasard.randint(1, 3)):
            abimee[hasard.randrange(len(abimee))] = hasard.randrange(256)
        if hasard.random() < .3:
            del abimee[hasard.randrange(len(abimee)):]
        try:
            aa.lire_description(bytes(abimee))
            acceptees += 1
        except ErreurFederation as exc:
            assert exc.code == "attestation_refusee"
    assert acceptees < 1500


@pytest.mark.parametrize("octets", [b"\x30\x80", b"\x04\x85\x00\x00\x00\x00\x01a", b"\x04\x82\x01", b"\x04\x05ab", b"\x04", b"\xbf"])
def test_longueur_der_impossible(octets):
    with pytest.raises(ErreurFederation, match="tronquée"):
        aa._elements(octets)


def test_type_der_inattendu():
    for octets in (o.octets(b"x"), o.tlv(b"\x82", b"\x01")):            # mauvais numéro, puis mauvaise classe
        with pytest.raises(ErreurFederation, match="type inattendu"):
            aa._entier(aa._elements(octets)[0])


def test_ensemble_absent_est_vide():
    assert aa._Autorisations(aa._elements(o.suite())[0]).ensemble(1) == set()


@pytest.mark.parametrize("pem", [None, 3, "é", "A" * (aa.MAX_CHAINE + 1)])
def test_chaine_refusee_avant_toute_lecture(pem):
    with pytest.raises(ErreurFederation, match="absente ou trop longue"):
        aa._charger(pem)


@pytest.mark.parametrize("identite", [
    o.identite(paquets=()), o.identite(paquets=(o.PAQUET, o.PAQUET + ".autre")),
    o.suite(o.ensemble(o.suite()), o.ensemble(o.octets(bytes.fromhex(o.EMPREINTE))))])
def test_une_seule_application(identite):
    refuse(T.chaine(o.description(application=identite)), "une seule application")


def _racine_mldsa87_pem() -> bytes:
    """Certificat racine X.509 v3 synthétique avec clé et signature ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19)."""
    import base64

    oid_mldsa87 = o.tlv(b"\x06", bytes.fromhex("608648016503040313"))
    alg_id = o.suite(oid_mldsa87)
    oid_cn = o.tlv(b"\x06", bytes.fromhex("550403"))
    nom = o.suite(o.ensemble(o.suite(oid_cn, o.tlv(b"\x0c", b"Android Keystore ML-DSA-87 Test Root"))))
    validite = o.suite(o.tlv(b"\x17", b"250101000000Z"), o.tlv(b"\x17", b"450101000000Z"))
    spki_der = o.suite(alg_id, o.tlv(b"\x03", b"\x00" + b"\x42" * 2592))
    bc_ext = o.suite(o.tlv(b"\x06", bytes.fromhex("551d13")), o.tlv(b"\x01", b"\xff"), o.tlv(b"\x04", o.suite(o.tlv(b"\x01", b"\xff"))))
    tbs = o.suite(
        o.tlv(b"\xa0", o.entier(2)),
        o.entier(1),
        alg_id,
        nom,
        validite,
        nom,
        spki_der,
        o.tlv(b"\xa3", o.suite(bc_ext)),
    )
    cert_der = o.suite(tbs, alg_id, o.tlv(b"\x03", b"\x00" + b"\x55" * 4627))
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(cert_der) + b"-----END CERTIFICATE-----\n"


def test_racine_mldsa87_avec_autres_racines_google():
    """Avec cryptography 43 (Debian 13), la racine ML-DSA-87 dans le lot Google ne doit pas faire refuser les téléphones RSA/ECDSA."""
    from cryptography import x509

    racine_mldsa = x509.load_pem_x509_certificate(_racine_mldsa87_pem())
    a = verifier(T.chaine(o.description()), racines=[T.racine, racine_mldsa])
    assert a.cle == T.cle.public_key() and a.niveau == "strongbox"


def test_racine_mldsa87_seule_refuse_proprement():
    """Si seule une racine ML-DSA-87 est fournie sous cryptography 43, la chaîne ECDSA reste refusée sans erreur inattendue."""
    from cryptography import x509

    racine_mldsa = x509.load_pem_x509_certificate(_racine_mldsa87_pem())
    refuse(T.chaine(o.description()), "racine", racines=[racine_mldsa])


def test_charger_racines_tolere_mldsa87_mais_exige_au_moins_une_racine_utilisable():
    from cryptography.hazmat.primitives import serialization

    pem_valide = T.racine.public_bytes(serialization.Encoding.PEM)
    pem_mldsa = _racine_mldsa87_pem()
    # Lot mixte (comme les 3 racines publiées par Google) : accepté, conserve la racine utilisable.
    racines = aa.charger_racines(pem_valide + pem_mldsa)
    assert len(racines) >= 1 and any(aa.spki(r.public_key()) == aa.spki(T.racine.public_key()) for r in racines)
    # Lot avec une seule racine illisible par la bibliothèque locale : refusé au chargement.
    with pytest.raises(ValueError, match="utilisable"):
        aa.charger_racines(pem_mldsa)
    # PEM vide ou tronqué : refusé.
    with pytest.raises(ValueError):
        aa.charger_racines(b"-----BEGIN CERTIFICATE-----\nAAAA")
    # PEM mixte avec un certificat valide suivi d'un bloc corrompu : refusé (jamais ignoré en silence).
    with pytest.raises(ValueError):
        aa.charger_racines(pem_valide + b"-----BEGIN CERTIFICATE-----\nCORROMPU\n-----END CERTIFICATE-----\n")
    # Dépassement du plafond maximum : refusé même si des racines sont ML-DSA-87.
    with pytest.raises(ValueError, match="au plus"):
        aa.charger_racines(pem_valide + pem_mldsa * 3, maximum=3)


def test_chaine_terminee_par_mldsa87_refusee_proprement():
    """Une chaîne hostile terminée par un certificat ML-DSA-87 est refusée proprement en attestation_refusee."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    racine_mldsa = x509.load_pem_x509_certificate(_racine_mldsa87_pem())
    feuille_pem = T.certificats(o.description())[0].public_bytes(serialization.Encoding.PEM)
    chaine_hostile = (feuille_pem + _racine_mldsa87_pem()).decode("ascii")
    refuse(chaine_hostile, "rompue", racines=[T.racine, racine_mldsa])
