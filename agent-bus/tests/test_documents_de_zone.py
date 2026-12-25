"""Documents signés remis au connecteur par un membre de sa zone : ``federation/v1/documents/<cn>``."""
import hashlib
import json
import shutil
from datetime import timedelta

import pytest
from test_configuration import signee
from test_connecteur import P1, P2
from test_federation import MAINTENANT, _liste, _marque, signataire
from test_relais import A, B
from test_remise import Reseau as Zones
from test_reseau import REGLE, Reseau, attendre

from mqtt_agent_bus.federation import droits as d
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import remise, reseau
from mqtt_agent_bus.federation.depots import Depots
from mqtt_agent_bus.federation.relais import Debit

QUI = "controleur-zone-a"


def lot(*documents):
    return json.dumps({"v": 1, "documents": [{"genre": g, "texte": t} for g, t in documents]})


def remettre(c, texte, cn=QUI, quand=MAINTENANT):
    objet = json.loads(c.recevoir_de_la_zone(cn, texte, quand)[0][1])
    assert set(objet) == {"v", "documents"} and set(objet["documents"]) == {"code", "resultats"}
    return objet["documents"]["code"], [(x["genre"], x["code"]) for x in objet["documents"]["resultats"]], objet["documents"]["resultats"]


def revocation(version=1):
    return "revocations", _liste(version, "admin_a", revoques=[_marque("serveur_a")])[1]


def test_accepte_puis_remis_aux_passerelles():
    c = Zones().connecteur("zone-a", A, (P1, P2))
    genre, texte = revocation()
    code, vus, [r] = remettre(c, lot((genre, texte)))
    assert (code, vus) == (None, [(genre, None)]) and r["empreinte"] == hashlib.sha256(texte.encode()).hexdigest()
    assert [p for p, _ in c.prendre_envois()] == [P1, P2]
    assert remettre(c, lot((genre, texte)))[:2] == (None, [(genre, None)]) and c.prendre_envois() == []      # deux fois : rien de neuf


def test_chacun_a_son_resultat_et_un_mauvais_ne_retient_pas_les_autres():
    c = Zones().connecteur("zone-a", A)
    faux = revocation()[1].replace("organisation-a", "organisation-b")
    code, vus, _ = remettre(c, lot(("revocations", faux), revocation(), ("configuration", signee(qui="serveur_a"))))
    assert code is None and [g for g, _ in vus] == ["revocations", "revocations", "configuration"]
    assert vus[0][1] and vus[1][1] is None and vus[2][1] == "certificat_revoque"           # par la liste du même lot, jugée d'abord


def test_celui_qui_remet_ne_prouve_rien():
    """Un agent ordinaire peut porter un document signé par le secours ; sa propre signature ne vaut pas plus."""
    c = Zones().connecteur("zone-a", A)
    assert remettre(c, lot(("configuration", signee(qui="serveur_a"))), QUI)[1] == [("configuration", "configuration_non_signee")]
    assert remettre(c, lot(revocation()), "agent-serveur-a")[:2] == (None, [("revocations", None)])


@pytest.mark.parametrize("texte", ["", "{", "[]", '{"v":1}', '{"v":1,"documents":[]  ,"x":1}', '{"v":1,"documents":[{"genre":"inconnu","texte":""}]}', '{"v":1,"pris":["a"]}'])
def test_texte_etrange(texte):
    c = Zones().connecteur("zone-a", A)
    code, vus, _ = remettre(c, texte)
    assert code and vus == []


def test_document_valable_d_une_autre_organisation_garde_seulement_sa_portee():
    """zone-b remet dans zone-a ses propres droits : valables, ils n'ouvrent que son côté. Au nom de zone-a, elle ne signe rien."""
    c = Zones().connecteur("zone-a", A)

    def droits(zone, avec, organisation, qui):
        corps = l.ecrire_json({"v": 1, "zone": zone, "avec": avec, "mandats": {organisation: 1}, "version": 1, "emis": l.ecrire_date(MAINTENANT),
                               "sortie": [], "entree": [REGLE], "ouvertures": []})
        return "droits", d.signer_droits(corps, [(organisation, signataire(qui))])
    assert remettre(c, lot(droits("zone-b", "zone-a", B, "controleur_b")), "agent-serveur-a")[1] == [("droits", None)]
    assert set(c.vigueur.droits) == {("zone-b", "zone-a")}
    [(_, code)] = remettre(c, lot(droits("zone-a", "zone-b", B, "controleur_b")))[1]
    assert code and set(c.vigueur.droits) == {("zone-b", "zone-a")}


def test_ancien_document_redonne():
    c = Zones().connecteur("zone-a", A)
    assert remettre(c, lot(revocation(2)))[1] == [("revocations", None)]
    c.prendre_envois()
    assert remettre(c, lot(revocation(1)))[1] == [("revocations", "document_ancien")] and c.prendre_envois() == []


def test_rafale_de_documents_inventes():
    """Seule l'attente de celui qui les envoie se remplit, et elle est bornée ; un document juste d'un autre passe aussitôt."""
    c = Zones().connecteur("zone-a", A)
    for i in range(20):
        c.recevoir_de_la_zone("agent-serveur-a", lot(*(("configuration", signee(version=1 + i * 40 + j, qui="serveur_a")) for j in range(40))), MAINTENANT)
    assert len(c._registre._attente["zone/agent-serveur-a"]) <= remise.MAX_ATTENTE and c.debit._reste["agent-serveur-a"][0] <= 0
    assert remettre(c, lot(revocation()))[1] == [("revocations", None)]


def test_tres_gros_lot():
    c = Zones().connecteur("zone-a", A)
    assert remettre(c, lot(("droits", "x" * remise.MAX_REMISE)))[:2] == ("trop_gros", [])
    assert remettre(c, lot(revocation()))[0] == "debit_depasse" and remettre(c, lot(revocation()), "agent-serveur-a")[0] is None


def test_debit_par_membre():
    c = Zones().connecteur("zone-a", A)
    c.debit = Debit(3, 1)
    assert remettre(c, lot(revocation(), revocation()))[0] is None                               # 1 pour le lot, 2 pour les documents, et la taille
    assert remettre(c, lot(revocation()))[:2] == ("debit_depasse", [])
    assert remettre(c, lot(revocation()), "agent-serveur-a")[0] is None                          # les autres ne sont pas touchés
    assert remettre(c, lot(revocation()), quand=MAINTENANT + timedelta(minutes=1))[0] is None
    c.debit = Debit(1, 0)
    remettre(c, "x" * 40000)
    assert remettre(c, lot(revocation()))[0] == "debit_depasse"                                  # la taille compte aussi


def test_attente_de_chacun_a_part():
    c = Zones().connecteur("zone-a", A)
    remettre(c, lot(("configuration", signee(qui="serveur_a"))), "agent-serveur-a")
    assert set(c._registre._attente) == {"zone/agent-serveur-a"}


def test_la_reponse_ne_gene_pas_le_hub():
    c = Zones().connecteur("zone-a", A)
    depots = Depots.__new__(Depots)
    assert depots.reponse(c.recevoir_de_la_zone(QUI, lot(revocation()), MAINTENANT)[0][1]) is None


# ------------------------------------------------------------ vrais serveurs
@pytest.fixture
def r(tmp_path):
    x = Reseau(tmp_path)
    x.passerelle()
    x.connecteur("a")
    x.connecteur("b")
    x.controle = {z: x.agent(z, f"controleur-zone-{z}", f"federation/v1/refus/controleur-zone-{z}") for z in "ab"}
    yield x
    x.fermer()


def _droits(r, x, avec):
    o = A if x == "a" else B
    corps = reseau.l.ecrire_json({"v": 1, "zone": f"zone-{x}", "avec": f"zone-{avec}", "mandats": {o: 1}, "version": 1, "emis": r.debut,
                                  "sortie": [REGLE], "entree": [REGLE], "ouvertures": []})
    return "droits", d.signer_droits(corps, [(o, r.controleurs[x])])


@pytest.mark.skipif(not shutil.which("mosquitto"), reason="mosquitto absent")
def test_un_controleur_ouvre_les_droits_sans_rien_redemarrer(r):
    assert attendre(lambda: all(c.raisons for c in r.controle.values()), 15)
    intrus = r.agent("a", "agent-serveur-a", "federation/v1/refus/+")
    assert attendre(lambda: intrus.raisons, 10)
    intrus.publier("federation/v1/documents/controleur-zone-a", lot(_droits(r, "a", "b")))       # sous le nom d'un autre : le serveur l'arrête
    assert not attendre(lambda: r.controle["a"].recus, 2)
    assert r.connecteurs["a"].vigueur.droits == {}
    for x, avec in (("a", "b"), ("b", "a")):
        r.controle[x].publier(f"federation/v1/documents/controleur-zone-{x}", lot(_droits(r, x, avec)))
        assert attendre(lambda x=x: r.controle[x].recus, 10)
        [(_, texte)] = r.controle[x].recus
        assert [y["code"] for y in json.loads(texte)["documents"]["resultats"]] == [None]
    tous = {("zone-a", "zone-b"), ("zone-b", "zone-a")}
    assert attendre(lambda: all(set(r.connecteurs[x].vigueur.droits) == tous for x in "ab"), 15)
    assert not any("documents" in t for _, t in intrus.recus)                                    # les réponses ne vont qu'à l'intéressé
