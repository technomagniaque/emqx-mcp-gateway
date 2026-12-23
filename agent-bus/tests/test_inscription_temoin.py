"""Le contrôleur juge lui-même une inscription, face à une passerelle volée."""
from __future__ import annotations

import base64
import json
from dataclasses import replace
from datetime import timedelta

import pytest

from federation_outils import MAINTENANT
from inscription_outils import ORG, ZONE, Essai
from mqtt_agent_bus.federation import invitation as inv
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.membres import Type
from mqtt_agent_bus.federation.preuves import empreinte_cle
from mqtt_agent_bus.inscription.temoin import Attendue, verifier_inscription

FIN = MAINTENANT + timedelta(hours=1)


@pytest.fixture
def e():
    return Essai()


def attendue(code, **plus):
    code = inv.normaliser_code(code)
    return Attendue(**{"invitation": code[:4], "cle_temoin": inv.deriver_temoin(code), "organisation": ORG, "zone": ZONE,
                       "type": Type.TELEPHONE, "groupe": "principal", "identifiant": "mobile-a1", "fin": FIN, **plus})


def juger(e, recu, machine, a, connues=(), quand=MAINTENANT):
    temoin = recu["temoin"]
    return verifier_inscription(recu["corps"], base64.b64decode(temoin) if isinstance(temoin, str) else temoin, machine, a,
                                attributions=e.attributions, identifiants=e.identifiants, connues=connues,
                                politique=e.service._reglages.politique, google=e.service._google, maintenant=quand)


def code_de(f):
    with pytest.raises(ErreurFederation) as exc:
        f()
    return exc.value.code


def inscrit(e, i, corps=None):
    e.inscrire(i["code"], corps)
    return e.recuperer(i)


def test_les_cles_de_l_appareil(e):
    i = e.inviter()
    recu = inscrit(e, i)
    assert juger(e, recu, "mobile-a1", attendue(i["code"])) == {
        "tls": empreinte_cle(e.cle_tls.public_key()), "ordres": empreinte_cle(e.cle_ordres.public_key())}
    j = e.inviter(identifiant="ia-a1", type="agent")
    recu = inscrit(e, j, e.corps_agent(e.ouvrir(j["code"])))
    assert juger(e, recu, "ia-a1", attendue(j["code"], type=Type.AGENT, identifiant="ia-a1")).keys() == {"tls"}


def test_passerelle_volee_inscrit_ses_propres_cles(e):
    """Elle connaît K et le défi, donc fait une demande qu'elle accepte ; il lui manque la clé du témoin."""
    i = e.inviter()
    corps = l.ecrire_json(e.corps_telephone(e.ouvrir(i["code"])))
    cle = inv.deriver_cle(inv.normaliser_code(i["code"]))[1]
    for temoin in (inv.temoin_appareil(cle, corps), inv.preuve_appareil(cle, corps), b"\0" * 32):
        assert code_de(lambda: juger(e, {"corps": corps, "temoin": temoin}, "mobile-a1", attendue(i["code"]))) == "temoin_invalide"


def test_cles_ou_corps_changes_apres_coup(e):
    i = e.inviter()
    recu = inscrit(e, i)
    corps = json.loads(recu["corps"])
    corps["cles"][1] = e.corps_telephone(corps)["cles"][1]
    for texte in (l.ecrire_json(corps), recu["corps"] + " "):
        assert code_de(lambda: juger(e, {**recu, "corps": texte}, "mobile-a1", attendue(i["code"]))) == "temoin_invalide"


def test_deux_appareils_echanges(e):
    i, j = e.inviter(), e.inviter(identifiant="mobile-a2")
    recu_i, recu_j = inscrit(e, i), inscrit(e, j)
    assert code_de(lambda: juger(e, recu_j, "mobile-a1", attendue(i["code"]))) == "temoin_invalide"
    # Et la bonne demande sous le nom de l'autre machine.
    assert code_de(lambda: juger(e, recu_i, "mobile-a2", attendue(i["code"]))) == "machine_inattendue"


def test_identifiant_public_d_une_autre_invitation(e):
    i = e.inviter()
    recu = inscrit(e, i)
    assert code_de(lambda: juger(e, recu, "mobile-a1", attendue(i["code"], invitation="ZZZZ"))) == "requete_invalide"


def test_passerelle_choisit_la_machine(e):
    i = e.inviter_g()
    recu, a = inscrit(e, i), attendue(i["code"], groupe="serveur-g", identifiant=None)
    juger(e, recu, "mobile-g1", a)
    juger(e, recu, "mobile-g2", a, connues=["mobile-g1"])
    assert code_de(lambda: juger(e, recu, "mobile-g1", a, connues=["mobile-g1"])) == "machine_inattendue"
    for machine in ("mobile-h1", "mobile-a1", "ia-g1", "inconnu"):
        assert code_de(lambda: juger(e, recu, machine, a)) == "machine_inattendue"
    # Nommée par le contrôleur, une machine connue change de clé : c'est la nouvelle invitation.
    juger(e, recu, "mobile-g1", replace(a, identifiant="mobile-g1"), connues=["mobile-g1"])


def test_machine_bloquee_suspendue_ou_remplacee(e):
    i = e.inviter()
    recu, a = inscrit(e, i), attendue(i["code"])
    e.declarer(suspendus=["mobile-a1"])
    assert code_de(lambda: juger(e, recu, "mobile-a1", a)) == "identifiant_suspendu"
    e.declarer(remplaces={"mobile-a1": 2})
    assert code_de(lambda: juger(e, recu, "mobile-a1", a)) == "identifiant_perime"
    juger(e, recu, "mobile-a1.r2", a)


def test_demande_retenue_trop_longtemps(e):
    i = e.inviter()
    recu, a = inscrit(e, i), attendue(i["code"])
    limite = FIN + timedelta(days=7)
    juger(e, recu, "mobile-a1", a, quand=limite - timedelta(seconds=1))
    assert code_de(lambda: juger(e, recu, "mobile-a1", a, quand=limite)) == "invitation_inconnue"


def test_type_demande_par_le_controleur_seulement(e):
    """La passerelle fait passer un téléphone pour un agent : sans attestation, le contrôleur refuse."""
    i = e.inviter()
    corps = l.ecrire_json(e.corps_agent(e.ouvrir(i["code"])))
    a = attendue(i["code"])
    recu = {"corps": corps, "temoin": inv.temoin_appareil(a.cle_temoin, corps)}
    assert code_de(lambda: juger(e, recu, "mobile-a1", a)) == "champ_invalide"
