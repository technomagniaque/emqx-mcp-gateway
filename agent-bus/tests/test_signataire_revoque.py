"""Le principal révoqué, son remplaçant travaille : blocages, droits et successeurs se recopient, relus en entier, et une passerelle **neuve** suit le résultat.
Rien de ce qu'a signé le révoqué n'est dit en vigueur ; un texte altéré reste refusé, révoqué ou non."""
from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives import serialization as se
from test_bloquer import GROUPE, bloquer, corps, publier, signer
from test_configuration_admin import CONNECTEUR, VOISINE, configurer, table
from test_demandes import PHRASE, admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import accorder as accorder_d
from test_droits_admin import droits, regle, z  # noqa: F401
from test_nommer import G, H, accorder, nommer, poser

from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation.certificats import Signataire, empreinte, lire_certificat
from mqtt_agent_bus.federation.confiance import Confiance
from mqtt_agent_bus.federation.configuration import verifier_configuration
from mqtt_agent_bus.federation.documents import comptent
from mqtt_agent_bus.federation.documents import en_vigueur as reglages_en_vigueur
from mqtt_agent_bus.federation.droits import confirmer, verifier_droits
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.identifiants import en_vigueur
from mqtt_agent_bus.federation.numeros import Identifiants
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import appliquer, signer_revocations


def revoquer(z, gardes=()):  # noqa: F811
    """Le secours écarte le certificat du principal ; le remplaçant a le sien, neuf, dans ``c2``."""
    s = z.racine / "s1"
    [cle] = s.glob("admin-*.cle")
    pem = ph.ouvrir(cle.read_text(), PHRASE).private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption())
    vieux = lire_certificat((z.racine / "c" / "controleur-zone-a.crt").read_text())
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "revoques": [empreinte(vieux)],
                           "groupes": [], "pour_zone": None, "documents_gardes": list(gardes)})
    (z.z / "documents" / "revocations-1.json").write_text(signer_revocations(texte, Signataire(cle.with_suffix(".crt").read_text(), pem)))
    z.terminal, usb = True, z.racine / "usb3"
    usb.mkdir()
    z.usb = usb
    assert admin("demander", "controleur", "zone-a", "--dossier", z.racine / "c2") == 0
    porter(z, z.racine / "c2")
    assert admin("certifier", usb, "--autorites", z.org) == 0 and admin("installer", usb, "--dossier", z.racine / "c2") == 0
    z.terminal = False


def neuve(z):  # noqa: F811
    """Confiance d'une passerelle qui n'a jamais rien vu, sans passer par l'outil."""
    c, ecartees = appliquer(Confiance.charger(z.z / "confiance.json"), [(z.z / "documents" / "revocations-1.json").read_text()], maintenant_utc())
    assert not ecartees
    return c


def montre(capsys):
    dit = capsys.readouterr().out
    return dit, dit.rsplit("--confirmer ", 1)[1].split()[0]


def test_bloquer_apres_la_revocation(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-g": 2, "mobile-h": 1})
    publier(z, 2, {"mobile-h": 1}, suspendus=["mobile-k"])       # le voleur a fait disparaître un blocage
    revoquer(z)
    d = z.z / "documents"
    _, ecartes = en_vigueur([(d / "identifiants-2.json").read_text()], [(d / "reglages-1.json").read_text()], neuve(z), maintenant_utc())
    assert ecartes                                               # une passerelle neuve ne bloque plus personne
    capsys.readouterr()
    assert bloquer(z, "mobile-m", "--voir") == 0
    dit, e = montre(capsys)
    assert "À RELIRE EN ENTIER" in dit and "révoqué depuis" in dit and all(x in dit for x in ("mobile-g", "mobile-h", "mobile-k", "--lever"))
    assert bloquer(z, "--confirmer", e, "--identite", z.racine / "c") == 78 and "certificat_revoque" in capsys.readouterr().err
    assert bloquer(z, "--confirmer", e, "--identite", z.racine / "c2") == 0
    assert "Une passerelle neuve refuse la dernière" in dit
    assert corps(z, 3)["brules"] == {"mobile-g": 2, "mobile-h": 1, "mobile-m": 1} and corps(z, 3)["suspendus"] == ["mobile-k"]
    i, ecartes = en_vigueur([(d / "identifiants-3.json").read_text()], [(d / "reglages-1.json").read_text()], neuve(z), maintenant_utc())
    assert not ecartes and i.brule("zone-a", GROUPE, "mobile-g") == 2
    capsys.readouterr()
    assert bloquer(z, "mobile-n", "--voir") == 0
    dit = capsys.readouterr().out                                # la dernière est saine, mais elle a recopié celles du révoqué
    assert "À RELIRE EN ENTIER" in dit and "Une passerelle neuve refuse" not in dit


def test_rebloquer_un_nom_deja_bloque_par_le_revoque(z, capsys):  # noqa: F811
    """Sinon l'outil dirait « déjà bloqué » d'une machine qu'une passerelle neuve laisse passer."""
    signer(z, capsys, "mobile-g")
    revoquer(z)
    capsys.readouterr()
    assert bloquer(z, "mobile-g", "--voir") == 0
    dit, e = montre(capsys)
    assert "signer de nouveau" in dit and bloquer(z, "--confirmer", e, "--identite", z.racine / "c2") == 0
    assert corps(z, 2)["brules"] == {"mobile-g": 1}
    assert bloquer(z, "mobile-g", "--voir") == 78 and "rien_a_changer" in capsys.readouterr().err


def test_suspension_disparue_montree(z, capsys):  # noqa: F811
    publier(z, 1, {}, suspendus=["mobile-k"])
    publier(z, 2, {})
    revoquer(z)
    capsys.readouterr()
    assert bloquer(z, "mobile-m", "--voir") == 0
    assert "mobile-k" in capsys.readouterr().out


def test_remplacer_apres_la_revocation(z, capsys):  # noqa: F811
    from test_remplacer import accorder as accorder_r
    from test_remplacer import fichiers, remplacer
    signer(z, capsys, "mobile-g")
    revoquer(z)
    assert remplacer(z, "mobile-g", "--voir") == 0 and accorder_r(z) == 0
    capsys.readouterr()
    assert remplacer(z, "--accord", fichiers(z, "accord")[-1], "--voir") == 0
    dit, e = montre(capsys)
    assert "À RELIRE EN ENTIER" in dit and remplacer(z, "--confirmer", e, "--identite", z.racine / "c2") == 0
    d = z.z / "documents"
    i, ecartes = en_vigueur([(d / "identifiants-2.json").read_text()], [(d / "reglages-1.json").read_text()], neuve(z), maintenant_utc())
    assert not ecartes and i.numero("zone-a", GROUPE, "mobile-g") == 2


def test_droits_apres_la_revocation(z, capsys):  # noqa: F811
    """La même table se signe de nouveau, une fois relue."""
    assert droits(z, "--voir", sortie=[regle()]) == 0
    assert droits(z, "--confirmer", montre(capsys)[1], "--identite", z.racine / "c") == 0
    assert droits(z, "--voir", sortie=[regle()]) == 78
    revoquer(z)
    texte = (z.z / "documents" / "droits-zone-b-1.json").read_text()
    with pytest.raises(ErreurFederation, match="révoqué"):
        verifier_droits(texte, neuve(z), maintenant_utc())
    capsys.readouterr()
    assert droits(z, "--voir", sortie=[regle()]) == 0
    dit, e = montre(capsys)
    assert "À RELIRE EN ENTIER" in dit and "questions" in dit
    assert droits(z, "--confirmer", e, "--identite", z.racine / "c2") == 0
    assert verifier_droits((z.z / "documents" / "droits-zone-b-2.json").read_text(), neuve(z), maintenant_utc()).version == 2
    assert droits(z, "--voir", sortie=[regle()]) == 78 and "rien_a_changer" in capsys.readouterr().err


def test_successeurs_apres_la_revocation(z, capsys):  # noqa: F811
    """Le complice nommé avant la révocation est montré, jamais dit en vigueur ; les mêmes noms se signent de nouveau, avec un nouvel accord."""
    poser(z, capsys, 1, "--primaire", G)
    revoquer(z)
    assert nommer(z, "--secondaire", H, "--voir") == 0
    dit = capsys.readouterr().out
    assert "À RELIRE EN ENTIER" in dit and "complice" in dit and "serveur-g" in dit
    assert nommer(z, "--primaire", G, "--voir") == 0
    assert nommer(z, "--confirmer", montre(capsys)[1], "--identite", z.racine / "c2") == 0
    assert accorder(z, 2) == 0 and "en vigueur" in capsys.readouterr().out
    c, t = neuve(z), maintenant_utc()
    r = reglages_en_vigueur(z.z, "zone-a", c, t)[0]
    with pytest.raises(ErreurFederation, match="révoqué"):
        rv.verifier_succession((z.z / "documents" / "succession-1.json").read_text(), c, t, r, comptent(r))
    assert rv.verifier_succession((z.z / "documents" / "succession-2.json").read_text(), c, t, r, comptent(r)).primaire.nom == "serveur-g"


def test_document_garde_par_le_secours(z, capsys):  # noqa: F811
    """Le secours garde ce texte-là : il vaut encore, rien n'est à relire."""
    signer(z, capsys, "mobile-g")
    revoquer(z, [rv.empreinte_du_corps((z.z / "documents" / "identifiants-1.json").read_text())])
    capsys.readouterr()
    assert bloquer(z, "mobile-m", "--voir") == 0 and "RELIRE" not in capsys.readouterr().out
    assert bloquer(z, "mobile-g", "--voir") == 78


def test_texte_altere_refuse_meme_si_le_signataire_est_revoque(z, capsys):  # noqa: F811
    signer(z, capsys, "mobile-g")
    revoquer(z)
    chemin = z.z / "documents" / "identifiants-1.json"
    d = json.loads(chemin.read_text())
    chemin.write_text(json.dumps({**d, "corps": d["corps"].replace("mobile-g", "mobile-x")}))
    assert bloquer(z, "mobile-m", "--voir") == 78 and "signature_invalide" in capsys.readouterr().err


def test_revocation_entre_voir_et_confirmer(z, capsys):  # noqa: F811
    """Ce qui a été montré ne disait pas de tout relire : refaire --voir."""
    signer(z, capsys, "mobile-g")
    assert bloquer(z, "mobile-m", "--voir") == 0
    e = montre(capsys)[1]
    revoquer(z)
    capsys.readouterr()
    assert bloquer(z, "--confirmer", e, "--identite", z.racine / "c2") == 78 and "vue_depassee" in capsys.readouterr().err


def test_un_accord_donne_avant_vaut_encore(z, capsys):  # noqa: F811
    """« Sans avoir à refaire les droits » : le remplaçant du principal recopie l'accord de l'administrateur, qui n'a rien à redonner."""
    assert droits(z, "--voir", sortie=[regle()]) == 0 and accorder_d(z) == 0
    [accord] = (z.z / "a-confirmer").glob("accord-*.json")
    capsys.readouterr()
    assert droits(z, "--voir", "--accord", accord, sortie=[regle()]) == 0
    assert droits(z, "--confirmer", montre(capsys)[1], "--identite", z.racine / "c") == 0
    revoquer(z)
    capsys.readouterr()
    assert droits(z, "--voir", sortie=[regle()]) == 0
    dit, e = montre(capsys)
    assert "attend l'accord" not in dit and droits(z, "--confirmer", e, "--identite", z.racine / "c2") == 0
    c, t = neuve(z), maintenant_utc()
    d = verifier_droits((z.z / "documents" / "droits-zone-b-2.json").read_text(), c, t)
    assert d.ouvertures and not confirmer(d, Identifiants(reglages=[reglages_en_vigueur(z.z, "zone-a", c, t)[0]]), c).en_attente


def test_configuration_apres_la_revocation(z, capsys):  # noqa: F811
    """La même table se signe de nouveau, relue en entier ; altérée, elle est refusée même si son signataire est révoqué."""
    voulue = table(z, CONNECTEUR, VOISINE)
    assert configurer(z, "--voir", "--table", voulue) == 0
    assert configurer(z, "--confirmer", montre(capsys)[1], "--identite", z.racine / "c") == 0
    revoquer(z)
    d, c = z.z / "documents", neuve(z)
    with pytest.raises(ErreurFederation, match="révoqué"):
        verifier_configuration((d / "configuration-passerelle-1-1.json").read_text(), c, maintenant_utc())
    capsys.readouterr()
    assert configurer(z, "--voir", "--table", voulue) == 0
    dit, e = montre(capsys)
    assert "À RELIRE EN ENTIER" in dit and "connecteur-zone-a" in dit and "organisation-b/passerelle-2" in dit
    assert configurer(z, "--confirmer", e, "--identite", z.racine / "c") == 78 and "certificat_revoque" in capsys.readouterr().err
    assert configurer(z, "--confirmer", e, "--identite", z.racine / "c2") == 0
    assert verifier_configuration((d / "configuration-passerelle-1-2.json").read_text(), c, maintenant_utc())[0].version == 2
    premiere = d / "configuration-passerelle-1-1.json"
    o = json.loads(premiere.read_text())
    premiere.write_text(json.dumps({**o, "corps": o["corps"].replace("organisation-b/passerelle-2", "organisation-b/passerelle-3")}))
    capsys.readouterr()
    assert configurer(z, "--voir", "--table", voulue) == 78 and "signature_invalide" in capsys.readouterr().err
