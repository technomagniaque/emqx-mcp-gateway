"""``admin retenir`` : la clé d'ordres d'un téléphone n'entre dans la zone que si son contrôleur, et non la passerelle, l'a reconnue."""
from __future__ import annotations

import base64
import json
import re

import pytest

import attestation_outils as o
from inscription_outils import ORG, ZONE, android
from test_demandes import admin
from test_inscription_lancement import ICI
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_inviter import annuler, b, inviter, lu, notes  # noqa: F401

from mqtt_agent_bus.federation import cles_ordres as co
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation.preuves import empreinte_cle
from mqtt_agent_bus.inscription import google as go
from mqtt_agent_bus.inscription import inviter as iv




@pytest.fixture
def r(b, monkeypatch):  # noqa: F811
    """Un contrôleur, le vrai service, et la liste de Google donnée sans réseau."""
    b.google_dit = b'{"entries":{}}'
    monkeypatch.setattr(go, "telecharger", lambda: b.google_dit)
    b.docs, b.oui = b.tmp / "zone" / "documents", "oui"
    monkeypatch.setattr("builtins.input", lambda invite: b.oui if "oui" in invite else "")
    return b


def inscrire(r, capsys, *mots, agent=False, **change):
    """(4 premiers caractères du code, empreinte de la clé d'ordres), après l'inscription de l'appareil."""
    capsys.readouterr()
    assert inviter(r, *mots, **change) == 0
    code = lu(capsys.readouterr().out)[0]
    ouverte = r.e.ouvrir(code, ICI())
    r.e.inscrire(code, r.e.corps_agent(ouverte) if agent else r.e.corps_telephone(ouverte), ICI())
    return code[:4], None if agent else empreinte_cle(r.e.cle_ordres.public_key())


def retenir(r, *mots, qui="principal", jugement=True):
    return admin("retenir", ZONE, *mots, "--dossier", r.tmp / "zone", "--identite", r.tmp / qui, "--par", r.ici,
                 *(["--application", f"{o.PAQUET}={o.EMPREINTE}", "--racines", r.tmp / "racines.pem"] if jugement else []))


def signer(r, capsys, *mots, qui="principal"):
    capsys.readouterr()
    assert retenir(r, *mots, "--voir", qui=qui) == 0
    dit = capsys.readouterr().out
    assert retenir(r, "--confirmer", re.search(r"--confirmer (\w{64})", dit)[1], qui=qui, jugement=False) == 0
    return dit


def cles(r, nom="cles_ordres-1.json"):
    return dict(co.verifier_cles_ordres((r.docs / nom).read_text(), r.e.confiance, ICI()).cles)


def test_de_l_invitation_au_document_que_la_zone_accepte(r, capsys):
    public, cle = inscrire(r, capsys)
    dit = signer(r, capsys, public)
    assert "RETENUE mobile-a1" in dit and cles(r) == {"mobile-a1": cle} and not notes(r)
    identifiants = r.passerelle.recevoir_cles_ordres((r.docs / "cles_ordres-1.json").read_text(), r.e.confiance, ICI())
    identifiants.exiger_cle_ordres(ZONE, "mobile-a1", f"{ORG}/principal", cle)
    # Le suivant garde les autres, et une clé ne se retient qu'une fois.
    autre, cle2 = inscrire(r, capsys, machine="mobile-a2")
    signer(r, capsys, autre)
    assert cles(r, "cles_ordres-2.json") == {"mobile-a1": cle, "mobile-a2": cle2}
    assert retenir(r, public, "--voir") == 78 and "invitation_inconnue" in capsys.readouterr().err
    assert "OUBLIÉE mobile-a1" in signer(r, capsys, "--oublier", "mobile-a1") and cles(r, "cles_ordres-3.json") == {"mobile-a2": cle2}
    assert admin("montrer", r.tmp / "zone") == 0


def test_une_personne_confirme_devant_l_empreinte(r, capsys):
    """Un agent sans terminal prépare, il ne signe jamais : cette clé dira ensuite « un humain commande »."""
    public, cle = inscrire(r, capsys, "--proprietaire", "téléphone du salon")
    r.terminal = False
    assert retenir(r, public, "--voir") == 0
    vu = re.search(r"--confirmer (\w{64})", capsys.readouterr().out)[1]
    assert retenir(r, "--confirmer", vu, jugement=False) == 78 and "terminal_requis" in capsys.readouterr().err
    r.terminal, r.oui = True, "o"
    assert retenir(r, "--confirmer", vu, jugement=False) == 78
    sortie = capsys.readouterr()
    assert f"RETENUE mobile-a1, téléphone du salon : clé d'ordres {' '.join(cle[i:i + 4] for i in range(0, 24, 4))}" in sortie.out and "refuse" in sortie.err
    assert not r.docs.exists() and notes(r)
    r.oui = "oui"
    assert retenir(r, "--confirmer", vu, jugement=False) == 0 and cles(r) == {"mobile-a1": cle}


def test_sous_controleur_dans_son_groupe(r, capsys):
    """La machine choisie par le service doit être de sa liste, connue ici par le document d'attribution."""
    public, cle = inscrire(r, capsys, "--genre", "claude", qui="chef", machine=None)
    assert retenir(r, public, "--voir", qui="chef") == 78 and "machine_inattendue" in capsys.readouterr().err          # liste absente du dossier
    r.docs.mkdir(exist_ok=True)
    (r.docs / "attributions-serveur-g-1.json").write_text(r.passerelle.documents("attributions")[0])
    signer(r, capsys, public, qui="chef")
    assert cles(r, "cles_ordres-serveur-g-1.json") == {"mobile-g1": cle}
    assert json.loads(json.loads((r.docs / "cles_ordres-serveur-g-1.json").read_text())["corps"])["groupe"] == "serveur-g"


def test_agent_reconnu_rien_a_retenir(r, capsys):
    public, _ = inscrire(r, capsys, "--type", "agent", agent=True, machine="ia-a1")
    assert retenir(r, public, "--voir", jugement=False) == 0 and "Il n'a pas de clé d'ordres" in capsys.readouterr().out
    assert not notes(r) and not r.docs.exists()


def test_pas_encore_inscrit(r, capsys):
    assert inviter(r) == 0
    public = lu(capsys.readouterr().out)[0][:4]
    assert retenir(r, public, "--voir") == 78 and "pas_encore_inscrit" in capsys.readouterr().err and notes(r)


def falsifier(r, monkeypatch, faire):
    vrai = r.s._inscription.recuperer
    monkeypatch.setattr(r.s._inscription, "recuperer", lambda brut, t: faire(vrai(brut, t)))


def test_passerelle_volee(r, capsys, monkeypatch):
    """Elle remplace la clé d'ordres par la sienne, rend l'inscription d'une autre invitation, ou un témoin faux : alerte, rien n'est écrit."""
    ailleurs, _ = inscrire(r, capsys, machine="mobile-a2")
    note = json.loads((r.tmp / "principal" / "invitations" / f"{ailleurs}.json").read_text())
    assert note["machine"] == "mobile-a2"
    public, _ = inscrire(r, capsys)
    capture = {}
    falsifier(r, monkeypatch, lambda x: capture.update(x) or x)
    assert retenir(r, ailleurs, "--voir") == 0
    r.s._inscription.__dict__.pop("recuperer")

    def sienne(x):
        corps = json.loads(x["corps"])
        pirate = o.ec.generate_private_key(o.ec.SECP256R1())
        corps["cles"][1]["attestation"] = android(r.e.telephone.chaine(o.description("ordres", defi=base64.b64decode(corps["defi"])), cle=pirate))
        return {**x, "corps": l.ecrire_json(corps)}
    for faire in (sienne, lambda x: capture, lambda x: {**x, "temoin": base64.b64encode(bytes(32)).decode()}):
        falsifier(r, monkeypatch, faire)
        capsys.readouterr()
        assert retenir(r, public, "--voir") == 78
        dit = capsys.readouterr().err
        assert "temoin_invalide" in dit and "ALERTE" in dit and "bloquer zone-a mobile-a1" in dit
        r.s._inscription.__dict__.pop("recuperer")
    assert not r.docs.exists()


def test_le_controleur_juge_lui_meme_l_attestation(r, capsys):
    """Le service a dit oui ; une racine, une application ou une liste de Google différente ici fait refuser."""
    public, _ = inscrire(r, capsys)
    assert retenir(r, public, "--voir", jugement=False) == 78 and "--racines" in capsys.readouterr().err
    (r.tmp / "autres.pem").write_text(o.en_pem(o.Telephone().racine))
    commun = ("retenir", ZONE, public, "--dossier", r.tmp / "zone", "--identite", r.tmp / "principal", "--par", r.ici, "--voir")
    for racines, application in (("autres.pem", f"{o.PAQUET}={o.EMPREINTE}"), ("racines.pem", f"{o.PAQUET}={o.AUTRE_EMPREINTE}"), ("racines.pem", f"org.autre={o.EMPREINTE}")):
        assert admin(*commun, "--application", application, "--racines", r.tmp / racines) == 78 and "attestation_refusee" in capsys.readouterr().err
    serie = format(r.e.telephone.racine.serial_number, "x")
    f = r.tmp / "liste.json"
    f.write_text(l.ecrire_json({"entries": {serie: {"status": "REVOKED"}}}))
    assert retenir(r, public, "--voir", "--liste-google", f) == 78 and "attestation_refusee" in capsys.readouterr().err
    f.write_text("{}")
    assert retenir(r, public, "--voir", "--liste-google", f) == 78 and "champ_invalide" in capsys.readouterr().err


def test_google_injoignable(r, capsys, monkeypatch):
    public, _ = inscrire(r, capsys)

    def absent():
        raise OSError("pas de réseau")
    monkeypatch.setattr(go, "telecharger", absent)
    assert retenir(r, public, "--voir") == 78 and "--liste-google" in capsys.readouterr().err
    (r.tmp / "l.json").write_text('{"entries":{}}')
    assert retenir(r, public, "--voir", "--liste-google", r.tmp / "l.json") == 0


def test_cle_changee_montree(r, capsys):
    """Même nom, nouvelle invitation : l'ancienne clé se voit à côté de la nouvelle avant de signer."""
    public, cle = inscrire(r, capsys)
    signer(r, capsys, public)
    r.s._inscription._registre._base.execute("UPDATE membres SET etat = 'expire'")
    neuf, cle2 = inscrire(r, capsys)
    dit = signer(r, capsys, neuf)
    assert "REMPLACÉE mobile-a1" in dit and "avant :" in dit and cles(r, "cles_ordres-2.json") == {"mobile-a1": cle2} != {"mobile-a1": cle}


def test_ce_qui_est_signe_est_ce_qui_a_ete_montre(r, capsys):
    public, _ = inscrire(r, capsys)
    assert retenir(r, public, "--voir") == 0
    vu = re.search(r"--confirmer (\w{64})", capsys.readouterr().out)[1]
    assert retenir(r, "--confirmer", "0" * 64, jugement=False) == 78 and "empreinte_differente" in capsys.readouterr().err
    assert retenir(r, public, "--confirmer", vu) == 78 and "champ_invalide" in capsys.readouterr().err
    vue = r.tmp / "zone" / "a-confirmer" / "cles_ordres-a-voir.json"
    garde = vue.read_text()
    vue.write_text(garde.replace("mobile-a1", "mobile-x1"))
    assert retenir(r, "--confirmer", vu, jugement=False) == 78
    vue.write_text(garde)
    assert retenir(r, "--confirmer", vu, jugement=False) == 0
    assert retenir(r, "--confirmer", vu, jugement=False) == 78 and "vue_depassee" in capsys.readouterr().err
    assert retenir(r, "--voir") == 78 and retenir(r, "--oublier", "mobile-z", "--voir") == 78 and retenir(r, "ZZZZ", "--voir") == 78


def test_invitation_annulee_ou_reponse_perdue(r, capsys, monkeypatch):
    vrai = iv.envoyer

    def perdue(*mots):
        vrai(*mots)
        raise iv.SansReponse
    monkeypatch.setattr(iv, "envoyer", perdue)
    assert inviter(r) == 78
    monkeypatch.setattr(iv, "envoyer", vrai)
    [note] = notes(r)
    capsys.readouterr()
    assert retenir(r, note.stem, "--voir") == 78 and "annuler-invitation" in capsys.readouterr().err
    assert annuler(r, note.stem) == 0 and retenir(r, note.stem, "--voir") == 78
    assert "invitation_inconnue" in capsys.readouterr().err
