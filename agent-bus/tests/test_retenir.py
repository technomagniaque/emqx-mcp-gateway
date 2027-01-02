"""``admin retenir`` : la clé d'ordres d'un téléphone n'entre dans la zone que si son contrôleur, et non la passerelle, l'a reconnue."""
from __future__ import annotations

import base64
import json
import re

import pytest
from cryptography.hazmat.primitives import serialization as se

import attestation_outils as o
from inscription_outils import ORG, ZONE, android
from test_demandes import PHRASE, admin
from test_inscription_lancement import ICI
from test_inscription_serveur import horloge_reelle  # noqa: F401
from test_inviter import annuler, b, inviter, lu, notes  # noqa: F401

from mqtt_agent_bus.federation import administration as ad
from mqtt_agent_bus.federation import cles_ordres as co
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation import reglages as rg
from mqtt_agent_bus.federation.documents import DEPART
from mqtt_agent_bus.federation.preuves import empreinte_cle
from mqtt_agent_bus.inscription import google as go
from mqtt_agent_bus.inscription import inviter as iv




@pytest.fixture
def r(b, monkeypatch):  # noqa: F811
    """Un contrôleur, le vrai service, et la liste de Google donnée sans réseau."""
    b.google_dit = b'{"entries":{}}'
    monkeypatch.setattr(go, "telecharger", lambda: b.google_dit)
    b.docs, b.oui, b.phrase = b.tmp / "zone" / "documents", "oui", PHRASE
    b.docs.mkdir()
    b.admin = o.ec.generate_private_key(o.ec.SECP256R1())
    b.ecrire("bureau.cle", ph.fermer(b.admin, PHRASE))
    b.reglages = regler(b, {"cle-bureau": b.admin})
    monkeypatch.setattr(ad.getpass, "getpass", lambda invite: b.phrase)
    monkeypatch.setattr("builtins.input", lambda invite: b.oui if "oui" in invite else "")
    return b


def regler(b, administrateurs, version=1):  # noqa: F811
    corps = l.ecrire_json({**DEPART, "v": 1, "organisation": ORG, "zone": ZONE, "version": version, "emis": l.ecrire_date(ICI()), "genres": ["phrase"], "administrateurs": {
        n: {"genre": "phrase", "cle": empreinte_cle(c.public_key()), "groupe": None} for n, c in administrateurs.items()}})
    texte = rg.signer_reglages(corps, [b.e.secours])
    (b.docs / f"reglages-{version}.json").write_text(texte)
    return texte


def ecrits(r):
    return sorted(p.name for p in r.docs.glob("cles_ordres-*"))


def accorder(r, dit, cle="bureau.cle"):
    """Fichier rendu par l'administrateur, d'après ce que « --voir » a écrit."""
    demande = re.search(r"accorder (\S+) --cle", dit)[1]
    avant = {*(r.tmp / "zone" / "a-confirmer").glob("accord-*")}
    assert admin("accorder", demande, "--cle", r.tmp / cle, "--dossier", r.tmp / "zone") == 0
    [neuf] = {*(r.tmp / "zone" / "a-confirmer").glob("accord-*")} - avant
    return neuf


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
    if "Attendent l'accord" in dit:
        assert "--confirmer" not in dit
        rendu = accorder(r, dit)
        capsys.readouterr()
        assert retenir(r, "--voir", "--accord", rendu, qui=qui) == 0
        dit = capsys.readouterr().out
    assert retenir(r, "--confirmer", re.search(r"--confirmer (\w{64})", dit)[1], qui=qui, jugement=False) == 0
    return dit


def cles(r, nom="cles_ordres-1.json"):
    return dict(co.verifier_cles_ordres((r.docs / nom).read_text(), r.e.confiance, ICI()).cles)


def test_de_l_invitation_au_document_que_la_zone_accepte(r, capsys):
    public, cle = inscrire(r, capsys)
    dit = signer(r, capsys, public)
    assert "RETENUE mobile-a1" in dit and cles(r) == {"mobile-a1": cle} and not notes(r)
    r.passerelle.recevoir_reglages(r.reglages, r.e.confiance, ICI())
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
    dit = capsys.readouterr().out
    r.terminal = True
    rendu = accorder(r, dit)
    assert "mobile-a1 : clé d'ordres " + " ".join(cle[i:i + 4] for i in range(0, 24, 4)) + "\n      libellé écrit par le contrôleur, à ne pas croire sur parole : « téléphone du salon »" in capsys.readouterr().out
    r.terminal = False
    assert retenir(r, "--voir", "--accord", rendu, jugement=False) == 0
    vu = re.search(r"--confirmer (\w{64})", capsys.readouterr().out)[1]
    assert retenir(r, "--confirmer", vu, jugement=False) == 78 and "terminal_requis" in capsys.readouterr().err
    r.terminal, r.oui = True, "o"
    assert retenir(r, "--confirmer", vu, jugement=False) == 78
    sortie = capsys.readouterr()
    assert f"RETENUE mobile-a1 : clé d'ordres {' '.join(cle[i:i + 4] for i in range(0, 24, 4))}\n      propriétaire noté à l'invitation : « téléphone du salon »" in sortie.out and "refuse" in sortie.err
    assert not ecrits(r) and notes(r)
    r.oui = "oui"
    assert retenir(r, "--confirmer", vu, jugement=False) == 0 and cles(r) == {"mobile-a1": cle}


def test_sous_controleur_dans_son_groupe(r, capsys):
    """La machine choisie par le service doit être de sa liste, connue ici par le document d'attribution."""
    public, cle = inscrire(r, capsys, "--genre", "claude", qui="chef", machine=None)
    assert retenir(r, public, "--voir", qui="chef") == 78 and "machine_inattendue" in capsys.readouterr().err          # liste absente du dossier
    (r.docs / "attributions-serveur-g-1.json").write_text(r.passerelle.documents("attributions")[0])
    signer(r, capsys, public, qui="chef")
    assert cles(r, "cles_ordres-serveur-g-1.json") == {"mobile-g1": cle}
    assert json.loads(json.loads((r.docs / "cles_ordres-serveur-g-1.json").read_text())["corps"])["groupe"] == "serveur-g"


def test_agent_reconnu_rien_a_retenir(r, capsys):
    public, _ = inscrire(r, capsys, "--type", "agent", agent=True, machine="ia-a1")
    assert retenir(r, public, "--voir", jugement=False) == 0 and "Il n'a pas de clé d'ordres" in capsys.readouterr().out
    assert not notes(r) and not ecrits(r)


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
    assert not ecrits(r)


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


def voir_accordee(r, capsys):
    public, cle = inscrire(r, capsys)
    assert retenir(r, public, "--voir") == 0
    rendu = accorder(r, capsys.readouterr().out)
    capsys.readouterr()
    return public, cle, rendu


def test_accord_qui_ne_vaut_rien(r, capsys):
    """Le contrôleur avec sa propre clé, même nommé administrateur ; un inconnu ; un autre téléphone ; un administrateur bloqué, ou un accord déjà retiré."""
    public, cle, rendu = voir_accordee(r, capsys)
    r.ecrire("maitre.cle", ph.fermer(se.load_pem_private_key(r.e.controleur.cle_pem.encode(), None), PHRASE))
    demande = next((r.tmp / "zone" / "a-confirmer").glob("cles-*.json"))
    commun = ("accorder", demande, "--dossier", r.tmp / "zone", "--cle")
    assert admin(*commun, r.tmp / "maitre.cle") == 78 and "administrateur_inconnu" in capsys.readouterr().err
    maitre = se.load_pem_private_key(r.e.controleur.cle_pem.encode(), None)
    regler(r, {"cle-bureau": r.admin, "cle-maitre": maitre}, 2)
    du_maitre = accorder(r, f"accorder {demande} --cle", "maitre.cle")
    capsys.readouterr()
    assert retenir(r, "--voir", "--accord", du_maitre, jugement=False) == 0
    assert "Attendent l'accord" in (dit := capsys.readouterr().out) and "--confirmer" not in dit
    # Un accord recopié sous un autre nom ou une autre clé n'est plus signé.
    objet = json.loads(rendu.read_text())
    objet["accords"][0]["texte"] = objet["accords"][0]["texte"].replace("mobile-a1", "mobile-a2")
    (r.tmp / "faux.json").write_text(json.dumps(objet))
    assert retenir(r, "--voir", "--accord", r.tmp / "faux.json", jugement=False) == 78 and "signature_invalide" in capsys.readouterr().err
    signer(r, capsys, "--accord", rendu)
    assert cles(r) == {"mobile-a1": cle}
    signer(r, capsys, "--oublier", "mobile-a1")
    r.s._inscription._registre._base.execute("UPDATE membres SET etat = 'expire'")
    assert retenir(r, "--voir", "--accord", rendu, jugement=False) == 78 and "accord_sans_cle" in capsys.readouterr().err


def test_retirer_n_attend_pas_les_autres(r, capsys):
    """L'administrateur n'est plus nommé : ses clés ne comptent plus chez une passerelle neuve, mais en retirer une reste possible."""
    a, cle_a = inscrire(r, capsys)
    signer(r, capsys, a)
    b2, cle_b = inscrire(r, capsys, machine="mobile-a2")
    signer(r, capsys, b2)
    regler(r, {"cle-neuve": o.ec.generate_private_key(o.ec.SECP256R1())}, 2)
    capsys.readouterr()
    assert retenir(r, "--oublier", "mobile-a1", "--voir", jugement=False) == 0
    dit = capsys.readouterr().out
    assert "Attendent l'accord" in dit and "mobile-a2" in dit and "OUBLIÉE mobile-a1" in dit
    assert retenir(r, "--confirmer", re.search(r"--confirmer (\w{64})", dit)[1], jugement=False) == 0 and cles(r, "cles_ordres-3.json") == {"mobile-a2": cle_b}


def test_ce_qui_est_signe_est_ce_qui_a_ete_montre(r, capsys):
    public, _, rendu = voir_accordee(r, capsys)
    assert retenir(r, "--voir", "--accord", rendu, jugement=False) == 0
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


PIEGES = {"effacer l'écran": "x\033[2J\033[H", "retour chariot": "salon\r mobile-a1 : clé d'ordres 0000 0000", "ligne de plus": "salon\n   mobile-a1 : clé d'ordres 0000",
          "droite à gauche": "salon \u202e0000 0000", "isolat": "salon \u2067x", "C1": "x\x9b2K", "invisible": "sa\u200blon"}


@pytest.mark.parametrize("piege", PIEGES.values(), ids=PIEGES.keys())
def test_un_libelle_ne_commande_pas_l_ecran_de_l_administrateur(r, capsys, piege):
    """La demande est écrite par le contrôleur : piraté, il cacherait l'empreinte que l'administrateur doit comparer."""
    assert inviter(r, "--proprietaire", piege) == 78 and not notes(r)
    capsys.readouterr()
    cle = empreinte_cle(o.ec.generate_private_key(o.ec.SECP256R1()).public_key())
    f = r.tmp / "zone" / "cles-x.json"

    def demander(proprietaire, **change):
        f.write_text(l.ecrire_json({"v": 1, "organisation": ORG, "zone": ZONE, "groupe": None, "cles": [{"machine": "mobile-a1", "cle": cle, "proprietaire": proprietaire}], **change}))
        code = admin("accorder", f, "--cle", r.tmp / "bureau.cle", "--dossier", r.tmp / "zone")
        sortie = capsys.readouterr()
        assert all(x.isprintable() for x in (sortie.out + sortie.err).split("\n"))
        return code, sortie.out
    assert demander(piege) == (78, "")                                          # refusé avant d'avoir rien montré
    for nom in ("zone", "organisation", "groupe"):
        assert demander("", **{nom: piege}) == (78, "")
    assert demander("téléphone d'Élodie, 2ᵉ étage")[0] == 0


def test_un_libelle_n_imite_pas_l_empreinte(r, capsys):
    """Un texte permis peut ressembler à une empreinte : la vraie vient d'abord, le libellé seul sur sa ligne, entre guillemets."""
    cle, faux = empreinte_cle(o.ec.generate_private_key(o.ec.SECP256R1()).public_key()), "salon : clé d'ordres 0000 0000 0000 0000 0000 0000"
    f = r.tmp / "zone" / "cles-x.json"
    f.write_text(l.ecrire_json({"v": 1, "organisation": ORG, "zone": ZONE, "groupe": None, "cles": [{"machine": "mobile-a1", "cle": cle, "proprietaire": faux}]}))
    assert admin("accorder", f, "--cle", r.tmp / "bureau.cle", "--dossier", r.tmp / "zone") == 0
    lignes = [x.strip() for x in capsys.readouterr().out.split("\n")]
    i = lignes.index("mobile-a1 : clé d'ordres " + " ".join(cle[n:n + 4] for n in range(0, 24, 4)))
    assert lignes[i + 1] == f"libellé écrit par le contrôleur, à ne pas croire sur parole : « {faux} »"


def test_un_chemin_ne_commande_pas_le_terminal(r, capsys):
    d = r.tmp / "x\033[2J"
    d.mkdir()
    for mots in (("accorder", d / "cles-x.json", "--cle", d / "k", "--dossier", d), ("retenir", ZONE, "--voir", "--accord", d / "a", "--dossier", r.tmp / "zone", "--identite", r.tmp / "principal"),
                 ("attribuer", ZONE, "serveur-g", "--voir", "--dossier", d), ("configuration", ZONE, "passerelle-1", "--voir", "--table", d / "t", "--dossier", r.tmp / "zone")):
        assert admin(*mots) == 78
        sortie = capsys.readouterr()
        assert "\033" not in sortie.out + sortie.err and "champ_invalide" in sortie.err


def test_retenir_avec_racines_google_contenant_mldsa87(r, capsys):
    """``admin retenir --voir --etat`` juge l'attestation même si ``racines.pem`` inclut la racine ML-DSA-87."""
    from test_inscription_attestation import _racine_mldsa87_pem

    pem_mldsa = _racine_mldsa87_pem().decode("ascii")
    racines = r.tmp / "racines.pem"
    racines.write_text(racines.read_text() + pem_mldsa)
    public, _ = inscrire(r, capsys)
    capsys.readouterr()
    assert retenir(r, public, "--voir", "--etat") == 0
    cap = capsys.readouterr()
    assert cap.out.count("\n") == 1
    data = json.loads(cap.out)
    assert data["commande"] == "retenir" and data["genre"] == "demande" and data["accord_requis"] is True

    # Avec la racine ML-DSA-87 seule, aucune racine vérifiable ne reste : refus propre (code 78, stdout vide).
    seule = r.tmp / "mldsa-seule.pem"
    seule.write_text(pem_mldsa)
    assert admin("retenir", ZONE, public, "--dossier", r.tmp / "zone", "--identite", r.tmp / "principal", "--par", r.ici,
                 "--application", f"{o.PAQUET}={o.EMPREINTE}", "--racines", seule, "--voir", "--etat") == 78
    cap_seule = capsys.readouterr()
    assert not cap_seule.out and "champ_invalide" in cap_seule.err and "aucune racine" in cap_seule.err
