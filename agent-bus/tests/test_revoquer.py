"""Commande ``revoquer`` (contrat § 15) : la liste signée est rejugée par une passerelle neuve."""
import json
from datetime import timedelta

import pytest
from federation_outils import Autorite
from test_demandes import PHRASE
from test_bloquer import publier
from test_demandes import admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import zone  # noqa: F401
from test_droits_admin import z  # noqa: F401
from test_voler import v  # noqa: F401

from mqtt_agent_bus.federation import documents as do
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import revoquer as rq
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.certificats import empreinte, lire_certificat
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation.rejeu import Rejeu
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import lire_revocations, signer_revocations

INCONNU, AUTRE = "ab" * 32, "cd" * 32


def revoquer(z, *mots, secours="s1"):  # noqa: F811
    z.terminal = True
    return admin("revoquer", *mots, "--dossier", z.z, "--secours", z.racine / secours)


def crt(z, d):  # noqa: F811
    genre = {"s": "admin", "c": "controleur"}.get(d[0], "souscontroleur")
    (p,) = (z.racine / d).glob(f"{genre}-*.crt")
    return p


def marque(p):
    return empreinte(lire_certificat(p.read_text()))


def lue(z, version, n=1):  # noqa: F811
    return lire_revocations((z.z / "documents" / f"revocations-admin-organisation-a-{n}-{version}.json").read_text())


def ecartes(z, *fichiers):  # noqa: F811
    r = Rejeu([z.z], maintenant_utc())
    r.fermer()

    def un(p):
        try:
            r.confiance.verifier(p.read_text(), "organisation-a", maintenant_utc())
        except ErreurFederation as exc:
            return exc.code
        return None
    return [un(p) for p in fichiers]


def liste_de(z, par, vises, zone_=None, groupes=(), nom="autre"):  # noqa: F811
    """Une liste qu'un autre signataire a publiée avant."""
    z.terminal = True
    s = do._signataire(z.racine / par) if par.startswith("s") else vues.controleur(z.racine / par, "zone-a")
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": zone_,
                           "revoques": list(vises), "groupes": list(groupes), "documents_gardes": []})
    (z.z / "documents" / f"revocations-{nom}-1.json").write_text(signer_revocations(texte, s))


def test_premiere_puis_la_suivante_redit_tout(z, capsys):  # noqa: F811
    assert revoquer(z, INCONNU, "--groupe", "mobile-g") == 0
    dit = capsys.readouterr().out
    assert "Sans effet d'ici là" in dit
    assert INCONNU in dit and "absent de ce dossier" in dit and "tout le groupe mobile-g" in dit and "détruire l'ancienne clé" in dit and "prévenir" in dit
    assert revoquer(z, AUTRE) == 0
    assert "Redit de ses listes précédentes : 2" in capsys.readouterr().out
    x = lue(z, 2)
    assert set(x.revoques) == {INCONNU, AUTRE} and x.groupes == ("mobile-g",) and x.version == 2
    assert revoquer(z, INCONNU) == 78 and "rien_a_changer" in capsys.readouterr().err


def test_non_ne_signe_rien(z, monkeypatch, capsys):  # noqa: F811
    questions = []
    monkeypatch.setattr("builtins.input", lambda q: questions.append(q) or "non")
    assert revoquer(z, INCONNU) == 78 and "refuse" in capsys.readouterr().err and "DÉFINITIF" in questions[0]
    assert not list((z.z / "documents").glob("revocations-*"))


def test_terminal_obligatoire(z, capsys):  # noqa: F811
    z.terminal = False
    assert admin("revoquer", INCONNU, "--dossier", z.z, "--secours", z.racine / "s1") == 78
    dit = capsys.readouterr()
    assert admin("revoquer", "nexiste-pas.crt", "--dossier", z.z, "--secours", z.racine / "s1") == 78 and "terminal_requis" in capsys.readouterr().err
    assert "terminal_requis" in dit.err and dit.out == ""                          # arrêté avant tout : ni phrase demandée, ni texte préparé


def test_un_controleur_et_ce_qui_tombe(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    assert revoquer(z, crt(z, "c")) == 0
    dit = capsys.readouterr().out
    assert "declarer-vol" in dit and "identifiants-1.json, signé le" in dit and "une machine volée redeviendrait valable" in dit
    assert "bloquer <zone>" not in dit                                              # ce rappel est pour un agent
    assert ecartes(z, crt(z, "c")) == ["certificat_revoque"]


def test_garder_un_document_honnete(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    e = rv.empreinte_du_corps((z.z / "documents" / "identifiants-1.json").read_text())
    assert revoquer(z, crt(z, "c"), "--garder", INCONNU) == 78 and "document_inconnu" in capsys.readouterr().err
    assert revoquer(z, crt(z, "c"), "--garder", e) == 0
    dit = capsys.readouterr().out
    assert "gardés à votre demande : identifiants-1.json" in dit and "redeviendrait valable" not in dit
    assert revoquer(z, AUTRE) == 0 and lue(z, 2).documents_gardes == (e,)          # la suivante le garde encore
    r = Rejeu([z.z], maintenant_utc())
    assert r.etat.identifiants(r.confiance, maintenant_utc()).blocages("organisation-a", "zone-a")
    r.fermer()


def test_revocations_d_un_controleur_revoque(v, capsys):  # noqa: F811
    """Recopiées d'office, avec leur date ; celles d'un voleur se laissent tomber une par une."""
    h = crt(v, "h")
    liste_de(v, "c", [marque(h), INCONNU], "zone-a")
    assert ecartes(v, h) == ["certificat_revoque"]
    assert revoquer(v, crt(v, "c"), "--laisser-tomber", AUTRE) == 78 and "revocation_inconnue" in capsys.readouterr().err
    assert revoquer(v, crt(v, "c"), "--laisser-tomber", INCONNU) == 0
    dit = capsys.readouterr().out
    recopie, _, abandon = dit.partition("ABANDONNÉES")
    assert f"{marque(h)}, révoqué le 2" in recopie.partition("RECOPIÉES")[2] and INCONNU in abandon
    assert dit.count("des deux voix") == 1                                          # pour celle recopiée sans certificat ici, pas pour l'abandonnée
    assert set(lue(v, 1).revoques) == {marque(crt(v, "c")), marque(h)} and ecartes(v, h, crt(v, "c")) == ["certificat_revoque"] * 2


def test_un_controleur_ne_fait_pas_voter_contre_un_secours(z, capsys):  # noqa: F811
    """Sa liste ne pouvait rien contre un secours : la recopier lui donnerait une voix sur les deux qu'il faut."""
    s2 = crt(z, "s2")
    (z.z / "s2.crt").write_text(s2.read_text())
    liste_de(z, "c", [marque(s2)], "zone-a")
    assert revoquer(z, crt(z, "c")) == 0 and marque(s2) not in lue(z, 1).revoques and marque(s2) not in capsys.readouterr().out


def test_liste_d_un_sous_controleur(v, capsys):  # noqa: F811
    """Il ne révoque que dans son groupe : ce qui ne se vérifie pas ici ne prend pas la force d'un secours."""
    h = crt(v, "h")
    (v.z / "h.crt").write_text(h.read_text())
    liste_de(v, "g", [INCONNU, marque(h)])
    assert revoquer(v, crt(v, "g")) == 0
    dit = capsys.readouterr().out
    assert INCONNU in dit.partition("NON RECOPIÉES")[2] and marque(h) not in dit and "intérim" in dit
    assert set(lue(v, 1).revoques) == {marque(crt(v, "g"))} and ecartes(v, h) == [None]


def test_un_secours_n_en_revoque_pas_un_autre_tout_seul(z, capsys):  # noqa: F811
    assert revoquer(z, crt(z, "s1")) == 78 and "signataire_refuse" in capsys.readouterr().err
    assert revoquer(z, crt(z, "s2")) == 0 and "PAS ENCORE RÉVOQUÉ" in capsys.readouterr().out and ecartes(z, crt(z, "s2")) == [None]


def test_les_deux_certificats_d_une_passerelle(z, capsys):  # noqa: F811
    ac = Autorite("essai")
    for n in "12":
        (z.z / f"p{n}.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    un, deux = z.z / "p1.crt", z.z / "p2.crt"
    assert revoquer(z, un) == 78 and f"second_certificat : passerelle-p a aussi le certificat {marque(deux)}" in capsys.readouterr().err
    assert revoquer(z, un, deux) == 0 and "RESTE VALABLE" in capsys.readouterr().out                 # d'une autorité inconnue : jamais dit révoqué
    (z.z / "p3.crt").write_text(ac.signataire("passerelle-q").cert_pem)
    assert revoquer(z, z.z / "p3.crt") == 0 and "un seul de passerelle-q est connu ici" in capsys.readouterr().out


def test_un_seul_si_c_est_voulu(z):  # noqa: F811
    ac = Autorite("essai")
    for n in "12":
        (z.z / f"p{n}.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    assert revoquer(z, z.z / "p1.crt", "--un-seul") == 0 and len(lue(z, 1).revoques) == 1


def test_zones_non_regardees(z, capsys):  # noqa: F811
    c = json.loads((z.z / "confiance.json").read_text())
    c["zones"]["zone-c"] = json.loads(json.dumps(c["zones"]["zone-a"]))
    (z.z / "confiance.json").write_text(json.dumps(c))
    assert revoquer(z, INCONNU) == 0 and "ZONES NON REGARDÉES : zone-c" in capsys.readouterr().out


@pytest.mark.parametrize(("mots", "code"), [((), "rien_a_changer"), (("--garder", INCONNU), "rien_a_changer"), (("nexiste-pas.crt",), "fichier_illisible"), (("--groupe", "PAS UN GROUPE"), "champ_invalide")])
def test_demandes_refusees(z, capsys, mots, code):  # noqa: F811
    assert revoquer(z, *mots) == 78 and code in capsys.readouterr().err and not list((z.z / "documents").glob("revocations-*"))


def test_un_dossier_illisible_arrete_tout(z, capsys):  # noqa: F811
    """Une liste qu'on ne sait pas lire dit peut-être ce qui est déjà révoqué."""
    (z.z / "documents" / "revocations-x-1.json").write_text("{")
    assert revoquer(z, INCONNU) == 78 and "revocations-x-1.json : illisible" in capsys.readouterr().err


def test_seul_un_secours(z, capsys):  # noqa: F811
    assert revoquer(z, INCONNU, secours="c") == 78 and "secours_introuvable" in capsys.readouterr().err


def test_liste_pleine(z, capsys, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rq, "MAX_EMPREINTES", 1)
    assert revoquer(z, INCONNU, AUTRE) == 78 and "trop_gros" in capsys.readouterr().err


def test_ce_qu_une_liste_oubliait_est_redit(z):  # noqa: F811
    """Une révocation est définitive : la liste neuve reprend toutes celles du secours, pas seulement la dernière."""
    z.terminal = True
    for n, e in ((1, INCONNU), (2, AUTRE)):
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": n, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                               "revoques": [e], "groupes": [], "documents_gardes": []})
        (z.z / "documents" / f"revocations-admin-organisation-a-1-{n}.json").write_text(signer_revocations(texte, do._signataire(z.racine / "s1")))
    assert revoquer(z, "ef" * 32) == 0 and set(lue(z, 3).revoques) == {INCONNU, AUTRE, "ef" * 32}
    assert revoquer(z, "ee" * 32, secours="s2") == 0 and set(lue(z, 1, n=2).revoques) == {"ee" * 32}          # celles d'un autre secours restent les siennes


def test_deux_secours_en_revoquent_un_troisieme(z, capsys):  # noqa: F811
    """Ses listes s'arrêtent alors : ce qu'elles seules disaient est recopié."""
    z.terminal = True
    assert admin("demander", "secours", "organisation-a", "--numero", "3", "--dossier", z.racine / "s3") == 0
    porter(z, z.racine / "s3")
    assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / "s3") == 0
    s3 = crt(z, "s3")
    assert revoquer(z, INCONNU, "--groupe", "mobile-g", secours="s3") == 0
    assert revoquer(z, s3) == 0 and "RECOPIÉES" not in capsys.readouterr().out and ecartes(z, s3) == [None]
    assert revoquer(z, s3, "--laisser-tomber", "mobile-g", secours="s2") == 0
    dit = capsys.readouterr().out
    assert INCONNU in dit.partition("RECOPIÉES")[2].partition("ABANDONNÉES")[0] and "groupe mobile-g" in dit.partition("ABANDONNÉES")[2] and "PAS ENCORE" not in dit
    assert ecartes(z, s3) == ["certificat_revoque"] and set(lue(z, 1, n=2).revoques) == {marque(s3), INCONNU} and lue(z, 1, n=2).groupes == ()


def test_un_groupe_ecarte_son_sous_controleur(v, capsys):  # noqa: F811
    g = crt(v, "g")
    groupe = g.name.removeprefix("souscontroleur-").removesuffix(".crt")
    liste_de(v, "g", [INCONNU])
    assert revoquer(v, "--groupe", groupe) == 0
    dit = capsys.readouterr().out
    assert INCONNU in dit.partition("NON RECOPIÉES")[2] and "aucun certificat de ce groupe" not in dit and ecartes(v, g) == ["groupe_revoque"]


def test_verifier_rappelle_le_renouvellement(z):  # noqa: F811
    from mqtt_agent_bus.federation import verifier as ve
    fin = lire_certificat(crt(z, "s1").read_text()).not_valid_after_utc
    dits = [c.texte for c in ve.examiner([z.racine / "s1"], fin - timedelta(days=5)) if "admin-organisation-a-1" in c.texte and "expire le" in c.texte]
    assert dits and all("détruire l'ancienne clé" in x for x in dits)


def test_recopie_ce_qu_un_autre_ne_dit_pas_aussi_fort(v, capsys):  # noqa: F811
    """Dite aussi par un sous-contrôleur, elle ne tiendrait que dans son groupe : recopiée. Dite par un autre secours, elle tient déjà."""
    liste_de(v, "c", [INCONNU, AUTRE], "zone-a")
    liste_de(v, "g", [INCONNU], nom="g")
    liste_de(v, "s2", [AUTRE], nom="s2")
    assert revoquer(v, crt(v, "c")) == 0 and set(lue(v, 1).revoques) == {marque(crt(v, "c")), INCONNU}
    assert AUTRE not in capsys.readouterr().out


def test_ce_qui_ne_comptait_deja_plus_n_est_pas_annonce(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    assert revoquer(z, crt(z, "c")) == 0 and "identifiants-1.json" in capsys.readouterr().out
    assert revoquer(z, INCONNU) == 0 and "identifiants-1.json" not in capsys.readouterr().out


def test_second_certificat_deja_revoque_ou_expire(z, capsys):  # noqa: F811
    ac = Autorite("essai")
    (z.z / "p1.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    (z.z / "p2.crt").write_text(ac.signataire("passerelle-p").cert_pem)
    assert revoquer(z, z.z / "p1.crt", "--un-seul") == 0 and revoquer(z, z.z / "p2.crt") == 0
    (z.z / "q1.crt").write_text(ac.signataire("passerelle-q").cert_pem)
    (z.z / "q2.crt").write_text(ac.signataire("passerelle-q", debut=maintenant_utc() - timedelta(days=9), duree=timedelta(days=1)).cert_pem)
    capsys.readouterr()
    assert revoquer(z, z.z / "q1.crt") == 0 and "un seul de passerelle-q est connu ici" in capsys.readouterr().out


def test_un_secours_ne_recopie_pas_sa_propre_revocation(z, capsys):  # noqa: F811
    """Un contrôleur volé peut l'avoir nommé : même si son certificat n'est dans aucun document, il ne s'accuse pas lui-même."""
    s2 = marque(crt(z, "s2"))
    liste_de(z, "c", [s2], "zone-a")
    assert revoquer(z, crt(z, "c"), secours="s2") == 0 and set(lue(z, 1, n=2).revoques) == {marque(crt(z, "c"))}
    assert s2 not in capsys.readouterr().out


def forger(z, comment, version=7):  # noqa: F811
    """Une liste au nom du secours, qu'il n'a pas signée, posée dans un dossier qui a voyagé."""
    z.terminal = True
    vrai = do._signataire(z.racine / "s1")
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 5, "version": version, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                           "revoques": [INCONNU], "groupes": [], "documents_gardes": [AUTRE]})
    d = json.loads(signer_revocations(texte, Autorite("autre").signataire("admin-organisation-a-1") if comment == "autorite" else vrai))
    if comment == "signature":
        d["sig"] = json.loads(signer_revocations(texte, do._signataire(z.racine / "s2")))["sig"]
    if comment == "texte":
        d["corps"] = d["corps"].replace(INCONNU, "ef" * 32)
    p = z.z / "documents" / "revocations-forgee-7.json"
    p.write_text(json.dumps(d))
    return p


@pytest.mark.parametrize("comment", ["signature", "autorite", "texte"])
def test_une_liste_a_son_nom_mais_refusee_arrete_tout(z, capsys, comment):  # noqa: F811
    assert revoquer(z, "ee" * 32) == 0
    p = forger(z, comment)
    capsys.readouterr()
    assert revoquer(z, "ed" * 32) == 78
    dit = capsys.readouterr()
    assert str(p) in dit.err and "liste_non_admise" in dit.err and len(list((z.z / "documents").glob("revocations-*"))) == 2
    p.rename(p.with_name("mise-a-part.json"))
    assert revoquer(z, "ed" * 32) == 0
    x = lue(z, 2)
    assert set(x.revoques) == {"ee" * 32, "ed" * 32} and x.documents_gardes == () and (x.mandat, x.version) == (1, 2)


def test_ce_qui_est_garde_et_redit_se_voit(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    e = rv.empreinte_du_corps((z.z / "documents" / "identifiants-1.json").read_text())
    assert revoquer(z, crt(z, "c"), "--garder", e) == 0
    capsys.readouterr()
    assert revoquer(z, INCONNU, "--groupe", "nul-part") == 0
    dit = capsys.readouterr().out
    assert f"identifiants-1.json, empreinte {e}" in dit.partition("GARDÉS EN VIGUEUR par ses listes précédentes")[2]
    assert "aucun certificat de ce groupe dans ce dossier" in dit


def test_recopie_sans_certificat_dit_la_voix(z, capsys):  # noqa: F811
    liste_de(z, "c", [INCONNU], "zone-a")
    assert revoquer(z, crt(z, "c")) == 0 and "si c'est celui d'un secours, cette liste compte pour une des deux voix" in capsys.readouterr().out


def test_listes_de_son_ancien_certificat(z, capsys):  # noqa: F811
    """Renouvelé, il les redit ; une fois l'ancien certificat révoqué par deux autres, elles ne comptent plus et rien n'en est repris, sauf le numéro."""
    z.terminal = True
    for n, d in ((3, "s3"), (1, "s1b")):
        assert admin("demander", "secours", "organisation-a", "--numero", str(n), "--dossier", z.racine / d) == 0
        porter(z, z.racine / d)
        assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / d) == 0
    assert revoquer(z, INCONNU) == 0 and revoquer(z, AUTRE, secours="s1b") == 0
    assert set(lue(z, 2).revoques) == {INCONNU, AUTRE}
    for s in ("s2", "s3"):
        assert revoquer(z, crt(z, "s1"), "--laisser-tomber", INCONNU, secours=s) in (0, 78)
    if ecartes(z, crt(z, "s1")) != ["certificat_revoque"]:
        for s in ("s2", "s3"):
            assert revoquer(z, crt(z, "s1"), secours=s) == 0
    assert ecartes(z, crt(z, "s1"), crt(z, "s1b")) == ["certificat_revoque", None]
    capsys.readouterr()
    assert revoquer(z, "ef" * 32) == 78 and "certificat_revoque" in capsys.readouterr().err          # le révoqué, lui, ne prépare plus rien
    assert revoquer(z, "ef" * 32, secours="s1b") == 0
    assert set(lue(z, 3).revoques) == {INCONNU, AUTRE, "ef" * 32}


def test_les_listes_d_un_secours_vole_ne_passent_pas_a_son_remplacant(z):  # noqa: F811
    """Même nom, certificat neuf : ce que l'ancien avait signé, abandonné par les deux autres, ne revient pas par lui."""
    z.terminal = True
    for n, d in ((3, "s3"), (1, "s1b")):
        assert admin("demander", "secours", "organisation-a", "--numero", str(n), "--dossier", z.racine / d) == 0
        porter(z, z.racine / d)
        assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / d) == 0
    assert revoquer(z, INCONNU) == 0
    assert revoquer(z, crt(z, "s1"), secours="s2") == 0 and revoquer(z, crt(z, "s1"), "--laisser-tomber", INCONNU, secours="s3") == 0
    assert revoquer(z, AUTRE, secours="s1b") == 0
    assert set(lue(z, 2).revoques) == {AUTRE}


def test_un_agent_est_aussi_a_bloquer(z, capsys):  # noqa: F811
    """Le serveur de la zone ne connaît que des noms : l'outil donne la commande qui l'y arrête."""
    d = z.racine / "poste-z"
    assert admin("demander", "agent", "poste-z", "--dossier", d) == 0
    z.terminal, z.oui, z.phrases = True, "oui", [PHRASE]
    assert admin("certifier", d / "a-certifier", "--autorites", z.org) == 0 and admin("installer", d / "a-certifier", "--dossier", d) == 0
    capsys.readouterr()
    z.phrases = [PHRASE]
    assert revoquer(z, d / "agent-poste-z.crt") == 0 and "bloquer <zone> poste-z --voir" in capsys.readouterr().out
    z.phrases = [PHRASE]
    assert revoquer(z, INCONNU) == 0 and "bloquer <zone> <machine> --voir" in capsys.readouterr().out


def ecrire(z, version, *, mandat=1, revoques=(), gardes=(), zone_=None, quand=None, nom="s1", signataire=None):  # noqa: F811
    """Une liste du secours, écrite sans l'outil : ce qu'un dossier peut contenir et que l'outil n'écrit pas toujours."""
    z.terminal = True
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": mandat, "version": version, "emis": l.ecrire_date(quand or maintenant_utc()), "pour_zone": zone_,
                           "revoques": list(revoques), "groupes": [], "documents_gardes": list(gardes)})
    p = z.z / "documents" / f"revocations-{nom}-{mandat}-{version}.json"
    p.write_text(signer_revocations(texte, signataire or do._signataire(z.racine / "s1")))
    return p


def cas(z, signataire=None):  # noqa: F811
    z.terminal = True
    return rq.Cas([z.z], maintenant_utc(), signataire or do._signataire(z.racine / "s1"), [])


@pytest.mark.parametrize(("cn", "code"), [("admin-organisation-z-1", "signataire_refuse"), ("controleur-zone-a", "signataire_refuse"), ("admin-organisation-a-1", "certificat_non_reconnu")])
def test_un_faux_secours_ne_prepare_rien(z, cn, code):  # noqa: F811
    """D'une autre organisation, d'un autre rôle, ou du bon nom mais d'une autre autorité."""
    with pytest.raises(ErreurFederation) as exc:
        cas(z, Autorite("x").signataire(cn))
    assert exc.value.code == code


def test_le_mandat_passe_avant_la_version(z):  # noqa: F811
    ecrire(z, 5, revoques=[INCONNU])
    ecrire(z, 1, mandat=2, revoques=[AUTRE])
    assert revoquer(z, "ef" * 32) == 0
    x = lue(z, 2)
    assert (x.mandat, x.version) == (2, 2) and set(x.revoques) == {INCONNU, AUTRE, "ef" * 32}


def test_une_liste_depassee_n_arrete_rien(z):  # noqa: F811
    """À la même seconde, « -10 » est lue avant « -9 » : la seconde est « ancienne », pas forgée. La dernière redit tout, rien ne se perd."""
    quand = maintenant_utc()
    ecrire(z, 9, revoques=[INCONNU], quand=quand)
    ecrire(z, 10, revoques=[INCONNU, AUTRE], quand=quand)
    r = Rejeu([z.z], maintenant_utc())
    r.fermer()
    assert [e.code for e in r.refus.values()] == ["document_ancien"]
    assert revoquer(z, "ef" * 32) == 0 and set(lue(z, 11).revoques) == {INCONNU, AUTRE, "ef" * 32}


def test_seul_un_refus_de_ses_listes_arrete_tout(z):  # noqa: F811
    """La liste refusée d'un autre secours, ou un autre document refusé à son nom, ne dit rien de ce que lui a révoqué."""
    ecrire(z, 1, revoques=[INCONNU], nom="faux", signataire=Autorite("x").signataire("admin-organisation-a-2"))
    publier(z, 1, {"mobile-m": 1})
    p = z.z / "documents" / "identifiants-1.json"
    d = json.loads(p.read_text())
    p.write_text(json.dumps(d | {"cert_pem": Autorite("x").signataire("admin-organisation-a-1").cert_pem}))
    r = Rejeu([z.z], maintenant_utc())
    r.fermer()
    assert len(r.refus) == 2
    assert revoquer(z, AUTRE) == 0 and lue(z, 1).revoques == (AUTRE,)


def test_un_secours_ne_publie_pas_au_nom_d_une_zone(z, capsys):  # noqa: F811
    """Une passerelle la refuse, même bien signée : elle arrête tout au lieu d'être reprise."""
    ecrire(z, 4, revoques=[INCONNU], zone_="zone-a", nom="zone")
    assert revoquer(z, AUTRE) == 78 and "liste_non_admise" in capsys.readouterr().err


def test_la_derniere_liste_dit_seule_ce_qui_est_garde(z):  # noqa: F811
    """Garder rouvre : ce que la dernière ne garde plus ne revient pas d'une ancienne."""
    ecrire(z, 1, gardes=[INCONNU], revoques=["ee" * 32])                              # non redite ensuite : la première liste reste donc en place
    ecrire(z, 2, gardes=[AUTRE])
    assert revoquer(z, "ef" * 32) == 0 and lue(z, 3).documents_gardes == (AUTRE,)


@pytest.mark.parametrize(("avant", "apres"), [("s1", "s2"), ("s2", "s1")])
def test_un_certificat_dont_le_groupe_est_deja_revoque(v, capsys, avant, apres):  # noqa: F811
    """Écarté par le groupe ou par l'empreinte, il l'est : jamais annoncé « RESTE VALABLE »."""
    g = crt(v, "g")
    liste_de(v, avant, [], groupes=[g.name.removeprefix("souscontroleur-").removesuffix(".crt")])
    assert revoquer(v, g, secours=apres) == 0 and "RESTE VALABLE" not in capsys.readouterr().out


def test_un_groupe_deja_dit_par_un_autre_secours_n_est_pas_recopie(v, capsys):  # noqa: F811
    liste_de(v, "c", [], "zone-a", groupes=["mobile-x", "mobile-y"])
    liste_de(v, "s2", [], groupes=["mobile-x"], nom="s2")
    assert revoquer(v, crt(v, "c")) == 0 and lue(v, 1).groupes == ("mobile-y",)
    dit = capsys.readouterr().out
    assert "mobile-y" in dit.partition("RECOPIÉES")[2] and "mobile-x" not in dit and "des deux voix" not in dit          # un groupe n'est pas un secours


def test_ce_que_dit_une_liste_sans_la_meme_force_est_recopie(z):  # noqa: F811
    """Une autre organisation ne dit rien pour celle-ci, et un intérimaire limité n'écarte que des machines de groupe."""
    c = cas(z)
    p = ecrire(z, 1, revoques=[INCONNU, AUTRE], zone_="zone-a", nom="c", signataire=vues.controleur(z.racine / "c", "zone-a"))
    try:
        conf = c.confiance.avec_revocations("organisation-b", "admin-organisation-b-1", [INCONNU]).avec_revocations(
            "organisation-a", "controleur-zone-z", [AUTRE], pour_zone="zone-z", limitee=True)
        assert set(c.rouvertes(conf, {p: p.read_text()})[0]) == {("certificat", INCONNU), ("certificat", AUTRE)}
        dite = c.confiance.avec_revocations("organisation-a", "admin-organisation-a-2", [INCONNU])
        assert set(c.rouvertes(dite, {p: p.read_text()})[0]) == {("certificat", AUTRE)}
    finally:
        c.vue.r.fermer()


def test_la_liste_d_une_autre_organisation_n_est_jamais_recopiee(z):  # noqa: F811
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-b", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                           "revoques": [INCONNU], "groupes": ["mobile-x"], "documents_gardes": []})
    p = z.z / "documents" / "revocations-b-1.json"
    c = cas(z)
    try:
        assert c.rouvertes(c.confiance, {p: signer_revocations(texte, Autorite("b").signataire("admin-organisation-b-1"))}) == ({}, {})
    finally:
        c.vue.r.fermer()


def test_les_groupes_ne_comptent_pas_dans_la_limite(z, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rq, "MAX_EMPREINTES", 1)
    assert revoquer(z, INCONNU, "--groupe", "mobile-x") == 0


def test_une_liste_de_revocation_ne_se_garde_pas(z, capsys):  # noqa: F811
    """Ce qu'elle disait se recopie ; la garder rendrait la parole au signataire révoqué."""
    liste_de(z, "c", [INCONNU], "zone-a")
    e = rv.empreinte_du_corps((z.z / "documents" / "revocations-autre-1.json").read_text())
    assert revoquer(z, crt(z, "c"), "--garder", e) == 78 and "document_inconnu" in capsys.readouterr().err


def test_un_groupe_connu_par_un_de_ses_agents(z, capsys):  # noqa: F811
    (z.z / "a.crt").write_text(Autorite("x").signataire("agent-poste-x", groupes=["mobile-x"]).cert_pem)
    assert revoquer(z, "--groupe", "mobile-x") == 0 and "aucun certificat de ce groupe" not in capsys.readouterr().out


def test_ce_qui_est_recopie_n_est_pas_dit_non_recopie(v, capsys):  # noqa: F811
    """Dite par le contrôleur et par un sous-contrôleur, révoqués ensemble : elle est recopiée, une seule annonce."""
    liste_de(v, "c", [INCONNU], "zone-a")
    liste_de(v, "g", [INCONNU], nom="g")
    assert revoquer(v, crt(v, "c"), crt(v, "g")) == 0 and INCONNU in lue(v, 1).revoques and "NON RECOPIÉES" not in capsys.readouterr().out


def test_l_avertissement_des_blocages_est_pour_les_identifiants(z):  # noqa: F811
    publier(z, 1, {"mobile-m": 1})
    p = z.z / "documents" / "identifiants-1.json"
    assert "ATTENTION" in rq._dire_document(p, p.read_text()) and "ATTENTION" not in rq._dire_document(p.with_name("droits-1.json"), p.read_text())


def test_zone_d_une_autre_organisation_pas_annoncee(z, capsys):  # noqa: F811
    c = json.loads((z.z / "confiance.json").read_text())
    c["organisations"]["organisation-b"] = json.loads(json.dumps(c["organisations"]["organisation-a"])) | {"ac_pem": Autorite("b").pem, "ac_appareils_pem": ""}
    c["zones"]["zone-b"] = json.loads(json.dumps(c["zones"]["zone-a"]).replace("organisation-a", "organisation-b"))
    (z.z / "confiance.json").write_text(json.dumps(c))
    assert revoquer(z, INCONNU) == 0 and "zone-b" not in capsys.readouterr().out


def test_un_nom_de_fichier_ne_commande_pas_le_terminal(z, capsys):  # noqa: F811
    """Le dossier a voyagé : un nom de fichier pourrait effacer à l'écran ce qui va être signé."""
    publier(z, 1, {"mobile-m": 1})
    p = z.z / "documents" / "identifiants-1.json"
    p.rename(p.with_name("identifiants-\x1b[2K1.json"))
    assert revoquer(z, crt(z, "c")) == 0
    dit = capsys.readouterr().out
    assert "\\x1b[2K1.json" in dit and "\x1b" not in dit


def test_garder_apres_coup_est_refuse(z, capsys):  # noqa: F811
    """Limite d'aujourd'hui : un document déjà tombé ne se relève pas, et l'outil le dit au lieu de signer pour rien."""
    publier(z, 1, {"mobile-m": 1})
    e = rv.empreinte_du_corps((z.z / "documents" / "identifiants-1.json").read_text())
    assert revoquer(z, crt(z, "c")) == 0
    capsys.readouterr()
    assert revoquer(z, crt(z, "c"), "--garder", e) == 78 and "document_inconnu" in capsys.readouterr().err
    assert len(list((z.z / "documents").glob("revocations-*"))) == 1


def test_recopie_d_un_certificat_connu_ne_parle_pas_de_voix(v, capsys):  # noqa: F811
    h = crt(v, "h")
    (v.z / "h.crt").write_text(h.read_text())
    liste_de(v, "c", [marque(h)], "zone-a")
    assert revoquer(v, crt(v, "c")) == 0
    dit = capsys.readouterr().out
    assert marque(h) in dit.partition("RECOPIÉES")[2] and "des deux voix" not in dit


@pytest.mark.parametrize("change", [{"organisation": "organisation-b"}, {"pour_zone": "zone-a"}])
def test_ne_redit_que_ses_listes_pour_toute_son_organisation(z, change):  # noqa: F811
    """La passerelle refuse déjà ces deux textes. S'il en passait un, il ne serait pas repris non plus."""
    corps = {"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None, "revoques": [INCONNU], "groupes": [], "documents_gardes": []}
    c, sienne, autre = cas(z), z.z / "documents" / "revocations-x-1.json", z.z / "documents" / "revocations-y-1.json"
    try:
        c.vue.en_place |= {p: signer_revocations(l.ecrire_json(t), c.secours) for p, t in ((sienne, corps), (autre, corps | change))}
        assert c._miennes().keys() == {sienne}
    finally:
        c.vue.r.fermer()
