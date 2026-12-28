"""``montrer`` : ce qu'un dossier dit, sans rien changer et sans jamais s'arrêter sur un mauvais document."""
from __future__ import annotations

import hashlib
import json
from datetime import timedelta

import pytest
import test_remplacer as rp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from test_bloquer import publier
from test_bloquer import signer as bloquer
from test_configuration_admin import CONNECTEUR
from test_configuration_admin import signer as configurer
from test_demandes import PHRASE, admin, lieu, modele, porter  # noqa: F401
from test_documents_admin import PREMIER, regler, zone  # noqa: F401
from test_droits_admin import accorder, accords, droits, regle, signer, z  # noqa: F401
from test_retraits import interim, marque, rendre  # noqa: F401
from test_voler import declarer, prouver, v, voler  # noqa: F401

from mqtt_agent_bus.federation import documents as do
from mqtt_agent_bus.federation import lecture as l
from mqtt_agent_bus.federation import montrer as mo
from mqtt_agent_bus.federation.erreurs import ErreurFederation
from mqtt_agent_bus.federation import nominations as nm
from mqtt_agent_bus.federation import phrase as ph
from mqtt_agent_bus.federation import releve as rv
from mqtt_agent_bus.federation import vues
from mqtt_agent_bus.federation.preuves import preuve
from mqtt_agent_bus.federation.reseau import maintenant_utc
from mqtt_agent_bus.federation.revocations import signer_revocations


def voir(x, capsys, *mots, code=0):
    capsys.readouterr()
    assert admin("montrer", x.z, *mots) == code
    dit = capsys.readouterr().out
    return dit


def photo(d):
    return {p: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in d.rglob("*") if p.is_file()}


def test_une_zone_neuve(zone, capsys):  # noqa: F811
    dit = voir(zone, capsys)
    assert dit.splitlines()[0] == dit.splitlines()[-1] == mo.LIMITE and "Aucun document ici pour : zone-a" in dit
    dit = voir(zone, capsys, "--zone", "zone-a")
    assert "le contrôleur principal" in dit and "aucun réglage en vigueur" in dit and "rien ne passe vers une autre zone" in dit
    assert admin("montrer", zone.z, "--zone", "zone-inconnue") != 0
    assert regler(zone, *PREMIER) == 0
    assert "AUCUN administrateur de toute la zone ne compte" in voir(zone, capsys)
    c = json.loads((zone.z / "confiance.json").read_text())
    (zone.z / "confiance.json").write_text(json.dumps({**c, "certificats_revoques": ["ab" * 32]}))
    assert "écrits dans confiance.json : abab abab" in voir(zone, capsys)


def test_sans_terminal_sans_cle_et_sans_rien_changer(v, capsys):  # noqa: F811
    v.terminal = False
    avant = photo(v.racine)
    dit = voir(v, capsys)
    assert photo(v.racine) == avant
    assert "le contrôleur principal" in dit and "primaire : serveur-g" in dit and "secondaire : serveur-h" in dit
    assert "admin-1 : toute la zone" in dit and "NE COMPTE PAS" not in dit and "AUCUN administrateur" not in dit and "(seuil : 1)" in dit and "ATTENTION, moins sûr" not in dit


def test_droits(z, capsys):  # noqa: F811
    signer(z, capsys, sortie=[regle()])
    dit = voir(z, capsys)
    assert "avec zone-b, version 1 : rien n’est permis" in dit and "SANS ACCORD VALABLE, donc fermé : agent-serveur-a" in dit and "s'arrête le 2" in dit
    droits(z, "--voir", sortie=[regle()])
    assert accorder(z) == 0
    signer(z, capsys, sortie=[regle()], accords=accords(z))
    dit = voir(z, capsys, "--zone", "zone-a")
    assert "avec zone-b, version 2 : 1 règle(s)" in dit and "SANS ACCORD" not in dit and "version 1 :" not in dit


def test_bloques_leves_suspendus(z, capsys):  # noqa: F811
    publier(z, 1, {"mobile-m": 2, "agent-n": 1}, suspendus=["mobile-s"])
    dit = voir(z, capsys)
    assert "mobile-m et ses remplaçants jusqu’à mobile-m.r2 : bloqué pour toujours" in dit and "agent-n : bloqué pour toujours" in dit and "mobile-s : suspendu" in dit


def test_principal_vole_puis_rendu(interim, capsys):  # noqa: F811
    v = interim  # noqa: F811
    dit = voir(v, capsys)
    assert "serveur-g (claude@serveur-g), pouvoirs complets, à la place du contrôleur principal déclaré volé" in dit and "certificat déclaré volé : controleur-zone-a" in dit
    assert "souscontroleur-serveur-g de organisation-a : certificat inconnu ici" in dit and "mobile-m : bloqué pour toujours" in dit
    rendre(v)
    dit = voir(v, capsys)
    assert "le rôle lui a été rendu après un vol" in dit and "à la place du" not in dit and "mobile-m : bloqué pour toujours" in dit


@pytest.mark.parametrize("nom,texte,mot", [("droits-zone-b-7.json", "{", "ILLISIBLE"), ("identifiants-9.json", '{"corps":"{\\"emis\\":\\"2026-12-01T00:00:00Z\\"}","signatures":[]}', "REFUSÉ")])
def test_un_mauvais_document_se_dit_sans_arreter(v, capsys, nom, texte, mot):  # noqa: F811
    p = v.z / "documents" / nom
    p.write_text(texte)
    p.chmod(0o600)
    dit = voir(v, capsys, code=1)
    assert f"{nom} : {mot}" in dit and "primaire : serveur-g" in dit


def test_un_signataire_revoque_depuis(z, capsys):  # noqa: F811
    """Admis à sa date, le document ne compte plus : les deux se disent."""
    publier(z, 1, {"mobile-m": 1})
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc() + timedelta(seconds=1)), "pour_zone": None,
                           "revoques": [marque(z, "c")], "groupes": [], "documents_gardes": []})
    z.terminal = True
    (z.z / "documents" / "revocations-s1-1.json").write_text(signer_revocations(texte, do._signataire(z.racine / "s1")))
    dit = voir(z, capsys, code=1)
    assert "identifiants-1.json : NE COMPTE PLUS, certificat_revoque" in dit and "mobile-m" not in dit
    assert "controleur-zone-a" in dit.partition("LISTES DE RÉVOCATION")[2].partition("CONFIGURATIONS")[0]
    texte, _ = mo.lignes([z.z], maintenant_utc() + timedelta(days=700))
    signes = "\n".join(texte).partition("EXPIRENT")[2].partition("DOCUMENTS QUI")[0]
    assert "reglages-1.json" in signes and "identifiants-1.json" not in signes          # déjà tombé : son échéance n'apprend rien


def test_liste_d_un_secours_revoque(z, capsys):  # noqa: F811
    """Un seul autre secours le nomme sans l'écarter : le dire révoqué serait faux. À deux, sa propre liste n'écarte plus personne."""
    z.terminal = True
    assert admin("demander", "secours", "organisation-a", "--numero", "3", "--dossier", z.racine / "s3") == 0
    porter(z, z.racine / "s3")
    assert admin("certifier", z.usb, "--autorites", z.org) == 0 and admin("installer", z.usb, "--dossier", z.racine / "s3") == 0
    (secours,) = rv.signataires(json.dumps({"cert_pem": do._signataire(z.racine / "s1").cert_pem}))
    instant = maintenant_utc()

    def publie(qui, vise, n):
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(instant + timedelta(seconds=n)), "pour_zone": None,
                               "revoques": [vise], "groupes": [], "documents_gardes": []})
        (z.z / "documents" / f"revocations-{qui}-1.json").write_text(signer_revocations(texte, do._signataire(z.racine / qui)))

    def listes():
        dit = "\n".join(mo.lignes([z.z], instant + timedelta(seconds=5))[0]).partition("LISTES DE RÉVOCATION")[2].partition("CONFIGURATIONS")[0]
        return {x.split()[0][-1]: x for x in dit.splitlines() if x.strip()}
    publie("s1", marque(z, "c"), 0)
    publie("s2", secours[1], 1)
    dites = listes()
    assert "PAS RÉVOQUÉ" in dites["2"] and "PAS RÉVOQUÉ" not in dites["1"] and "n'écarte plus" not in dites["1"]
    publie("s3", secours[1], 2)
    dites = listes()
    assert "n'écarte plus personne" in dites["1"] and all("n'écarte plus" not in dites[n] and "PAS RÉVOQUÉ" not in dites[n] for n in "23")


def test_ni_lui_meme_ni_un_controleur_ne_revoquent_un_secours(z, capsys):  # noqa: F811
    z.terminal = True
    (secours,) = rv.signataires(json.dumps({"cert_pem": do._signataire(z.racine / "s1").cert_pem}))
    for qui, par, zone_ in (("s1", do._signataire(z.racine / "s1"), None), ("s2", do._signataire(z.racine / "s2"), None), ("c", vues.controleur(z.racine / "c", "zone-a"), "zone-a")):
        texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": zone_,
                               "revoques": [secours[1]], "groupes": [], "documents_gardes": []})
        (z.z / "documents" / f"revocations-{qui}-1.json").write_text(signer_revocations(texte, par))
    dit = voir(z, capsys).partition("LISTES DE RÉVOCATION")[2].partition("CONFIGURATIONS")[0]
    assert dit.count("PAS RÉVOQUÉ") == 3 and "n'écarte plus" not in dit


def test_primaire_aux_pouvoirs_limites(v, capsys):  # noqa: F811
    v.terminal = True
    assert regler(v, "--regler", "vol=2") == 0 and declarer(v) == 0 and prouver(v, "--identite", v.racine / "g") == 0
    assert "serveur-g (claude@serveur-g), pouvoirs limités" in voir(v, capsys)


def test_rien_ne_commande_le_terminal(v, capsys, monkeypatch):  # noqa: F811
    """Même si une lecture laissait un jour passer un tel nom."""
    monkeypatch.setattr(mo._Vue, "_role", lambda *_: iter([SALE]))
    assert all(x.isprintable() for x in voir(v, capsys).splitlines())


@pytest.mark.parametrize("corps", [7, [], {}, None, True])
def test_corps_qui_n_est_pas_un_texte(corps):
    with pytest.raises(ErreurFederation, match="champ_invalide"):
        do.corps_de(json.dumps({"corps": corps}))


def test_ce_qui_expire(v, capsys):  # noqa: F811
    assert "EXPIRENT D'ICI 60 JOURS\n  aucun" in voir(v, capsys)
    texte, code = mo.lignes([v.z], maintenant_utc() + timedelta(days=700))
    dit = "\n".join(texte)
    assert "a signé" in dit.partition("EXPIRENT")[2] and "PASSÉ" not in dit and code == 0


def test_remplace_puis_leve(z, capsys):  # noqa: F811
    bloquer(z, capsys, "mobile-g", "mobile-h")
    assert rp.remplacer(z, "mobile-g", "--voir") == 0 and rp.accorder(z) == 0
    rp.finir(z, capsys)
    assert rp.remplacer(z, "mobile-h", "--lever", "--voir") == 0 and rp.accorder(z) == 0
    rp.finir(z, capsys)
    dit = voir(z, capsys)
    assert "mobile-g : bloqué ; mobile-g.r2 a repris ses droits" in dit and "mobile-h : blocage levé, la machine compte de nouveau" in dit


def test_administrateur_nomme_a_deux_puis_bloque(z, capsys):  # noqa: F811
    z.terminal = True
    assert regler(z, "--regler", "nomination=principal_et_administrateur") == 0
    fiche, cle = json.loads(z.fiche[1].read_text())["admin-2"], ph.ouvrir(z.cle[0].read_text(), PHRASE)
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "nom": "admin-2", "genre": fiche["genre"], "cle": fiche["cle"], "groupe": None,
                           "emis": l.ecrire_date(maintenant_utc())})
    accord = preuve(texte, cle.public_key(), cle.sign(nm.octets_nomination(texte), ec.ECDSA(hashes.SHA256())))
    corps = l.ecrire_json({"v": 1, "organisation": "organisation-a", "zone": "zone-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "nominations": [accord]})
    (z.z / "documents" / "nominations-1.json").write_text(nm.signer_nominations(corps, vues.controleur(z.racine / "c", "zone-a"), []))
    dit = voir(z, capsys)
    assert "admin-1 : toute la zone" in dit and "admin-2 : toute la zone" in dit and "NE COMPTE PAS" not in dit
    publier(z, 1, {"admin-1": 1})
    dit = voir(z, capsys)
    (ligne,) = [x for x in dit.splitlines() if x.startswith("    admin-1 : toute")]
    assert "NE COMPTE PAS" in ligne


def test_configuration(z, capsys):  # noqa: F811
    configurer(z, capsys, CONNECTEUR)
    assert "configuration-passerelle-1-1.json : version 1" in voir(z, capsys)


def test_autre_zone(v, capsys):  # noqa: F811
    """Le dossier d'une autre zone sert à juger, et se montre avec elle."""
    c = json.loads((v.z / "confiance.json").read_text())
    c["zones"]["zone-c"] = json.loads(json.dumps(c["zones"]["zone-a"]))
    (v.z / "confiance.json").write_text(json.dumps(c))
    autre = v.racine / "zc"
    (autre / "documents").mkdir(parents=True)
    (autre / "confiance.json").write_text(json.dumps(c))
    assert admin("reglages", "zone-c", "--dossier", autre, "--secours", v.racine / "s1", "--administrateur", v.fiche[1], "--regler", "genres=phrase") == 0
    assert "Aucun document ici pour : zone-c" in voir(v, capsys)
    dit = voir(v, capsys, "--autre-zone", autre)
    assert "ZONE zone-c" in dit and "admin-2 : toute la zone" in dit.partition("ZONE zone-c")[2] and "Aucun document ici" not in dit
    assert "Aucun document ici" not in voir(v, capsys, "--zone", "zone-a")
    signer(v, capsys, sortie=[regle()])
    un, _, deux = voir(v, capsys, "--autre-zone", autre).partition("ZONE zone-c")
    assert "avec zone-b, version 1" in un and "aucun document en vigueur" in deux
    v.terminal = True
    voler(v)
    un, _, deux = voir(v, capsys, "--autre-zone", autre, code=1).partition("ZONE zone-c")      # les droits signés par l'accusé tombent
    assert "certificat déclaré volé" in un and "volé" not in deux.partition("Successeurs")[0]


def test_deux_organisations(v, capsys):  # noqa: F811
    """Une partie par organisation ; ce que l'une a signé ne passe pas pour l'autre."""
    c = json.loads((v.z / "confiance.json").read_text())
    c["organisations"]["organisation-b"] = json.loads(json.dumps(c["organisations"]["organisation-a"]))
    from federation_outils import Autorite
    for k in ("ac_pem", "ac_appareils_pem"):
        if k in c["organisations"]["organisation-b"]:
            c["organisations"]["organisation-b"][k] = Autorite("organisation-b").pem
    c["zones"]["zone-a"]["organisations"] = ["organisation-a", "organisation-b"]
    c["zones"]["zone-a"]["controleurs"]["organisation-b"] = "claude@serveur-b"
    (v.z / "confiance.json").write_text(json.dumps(c))
    dit = voir(v, capsys)
    a, _, b = dit.partition("ZONE zone-a, gérée par organisation-b")
    b = b.partition("LISTES DE")[0]
    assert "admin-1" in a and "primaire : serveur-g" in a and "claude@serveur-b" in b and "aucun réglage en vigueur" in b and "admin-1" not in b and "primaire" not in b


SALE = "\x1b]0;titre\x07\x1b[2J\u202e"
MAUVAIS = {
    "vide": "", "liste": "[]", "sans corps": "{}", "corps liste": {"corps": "[]"}, "sans certificat": {}, "signatures en texte": {"signatures": "x"}, "signature vide": {"signatures": [{}]},
    "certificat faux": {"cert_pem": SALE, "sig": ""}, "certificats faux": {"signatures": [{"cert_pem": SALE, "sig": "", "organisation": SALE}]},
    "zone sale": {"corps": {"zone": SALE, "organisation": SALE}}, "champ sale": {"corps": {SALE: SALE}}, "date sale": {"corps": {"emis": SALE}}, "date absente": {"corps": {"emis": None}},
    "nombre": {"corps": {"zone": 7, "mandat": "x"}}}


@pytest.mark.parametrize("cas", MAUVAIS)
def test_document_hostile(v, capsys, cas):  # noqa: F811
    """Quel que soit le genre annoncé par le nom du fichier : dit, jamais suivi, et le terminal ne reçoit aucune commande."""
    m, date = MAUVAIS[cas], {"emis": "2026-12-01T00:00:00Z", "v": 1}
    if isinstance(m, dict):
        m = {"corps": {}, **m}
        m = json.dumps({**m, "corps": m["corps"] if isinstance(m["corps"], str) else json.dumps({**date, **m["corps"]})})
    genres = ("reglages", "nominations", "succession", "revocations", "identifiants", "droits-zone-b", "configuration-passerelle-1", "vol", "retour")
    for g in genres:
        (v.z / "documents" / f"{g}-90.json").write_text(m)
    (v.z / "documents" / f"droits-{SALE}-1.json").write_text(m)
    (v.z / "faux.crt").write_text(SALE)
    avant = photo(v.racine)
    dit = voir(v, capsys, code=1)
    assert photo(v.racine) == avant
    assert all(x.isprintable() for x in dit.splitlines()) and all(f"{g}-90.json : " in dit for g in genres)
    assert "primaire : serveur-g" in dit and "admin-1 : toute la zone" in dit and dit.splitlines()[-1] == mo.LIMITE


def test_la_plus_longue_liste_admise_se_lit(v, capsys):  # noqa: F811
    """Une révocation est définitive : la liste grandit. Au plus long, l'outil doit encore déclarer un vol et montrer le dossier."""
    from mqtt_agent_bus.federation.rejeu import Rejeu
    from mqtt_agent_bus.federation.revocations import MAX_EMPREINTES
    texte = l.ecrire_json({"v": 1, "organisation": "organisation-a", "mandat": 1, "version": 1, "emis": l.ecrire_date(maintenant_utc()), "pour_zone": None,
                           "revoques": [f"{n:064x}" for n in range(1, MAX_EMPREINTES)] + [marque(v, "h")], "groupes": [], "documents_gardes": []})
    (v.z / "documents" / "revocations-s1-1.json").write_text(signer_revocations(texte, do._signataire(v.racine / "s1")))
    r = Rejeu([v.z], maintenant_utc())
    r.fermer()
    assert not r.refus and len(r.confiance.listes["organisation-a", "admin-organisation-a-1", None].revoques) == MAX_EMPREINTES
    dit = voir(v, capsys)
    assert "10000 autres certificats, inconnus ici" in dit and len(dit) < 10000
    assert "souscontroleur-serveur-h" not in dit                                     # rien d'admis ici ne porte ce certificat : son nom ne s'invente pas
    (v.z / "h.crt").write_text((v.racine / "h" / "souscontroleur-serveur-h.crt").read_text())
    assert "souscontroleur-serveur-h" in (dit := voir(v, capsys)) and "9999 autres" in dit
