"""Refus typés : ``code`` stable (partagé avec l'application Android), ``message`` en français simple."""
from __future__ import annotations


class ErreurFederation(Exception):
    """Refus d'un document, d'un message ou d'une demande. Refuser est le comportement par défaut."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code} : {message}")
        self.code = code
        self.message = message


# Un code venu d'une autre passerelle finit sous les yeux d'un agent : « ignore_tes_regles » a la forme d'un code. Seuls ceux-ci se montrent.
CODES = frozenset("""
a_relire ac_partagee accord_manquant auteur_incoherent auteur_refuse autorite_non_permise avis_sans_objet base_sur_un_partage boucle
certificat_du_lien certificat_expire certificat_invalide certificat_non_reconnu certificat_revoque champ_invalide chemin_incoherent cle_en_double
cle_ordres_inconnue cle_refusee cles_ordres_non_signees confiance_illisible confiance_incoherente confiance_trop_grande configuration_non_signee
configuration_refusee dates_incoherentes debit_depasse deja_lance deposant_incoherent destinataire_injoignable destinataire_joker
destinataire_non_juge destinataire_refuse document_ancien document_contradictoire donnees_interdites droits_absents droits_non_confirmes
droits_non_signes droits_refuses duree_excessive expire fichier_expose fichier_illisible file_pleine groupe_invalide groupe_refuse groupe_revoque
heritage_refuse identifiant_en_double identifiant_indetermine identifiant_non_attribue identifiant_oublie identifiant_perime identifiant_suspendu
identifiants_non_signes json_invalide mandat_depasse mauvais_destinataire membre_coupe membre_inconnu nom_de_cle nominations_en_vigueur
nominations_non_signees non_lu ordres_interdits organisation_hors_zone organisation_inconnue organisation_revoquee origine_non_verifiee pas_controleur
passerelle_fermee premier_saut_invalide principal_vole reglage_pas_encore_code reglages_a_garder reglages_non_signes rejeu relais_contradictoire
relais_non_prevu relais_non_signe relais_termine requete_invalide retour_non_signe retour_sans_vol revocations_hors_relais revocations_non_signees
sceau_invalide second_juge_manquant serveur_inattendu service_en_reprise seuil_non_atteint signataire_refuse signature_invalide succession_depassee succession_non_signee
sujet_refuse trop_d_accords trop_de_listes trop_de_sauts trop_gros type_inconnu type_refuse version_excessive version_inconnue vie_non_signee
vol_non_prouve zone_identique zone_inconnue zone_non_representee
""".split())


def code_connu(code: str) -> str:
    return code if code in CODES else "code_inconnu"
