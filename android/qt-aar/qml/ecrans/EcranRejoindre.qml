import QtQuick
import AgentBusQt

PageDefilante {
    id: ecran

    property var etat
    readonly property var invitation: etat.invitation
    readonly property bool occupe: invitation.phase === "verification" || invitation.phase === "inscription"
    readonly property bool illisible: etat.zone.statut === "illisible"
    property bool saisieOuverte: false
    signal demande(var action)

    // Le code et le lien ne restent jamais à l'écran après usage.
    function envoyerCode() {
        if (ecran.occupe)
            return
        const adresse = champAdresse.text.trim()
        const code = champCode.text.trim()
        champCode.text = ""
        if (adresse !== "" && code !== "")
            demande({ action: "verifier_code", adresse: adresse, code: code })
    }
    function envoyerLien() {
        if (ecran.occupe)
            return
        const lien = champLien.text.trim()
        champLien.text = ""
        if (lien !== "")
            demande({ action: "verifier_lien", lien: lien })
    }

    Texte {
        width: parent.width
        text: Textes.rejoindreTitre
        gras: true
        font.pixelSize: Theme.tailleTitre
        Accessible.role: Accessible.Heading
    }

    Bandeau {
        width: parent.width
        visible: ecran.illisible
        gravite: "erreur"
        titre: Textes.zoneIllisible
        message: ecran.etat.zone.erreur + "\n" + Textes.zoneIllisibleAide
    }
    Bouton {
        width: parent.width
        visible: ecran.illisible
        text: Textes.ancienne
        onClicked: ecran.demande({ action: "ouvrir_ancienne_interface" })
    }

    Bandeau {
        objectName: "refus"
        width: parent.width
        visible: ecran.invitation.message !== ""
        gravite: "erreur"
        titre: ecran.invitation.phase === "apercu" ? Textes.inscriptionRefusee : Textes.invitationRefusee
        message: ecran.invitation.message
    }
    Bandeau {
        width: parent.width
        visible: ecran.occupe
        titre: ecran.invitation.phase === "inscription" ? Textes.inscription : Textes.verification
    }

    Carte {
        width: parent.width
        visible: ecran.invitation.phase === "apercu" || ecran.invitation.phase === "inscription"
        contentItem: Column {
            spacing: Theme.e3
            Texte {
                width: parent.width
                text: ecran.invitation.titre
                gras: true
                font.pixelSize: Theme.tailleSousTitre
                Accessible.role: Accessible.Heading
            }
            Texte {
                width: parent.width
                text: ecran.invitation.resume
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
            }
            Bandeau {
                width: parent.width
                visible: ecran.invitation.avertissement !== ""
                gravite: "attention"
                titre: Textes.avertissement
                message: ecran.invitation.avertissement
            }
            Texte {
                width: parent.width
                visible: ecran.invitation.phase === "apercu"
                text: Textes.apercuNote
                secondaire: true
            }
            Bouton {
                objectName: "rejoindre"
                width: parent.width
                text: Textes.rejoindre
                enabled: ecran.invitation.phase === "apercu"
                onClicked: ecran.demande({ action: "rejoindre", numero: ecran.invitation.numero })
            }
        }
    }

    Texte {
        width: parent.width
        visible: !ecran.illisible
        text: Textes.rejoindreAide
        secondaire: true
    }
    Bouton {
        objectName: "scanner"
        width: parent.width
        implicitHeight: Math.max(Theme.px(64), implicitContentHeight + topPadding + bottomPadding)
        visible: !ecran.illisible
        enabled: !ecran.occupe
        principal: ecran.invitation.phase !== "apercu"
        icone: "code"
        text: Textes.scanner
        onClicked: ecran.demande({ action: "scanner_qr" })
    }
    Bouton {
        objectName: "sansQr"
        width: parent.width
        visible: !ecran.illisible && !ecran.saisieOuverte
        principal: false
        text: Textes.sansQr
        onClicked: ecran.saisieOuverte = true
    }
    Carte {
        width: parent.width
        visible: !ecran.illisible && ecran.saisieOuverte
        contentItem: Column {
            spacing: Theme.e3
            ChampTexte {
                id: champAdresse
                objectName: "adresse"
                width: parent.width
                etiquette: Textes.adresse
                exemple: Textes.adresseExemple
                maximumLength: 300
                inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                onValide: champCode.saisie.forceActiveFocus()
            }
            ChampTexte {
                id: champCode
                objectName: "code"
                width: parent.width
                etiquette: Textes.code
                exemple: Textes.codeExemple
                maximumLength: 64
                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhPreferUppercase
                onValide: ecran.envoyerCode()
            }
            Bouton {
                objectName: "verifierCode"
                width: parent.width
                text: Textes.verifierCode
                enabled: !ecran.occupe && champAdresse.text.trim() !== "" && champCode.text.trim() !== ""
                onClicked: ecran.envoyerCode()
            }
            ChampTexte {
                id: champLien
                objectName: "lien"
                width: parent.width
                etiquette: Textes.lien
                exemple: Textes.lienExemple
                maximumLength: 2048
                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                onValide: ecran.envoyerLien()
            }
            Bouton {
                objectName: "verifierLien"
                width: parent.width
                principal: false
                icone: "lien"
                text: Textes.verifierLien
                enabled: !ecran.occupe && champLien.text.trim() !== ""
                onClicked: ecran.envoyerLien()
            }
        }
    }
}
