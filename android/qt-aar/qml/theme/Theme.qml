pragma Singleton

// Couleurs, tailles et police de l'interface : aucun autre fichier QML n'écrit une couleur.
// Valeurs tirées de qml/org/raye/ui/Tokens.qml du thème d'origine, modifiées : voir ORIGINE.md.
import QtQuick

QtObject {
    id: theme

    property bool sombre: false
    // Taille de texte choisie dans les réglages d'Android (fontScale), de 1 à 2 en pratique.
    property real echelleTexte: 1

    // Densité, compensée ici et nulle part ailleurs. Logé dans une activité Android, Qt 6.12.1 garde une
    // échelle de 1 et donne à sa fenêtre une taille en pixels (resizeWindow, androidwindowembedding.cpp).
    // Lui imposer la densité de l'écran élargirait la fenêtre d'autant, essayé sur l'émulateur : l'écran
    // travaille donc en pixels et multiplie lui-même. Si une version de Qt corrige son échelle, dp revient à 1.
    property real densiteAndroid: 1
    property real ratioQt: 1
    readonly property real dp: ratioQt > 1.05 ? 1 : Math.max(1, densiteAndroid)

    // --- couleurs (nuit / jour) -------------------------------------------------
    readonly property color fond: sombre ? "#141318" : "#F5F4F7"
    readonly property color carte: sombre ? "#212026" : "#FFFFFF"
    readonly property color cartePressee: sombre ? "#28272D" : "#F2F1F4"
    readonly property color champ: sombre ? "#26252B" : "#FDFDFD"
    readonly property color champPresse: sombre ? "#201F25" : "#F2F1F4"
    readonly property color champInactif: sombre ? "#1C1B20" : "#F2F1F4"

    readonly property color texte: sombre ? "#F1F0F4" : "#17151C"
    readonly property color texteSecondaire: sombre ? "#B5B3BC" : "#54525B"
    readonly property color texteInactif: sombre ? "#97949F" : "#6C6975"

    readonly property color accent: "#7B3CFF"
    readonly property color accentPresse: sombre ? "#6A2FE6" : "#5F27D6"
    readonly property color accentInactif: sombre ? "#3A2A5E" : "#C9B8F2"
    readonly property color texteAccent: sombre ? "#B48CFF" : "#6A2FE6"
    readonly property color texteSurAccent: "#FFFFFF"
    readonly property color texteSurAccentInactif: sombre ? "#B5B3BC" : "#17151C"

    readonly property color erreur: sombre ? "#FF6B85" : "#C4264B"
    readonly property color attention: sombre ? "#FFC857" : "#945E00"
    readonly property color succes: sombre ? "#5FE0A1" : "#0E7A47"

    readonly property color trait: sombre ? "#33323A" : "#E1E0E4"
    readonly property color traitChamp: sombre ? "#8B8893" : "#85828D"
    readonly property color transparent: "transparent"

    // --- formes et marges, sur une grille de 4 ------------------------------------
    readonly property real coinControle: px(4)
    readonly property real coinCarte: px(8)
    readonly property real e1: px(4)
    readonly property real e2: px(8)
    readonly property real e3: px(12)
    readonly property real e4: px(16)
    readonly property real e6: px(24)
    readonly property real trait1: Math.max(1, Math.round(dp))
    // Plus petite zone que le doigt doit pouvoir toucher.
    readonly property real zoneTactile: px(48)
    readonly property real largeurLecture: px(640)

    // --- texte ---------------------------------------------------------------------
    readonly property FontLoader _normale: FontLoader { source: "polices/Inter-Regular.ttf" }
    readonly property FontLoader _grasse: FontLoader { source: "polices/Inter-SemiBold.ttf" }
    readonly property string police: _normale.name
    readonly property real tailleTitre: sp(24)
    readonly property real tailleSousTitre: sp(18)
    readonly property real tailleCorps: sp(16)
    readonly property real taillePetite: sp(14)

    readonly property int dureeCourte: 120

    function px(n) { return n * dp }
    function sp(n) { return Math.round(n * dp * echelleTexte) }
}
