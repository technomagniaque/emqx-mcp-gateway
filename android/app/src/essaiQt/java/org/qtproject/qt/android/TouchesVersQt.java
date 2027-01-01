package org.qtproject.qt.android;

/**
 * Remet à Qt une touche reçue par notre activité.
 *
 * Qt 6.12.1 ne lit les touches que dans sa propre activité (QtActivityBase.onKeyDown). Dans une vue
 * intégrée (QtQuickView), personne ne les lui donne : la touche Effacer du clavier virtuel et le
 * clavier physique restent sans effet. L'entrée native de Qt n'est visible que dans ce paquet, d'où
 * l'emplacement de cette classe. Si Qt la change, la construction échoue au lieu de se taire.
 */
public final class TouchesVersQt {
    private TouchesVersQt() {}

    public static void appuyer(int touche, int caractere, int modificateurs, boolean repetition) {
        QtInputDelegate.keyDown(touche, caractere, modificateurs, repetition);
    }

    public static void relacher(int touche, int caractere, int modificateurs, boolean repetition) {
        QtInputDelegate.keyUp(touche, caractere, modificateurs, repetition);
    }
}
