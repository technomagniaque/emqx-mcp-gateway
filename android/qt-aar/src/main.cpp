#include <QGuiApplication>
#include <QJniObject>
#include <QQuickStyle>

int main(int argc, char *argv[]) {
    // Qt fixe son échelle à la création de QGuiApplication. Logé dans une activité Android (QtQuickView),
    // il ne reçoit la densité de l'écran qu'après : il garde alors 1 et tout est minuscule. On lui fait
    // lire la densité avant, par sa propre méthode ; un argument nul lit celle du système.
    QJniObject::callStaticMethod<void>("org/qtproject/qt/android/QtDisplayManager", "updateScreenDensity",
                                       "(Landroid/app/Activity;)V", static_cast<jobject>(nullptr));

    QGuiApplication app(argc, argv);
    QQuickStyle::setStyle(QStringLiteral("Basic"));
    return app.exec();
}
