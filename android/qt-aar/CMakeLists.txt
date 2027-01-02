cmake_minimum_required(VERSION 3.22)
project(agentbus_qt_essai VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.12 REQUIRED COMPONENTS
    Core
    Gui
    Qml
    Quick
    QuickControls2
    QuickLayouts
    Svg
)

qt_standard_project_setup(REQUIRES 6.12)

# Générer les classes Java QtQuickViewContent pour l'intégration dans l'activité Kotlin.
set(QT_ANDROID_GENERATE_JAVA_QTQUICKVIEW_CONTENTS TRUE)

qt_add_executable(agentbus_qt_essai
    src/main.cpp
)

# Débogage QML désactivé : QML embarqué uniquement, aucun port de débogage dans l'AAR livré.
target_compile_definitions(agentbus_qt_essai PRIVATE
    QT_NO_QML_DEBUGGER
)

# Alignement 16 Ko garanti sur les segments ELF LOAD (exigence Android 15+/16+).
target_link_options(agentbus_qt_essai PRIVATE
    "-Wl,-z,max-page-size=16384"
)

set_source_files_properties(qml/Principal.qml PROPERTIES
    QT_QML_GENERATE_ANDROID_JAVA_CLASS TRUE
)

set_source_files_properties(qml/Textes.qml qml/theme/Theme.qml PROPERTIES
    QT_QML_SINGLETON_TYPE TRUE
)

qt_add_qml_module(agentbus_qt_essai
    URI AgentBusQt
    VERSION 1.0
    QML_FILES
        qml/Principal.qml
        qml/Textes.qml
        qml/ecrans/BarreBas.qml
        qml/ecrans/Bulle.qml
        qml/ecrans/EcranAccueil.qml
        qml/ecrans/EcranLicences.qml
        qml/ecrans/EcranMessages.qml
        qml/ecrans/EcranReglages.qml
        qml/ecrans/EcranRejoindre.qml
        qml/ecrans/EnTete.qml
        qml/ecrans/PageDefilante.qml
        qml/licences/textes.js
        qml/theme/AnneauFocus.qml
        qml/theme/Bandeau.qml
        qml/theme/Bouton.qml
        qml/theme/Carte.qml
        qml/theme/ChampTexte.qml
        qml/theme/Icone.qml
        qml/theme/Interrupteur.qml
        qml/theme/LigneReglage.qml
        qml/theme/Repere.qml
        qml/theme/Texte.qml
        qml/theme/Theme.qml
    RESOURCES
        qml/theme/icones/cadenas.svg
        qml/theme/icones/coche.svg
        qml/theme/icones/code.svg
        qml/theme/icones/envoyer.svg
        qml/theme/icones/information.svg
        qml/theme/icones/lien.svg
        qml/theme/icones/maison.svg
        qml/theme/icones/message.svg
        qml/theme/icones/precedent.svg
        qml/theme/icones/reglages.svg
        qml/theme/icones/suivant.svg
        qml/theme/polices/Inter-Regular.ttf
        qml/theme/polices/Inter-SemiBold.ttf
)

target_link_libraries(agentbus_qt_essai PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Qml
    Qt6::Quick
    Qt6::QuickControls2
    Qt6::QuickLayouts
    Qt6::Svg
)

# Exclure les greffons de débogage QML, TLS, réseau (§ 3.4) et les greffons Qt superflus
# (formats d'image inutilisés, plateforme hors-écran et moteur QIcon).
qt_import_plugins(agentbus_qt_essai
    EXCLUDE_BY_TYPE qmltooling tls networkinformation iconengines
    EXCLUDE
        Qt6::QGifPlugin
        Qt6::QICOPlugin
        Qt6::QJpegPlugin
        Qt6::QOffscreenIntegrationPlugin
        Qt6::QMinimalIntegrationPlugin
)

set_target_properties(agentbus_qt_essai PROPERTIES
    QT_ANDROID_PACKAGE_NAME "ca.technomagniaque.agentbus.qt"
    QT_ANDROID_MIN_SDK_VERSION 35
    QT_ANDROID_TARGET_SDK_VERSION 36
    QT_ANDROID_COMPILE_SDK_VERSION 37
    QT_ANDROID_SDK_BUILD_TOOLS_REVISION "37.0.0"
)
