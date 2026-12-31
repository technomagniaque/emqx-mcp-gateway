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

set_source_files_properties(qml/EcranEssai.qml PROPERTIES
    QT_QML_GENERATE_ANDROID_JAVA_CLASS TRUE
)

qt_add_qml_module(agentbus_qt_essai
    URI AgentBusQt
    VERSION 1.0
    QML_FILES
        qml/EcranEssai.qml
)

target_link_libraries(agentbus_qt_essai PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Qml
    Qt6::Quick
    Qt6::QuickControls2
    Qt6::QuickLayouts
)

# Exclure les greffons de débogage QML, TLS et réseau de l'AAR livré (§ 3.4).
qt_import_plugins(agentbus_qt_essai
    EXCLUDE_BY_TYPE qmltooling tls networkinformation
)

set_target_properties(agentbus_qt_essai PROPERTIES
    QT_ANDROID_PACKAGE_NAME "ca.technomagniaque.agentbus.qt"
    QT_ANDROID_MIN_SDK_VERSION 35
    QT_ANDROID_TARGET_SDK_VERSION 36
    QT_ANDROID_COMPILE_SDK_VERSION 37
    QT_ANDROID_SDK_BUILD_TOOLS_REVISION "37.0.0"
)
