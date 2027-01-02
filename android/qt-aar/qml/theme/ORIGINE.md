# Origine du thème — interface Qt de l'application

- **Source** : https://github.com/Raye-Linux/theme, commit `18a7a9820d635df6eff5ee88123afcc9a1e17e8e`.
- **Licences, lues dans `debian/copyright` de ce commit** :
  - `Files: *` : Copyright 2026 techoraye, **GPL-3+** (cas des fichiers `qml/org/raye/ui/*.qml`) ;
  - `icons/*` : Copyright 2026 techoraye, **CC BY-SA 4.0**.
- Les fichiers QML d'origine n'ont pas d'en-tête de licence : l'auteur, la licence et la source sont
  écrits en tête de chaque fichier repris ici.
- Rien n'est pris de `style/`, ni l'œil, ni le nom ou le mot-symbole du projet d'origine, ni ses fonds
  d'écran, pointeurs ou sons. Notre application n'est pas une version de Raye Linux.

## Composants

| Fichier ici | Fichier d'origine (`qml/org/raye/ui/`) | Modifications |
|---|---|---|
| `Theme.qml` | `Tokens.qml` | valeurs opaques seulement, sans Kirigami ni accent réglable ni second aspect ; noms français ; densité et taille de texte d'Android ; police Inter ; texte inactif plus contrasté |
| `Carte.qml` | `Card.qml` | sans survol |
| `LigneReglage.qml` | `SettingsCard.qml` | sans survol ni Kirigami ni Shapes ; texte qui passe à la ligne au lieu d'être coupé ; plus haute pour le doigt |
| `Bouton.qml` | `AccentButton.qml` | au moins 48 dp, sans survol ni bord éclairé ; icône embarquée |
| `Interrupteur.qml` | `Switch.qml` | zone tactile de 48 dp, sans survol ni texte d'état (**inutilisé** dans les quatre écrans actuels, conservé prêt pour les réglages futurs) |
| `Repere.qml` | `Pill.qml` | horizontal, pour une barre du bas |
| `Bandeau.qml` | `InfoBar.qml` | signe en texte, contour de la couleur de gravité, sans bouton de fermeture |
| `AnneauFocus.qml` | `FocusRing.qml` | un seul contour, sans halo |

`Texte.qml`, `Icone.qml` et `ChampTexte.qml` sont écrits pour ce projet.

## Icônes (`icones/`)

| Icône ici | Icône d'origine (`icons/Raye/actions/24/`) |
|---|---|
| `maison` | `go-home-symbolic` |
| `reglages` | `settings-configure-symbolic` |
| `suivant` | `go-next-symbolic` |
| `precedent` | `go-previous-symbolic` |
| `cadenas` | `lock-symbolic` |
| `information` | `help-about-symbolic` |
| `lien` | `insert-link-symbolic` |
| `coche` | `checkmark-symbolic` (**inutilisée** dans les quatre écrans actuels, conservée pour un usage futur) |

Modifications : styles de couleur KDE retirés, une seule couleur donnée par l'application. Ces fichiers
modifiés restent sous CC BY-SA 4.0. `message`, `envoyer` et `code` sont dessinées pour ce projet.

## Police (`polices/`)

Inter 4.1, https://github.com/rsms/inter/releases/tag/v4.1, SIL Open Font License 1.1 (`OFL-Inter.txt`),
fichiers non modifiés. Empreintes SHA-256 :

- archive `Inter-4.1.zip` : `9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e`
- `Inter-Regular.ttf` : `40d692fce188e4471e2b3cba937be967878f631ad3ebbbdcd587687c7ebe0c82`
- `Inter-SemiBold.ttf` : `78a843fade9d4612a5567302fb595b56976eb5fcebf4fea5a5912d638bafcde3`
