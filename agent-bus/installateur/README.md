# Installateur `mqtt-agent-bus`

Installateur guidé en Python (>= 3.10), sans outils GNU ni supposition sur `systemd` ou `launchd`.
L'amorce shell `installateur/lancer.sh` fonctionne sous `bash` et `zsh` (et refuse tout autre shell).

## Lancement

```sh
bash installateur/lancer.sh --verifier-amorce
```

## Essais (Podman isolé, `--network none`)

Essais courts (< 5 s, par défaut pour les validations rapides) :

```sh
nice podman run --rm --network none --memory 1g --user 1000:1000 \
  -e HOME=/tmp -e PYTHONPYCACHEPREFIX=/tmp/pyc \
  -v "$PWD":/w:ro localhost/relecture-passerelle:2 sh -c \
  'cd /w && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/w:/w/src pytest -p no:cacheprovider -v -m "not long" installateur/tests/'
```

Essais longs (`long`, > 40 s chacun — parcours complets avec les vraies commandes `admin` et `scrypt`) :

```sh
nice podman run --rm --network none --memory 1g --user 1000:1000 \
  -e HOME=/tmp -e PYTHONPYCACHEPREFIX=/tmp/pyc \
  -v "$PWD":/w:ro localhost/relecture-passerelle:2 sh -c \
  'cd /w && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/w:/w/src pytest -p no:cacheprovider -v -m long installateur/tests/'
```

Suite complète de l'installateur (courts + longs) :

```sh
nice podman run --rm --network none --memory 1g --user 1000:1000 \
  -e HOME=/tmp -e PYTHONPYCACHEPREFIX=/tmp/pyc \
  -v "$PWD":/w:ro localhost/relecture-passerelle:2 sh -c \
  'cd /w && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/w:/w/src pytest -p no:cacheprovider -v installateur/tests/'
```

Essai « vraie racine » (`/` en `root`, deux `tmpfs` hors ligne, aucun montage en écriture hôte) :

```sh
nice podman run --rm --network none --memory 1g \
  --mount type=tmpfs,destination=/mnt/copie1 \
  --mount type=tmpfs,destination=/mnt/copie2 \
  -e HOME=/tmp -e PYTHONPYCACHEPREFIX=/tmp/pyc \
  -e MQTT_AGENT_BUS_ESSAI_RACINE_CONTENEUR=1 \
  -v "$PWD":/w:ro localhost/relecture-passerelle:2 sh -c \
  'cd /w && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/w:/w/src pytest -p no:cacheprovider -v -m vraie_racine installateur/tests/'
```

Note : `zsh` est absent de l'image `localhost/relecture-passerelle:2` ; l'amorce sous `zsh` doit être essayée sur un poste équipé de `zsh`.
