from dataclasses import replace

import pytest

from mqtt_agent_bus.config import ConfigError, load_config, parse_env_file


def test_env_file_parsing_strips_quotes_and_comments(tmp_path):
    path = tmp_path / "c.env"
    path.write_text('# commentaire\nexport MQTT_HOST="broker.example"\nMQTT_PORT=8883\n\n')
    assert parse_env_file(path) == {"MQTT_HOST": "broker.example", "MQTT_PORT": "8883"}


def test_env_file_invalid_line(tmp_path):
    path = tmp_path / "c.env"
    path.write_text("pas une affectation\n")
    with pytest.raises(ConfigError):
        parse_env_file(path)


def base_env(tmp_path, **extra):
    env = {"MQTT_AGENT_BUS_CONFIG": str(tmp_path / "absent.env"), "MQTT_HOST": "broker.example"}
    env.update(extra)
    return env


def test_missing_explicit_config_file_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(base_env(tmp_path))


def test_defaults_tls_port_and_random_instance(tmp_path):
    (tmp_path / "absent.env").write_text("")
    cfg = load_config(base_env(tmp_path, AGENT_KIND="Claude", AGENT_HOST="Portable"))
    assert cfg.port == 8883
    assert cfg.check_hostname is True
    assert cfg.me.kind == "claude" and cfg.me.host == "portable"
    assert cfg.persistent is False and len(cfg.me.instance) == 6


def test_stable_instance_enables_persistent_session(tmp_path):
    (tmp_path / "absent.env").write_text("")
    cfg = load_config(base_env(tmp_path, AGENT_INSTANCE="daemon"))
    assert cfg.persistent is True and cfg.me.instance == "daemon"


def test_file_values_are_overridden_by_environment(tmp_path):
    (tmp_path / "absent.env").write_text("MQTT_HOST=file.example\nMQTT_PORT=1\n")
    cfg = load_config(base_env(tmp_path, MQTT_PORT="8884"))
    assert cfg.host == "broker.example" and cfg.port == 8884


@pytest.mark.parametrize(
    "extra",
    [
        {"MQTT_HOST": ""},
        {"MQTT_PORT": "abc"},
        {"MQTT_PORT": "70000"},
        {"MQTT_PASSWORD": "x"},
        {"MQTT_CA_FILE": "/nexiste/pas"},
        {"BUS_PREFIX": "a/#"},
        {"MQTT_TLS_CHECK_HOSTNAME": "peut-être"},
    ],
)
def test_invalid_settings(tmp_path, extra):
    (tmp_path / "absent.env").write_text("")
    with pytest.raises(ConfigError):
        load_config(base_env(tmp_path, **extra))


def test_password_file(tmp_path):
    (tmp_path / "absent.env").write_text("")
    secret = tmp_path / "pw"
    secret.write_text("s3cret\n")
    cfg = load_config(base_env(tmp_path, MQTT_USERNAME="u", MQTT_PASSWORD_FILE=str(secret)))
    assert cfg.password == "s3cret"


def test_un_connecteur_n_est_jamais_coordinateur():
    base = {"MQTT_HOST": "broker.test", "MQTT_AGENT_BUS_CONNECTEURS": "connecteur-zone-a, connecteur-zone-b"}
    assert load_config(base).connecteurs == ("connecteur-zone-a", "connecteur-zone-b")
    for champ in ("coordinateurs", "signataires_proprietaire"):
        with pytest.raises(ConfigError, match="connecteur"):
            replace(load_config(base), **{champ: ("agent-x", "connecteur-zone-b")})
