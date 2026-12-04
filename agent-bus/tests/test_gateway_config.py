import json

import pytest

from mqtt_agent_bus.config import ConfigError
from mqtt_agent_bus.gateway import load_gateway_config


def write(tmp_path, data):
    path = tmp_path / "gateway.json"
    path.write_text(json.dumps(data) if not isinstance(data, str) else data)
    return path


def test_loads_enabled_servers_only(tmp_path):
    path = write(tmp_path, {"servers": [
        {"name": "a", "server_name": "tools/x/a", "command": "python3", "args": ["s.py"], "max_sessions": 2},
        {"name": "b", "server_name": "tools/x/b", "command": "node", "enabled": False},
    ]})
    (server,) = load_gateway_config(path)
    assert server.name == "a" and server.args == ("s.py",) and server.max_sessions == 2


@pytest.mark.parametrize("content", ["pas du json", {"servers": "x"}, {"servers": [{"name": "a"}]}])
def test_invalid_gateway_config(tmp_path, content):
    with pytest.raises(ConfigError):
        load_gateway_config(write(tmp_path, content))


def test_missing_gateway_config(tmp_path):
    with pytest.raises(ConfigError):
        load_gateway_config(tmp_path / "absent.json")
