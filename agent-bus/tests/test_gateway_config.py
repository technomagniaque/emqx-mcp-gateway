import json
import os

import pytest

from mqtt_agent_bus.config import ConfigError
from mqtt_agent_bus.gateway import load_gateway_config, load_gateway_file


def write(tmp_path, data, mode=0o600):
    path = tmp_path / "gateway.json"
    path.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
    os.chmod(path, mode)
    return path


def test_loads_enabled_servers_only(tmp_path):
    path = write(tmp_path, {
        "audit": {"path": str(tmp_path / "audit.jsonl"), "max_bytes": 4096, "backup_count": 3},
        "servers": [
            {
                "name": "a",
                "server_name": "tools/x/a",
                "command": "python3",
                "args": ["s.py"],
                "max_sessions": 2,
                "allow_write": False,
                "allowed_tools": ["read_one"],
            },
            {
                "name": "b",
                "server_name": "tools/x/b",
                "command": "node",
                "enabled": False,
            },
        ],
    })
    gw = load_gateway_file(path)
    (server,) = gw.servers
    assert server.name == "a" and server.args == ("s.py",) and server.max_sessions == 2
    assert server.allowed_tools == ("read_one",)
    assert server.allow_write is False
    assert gw.audit.max_bytes == 4096 and gw.audit.backup_count == 3


def test_rejects_permissive_gateway_config_permissions(tmp_path):
    path = write(
        tmp_path,
        {"servers": [{
            "name": "a", "server_name": "tools/x/a", "command": "true",
            "allow_write": False, "allowed_tools": ["ping"],
        }]},
        mode=0o644,
    )
    with pytest.raises(ConfigError, match="permissions"):
        load_gateway_config(path)


def test_rejects_symlink_gateway_config(tmp_path):
    real = write(
        tmp_path,
        {"servers": [{
            "name": "a", "server_name": "tools/x/a", "command": "true",
            "allow_write": False, "allowed_tools": ["ping"],
        }]},
        mode=0o600,
    )
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="lien symbolique"):
        load_gateway_config(link)


@pytest.mark.parametrize("content", [
    "pas du json",
    {"servers": "x"},
    {"servers": [{"name": "a"}]},
    # M1 : allowed_tools absent ou vide
    {"servers": [{"name": "a", "server_name": "tools/x/a", "command": "true", "allow_write": False}]},
    {"servers": [{"name": "a", "server_name": "tools/x/a", "command": "true", "allow_write": False, "allowed_tools": []}]},
    # allow_write implicite (absent) ou non booléen
    {"servers": [{"name": "a", "server_name": "tools/x/a", "command": "true", "allowed_tools": ["t1"]}]},
    {"servers": [{"name": "a", "server_name": "tools/x/a", "command": "true", "allow_write": "false", "allowed_tools": ["t1"]}]},
    # sensitive=true avec auth.mode=none interdit
    {"servers": [{"name": "a", "server_name": "tools/x/a", "command": "true", "allow_write": False, "allowed_tools": ["t1"], "sensitive": True}]},
    {"servers": [{"name": "a", "server_name": "tools/x/a", "command": "true", "allow_write": False, "allowed_tools": ["t1"], "sensitive": True, "auth": {"mode": "none"}}]},
])
def test_invalid_gateway_config(tmp_path, content):
    with pytest.raises(ConfigError):
        load_gateway_config(write(tmp_path, content))


def test_missing_gateway_config(tmp_path):
    with pytest.raises(ConfigError):
        load_gateway_config(tmp_path / "absent.json")
