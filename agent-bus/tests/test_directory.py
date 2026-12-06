from mqtt_agent_bus.directory import expand_ha_config


def test_expand_ha_abbreviations_and_base_topic():
    cfg = {"~": "zigbee2mqtt/lampe", "stat_t": "~", "cmd_t": "~/set", "uniq_id": "x", "name": "Lampe"}
    out = expand_ha_config(cfg)
    assert out["state_topic"] == "zigbee2mqtt/lampe"
    assert out["command_topic"] == "zigbee2mqtt/lampe/set"
    assert out["unique_id"] == "x" and "~" not in out
