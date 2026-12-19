import paho.mqtt.client as mqtt
import pytest

from mqtt_agent_bus.addressing import (
    Address,
    AddressError,
    inbox_topics,
    message_topic,
    parse_address,
    sanitize_segment,
    validate_publish_topic,
    validate_topic_filter,
)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("claude@etituxedo/daemon", ("claude", "etituxedo", "daemon")),
        ("claude@etituxedo", ("claude", "etituxedo", "*")),
        ("claude", ("claude", "*", "*")),
        ("claude@*", ("claude", "*", "*")),
        ("*@etituxedo", ("*", "etituxedo", "*")),
        ("@etituxedo", ("*", "etituxedo", "*")),
        ("*", ("*", "*", "*")),
        ("tous", ("*", "*", "*")),
        ("Gemini@Pixel 11 Pro", ("gemini", "pixel-11-pro", "*")),
    ],
)
def test_parse_address_accepts_routable_forms(raw, expected):
    assert parse_address(raw) == Address(*expected)


@pytest.mark.parametrize("raw", ["", "  ", "claude@*/x", "*@etituxedo/x", "*@*/x"])
def test_parse_address_rejects_unroutable_forms(raw):
    with pytest.raises(AddressError):
        parse_address(raw)


def reaches(me, raw):
    topic = message_topic("agents", parse_address(raw), "agent-pixel")
    return any(mqtt.topic_matches_sub(f, topic) for f in inbox_topics("agents", me))


def test_every_routable_address_reaches_matching_instance():
    me = Address("claude", "etituxedo", "ab12")
    for raw in ["claude@etituxedo/ab12", "claude@etituxedo", "*@etituxedo", "claude", "*"]:
        assert reaches(me, raw)


def test_other_hosts_and_kinds_do_not_match():
    me = Address("claude", "etituxedo", "ab12")
    for raw in ["gemini@etituxedo", "claude@pixel", "claude@etituxedo/zz", "*@pixel", "gemini"]:
        assert not reaches(me, raw)


def test_sender_account_is_last_topic_level():
    from mqtt_agent_bus.addressing import account_for_host, sender_account_from_topic

    topic = message_topic("agents", parse_address("*"), account_for_host("pixel"))
    assert topic == "agents/msg/*/*/*/agent-pixel"
    assert sender_account_from_topic(topic) == "agent-pixel"


def test_sanitize_segment_rejects_empty():
    with pytest.raises(AddressError):
        sanitize_segment("///")


@pytest.mark.parametrize("topic", ["a/+/b", "a/#", "$SYS/x", ""])
def test_publish_topic_validation(topic):
    with pytest.raises(AddressError):
        validate_publish_topic(topic)


@pytest.mark.parametrize("flt", ["a/b#", "a/#/b", "a/b+"])
def test_filter_validation_rejects_bad_wildcards(flt):
    with pytest.raises(AddressError):
        validate_topic_filter(flt)


@pytest.mark.parametrize("flt", ["#", "a/+/c", "$mcp-server/presence/+/#", "a/b"])
def test_filter_validation_accepts_valid(flt):
    assert validate_topic_filter(flt) == flt
