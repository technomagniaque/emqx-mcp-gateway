"""Point d'entrée : ``mqtt-agent-bus [serve|gateway|check]``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from . import __version__
from .bus import AgentBus
from .config import ConfigError, load_config
from .directory import Directory
from .gateway import DEFAULT_GATEWAY_CONFIG, build_gateway_hosts, load_gateway_config
from .mcp_core import McpDispatcher
from .mcp_mqtt import DispatcherHandler, McpMqttClientManager, McpMqttServerHost
from .mcp_stdio import serve_stdio
from .tools import INSTRUCTIONS, build_agent_tools, build_endpoint_tools

log = logging.getLogger("mqtt_agent_bus")


def _endpoint_host(config, bus: AgentBus) -> McpMqttServerHost:
    me = config.me

    def factory(client_id, send):
        dispatcher = McpDispatcher(
            f"agent:{me}", __version__, build_endpoint_tools(bus, client_id),
            instructions=f"Agent IA {me}. Utilise send_message pour lui écrire.",
        )
        return DispatcherHandler(dispatcher, send)

    return McpMqttServerHost(
        config,
        server_name=f"agents/{me.host}/{me.kind}/{me.instance}",
        description=config.description or f"Agent IA {me}",
        handler_factory=factory,
        meta={"agent": str(me), "kind": me.kind, "host": me.host},
    )


def cmd_serve(_args) -> int:
    config = load_config()
    bus = AgentBus(config)
    directory = Directory(bus, config.clients_topic)
    clients = McpMqttClientManager(config)
    endpoint = _endpoint_host(config, bus) if config.expose_mcp_endpoint else None
    bus.start()
    if endpoint:
        endpoint.start()
    dispatcher = McpDispatcher(
        "mqtt-agent-bus", __version__, build_agent_tools(bus, directory, clients), INSTRUCTIONS
    )
    log.info("serveur MCP stdio prêt (%s)", config.me)
    try:
        serve_stdio(dispatcher, sys.stdin, sys.stdout)
    finally:
        clients.close_all()
        if endpoint:
            endpoint.stop()
        bus.stop()
        sys.stdout.flush()
        sys.stderr.flush()
        # Des appels longs (agent_inbox, mcp_call) peuvent encore occuper des threads :
        # l'agent est parti, inutile de les attendre.
        os._exit(0)


def cmd_gateway(args) -> int:
    config = load_config({**os.environ, "AGENT_KIND": "gateway", "AGENT_INSTANCE": "gw"})
    servers = load_gateway_config(Path(args.config).expanduser())
    if not servers:
        log.error("aucun serveur activé dans %s", args.config)
        return 1
    hosts = build_gateway_hosts(config, servers)
    for host in hosts:
        host.start()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    for host in hosts:
        host.stop()
    return 0


def cmd_check(args) -> int:
    config = load_config()
    bus = AgentBus(config)
    directory = Directory(bus, config.clients_topic)
    bus.start()
    ok = bus.wait_connected(args.timeout)
    if ok:
        threading.Event().wait(1.5)  # laisse arriver les messages retenus
    report = {
        **bus.status(),
        "discovery": directory.summary(),
        "agents": [a.get("address") for a in bus.list_agents()],
        "mcp_servers": [s["server_name"] for s in directory.list_mcp_servers()],
    }
    bus.stop()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if ok else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mqtt-agent-bus", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="serveur MCP stdio pour un agent (défaut)")
    gw = sub.add_parser("gateway", help="publie des serveurs MCP stdio locaux en MCP over MQTT")
    gw.add_argument("--config", default=str(DEFAULT_GATEWAY_CONFIG))
    chk = sub.add_parser("check", help="teste la connexion TLS et affiche la découverte")
    chk.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args(argv)

    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    handlers = {"serve": cmd_serve, "gateway": cmd_gateway, "check": cmd_check, None: cmd_serve}
    try:
        return handlers[args.command](args)
    except ConfigError as exc:
        log.error("configuration : %s", exc)
        return 78


if __name__ == "__main__":
    sys.exit(main())
