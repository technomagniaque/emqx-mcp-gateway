"""Point d'entrée : ``mqtt-agent-bus [hub|serve|gateway|check|passerelle|connecteur|inscription]``."""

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
from .export_security import AuditSink
from .gateway import DEFAULT_GATEWAY_CONFIG, build_gateway_hosts, load_gateway_file
from .hub import MachineHub
from .ipc import HubIpcServer, HubUnavailableError, default_socket_path, query_hub_check, serve_via_hub

log = logging.getLogger("mqtt_agent_bus")


def cmd_hub(args) -> int:
    config = load_config()
    exported = []
    audit_sink: AuditSink | None = None
    gw_path_raw = getattr(args, "gateway_config", None) or config.gateway_config
    if gw_path_raw:
        gw_path = Path(gw_path_raw).expanduser()
        gw_cfg = load_gateway_file(gw_path)
        exported = gw_cfg.servers
        audit_sink = AuditSink(
            config.audit_log or gw_cfg.audit.path,
            max_bytes=gw_cfg.audit.max_bytes,
            backup_count=gw_cfg.audit.backup_count,
        )
    elif DEFAULT_GATEWAY_CONFIG.is_file():
        gw_cfg = load_gateway_file(DEFAULT_GATEWAY_CONFIG)
        exported = gw_cfg.servers
        audit_sink = AuditSink(
            config.audit_log or gw_cfg.audit.path,
            max_bytes=gw_cfg.audit.max_bytes,
            backup_count=gw_cfg.audit.backup_count,
        )

    hub = MachineHub(config, exported_servers=exported, audit_logger=audit_sink)
    ipc = HubIpcServer(hub, socket_path=getattr(args, "socket", None) or config.socket_path)
    hub.start()
    ipc.start()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    log.info("démon hub prêt (%s, socket=%s)", hub.hub_id, ipc.socket_path)
    try:
        stop.wait()
    finally:
        ipc.stop()
        hub.stop()
    return 0


def cmd_serve(args) -> int:
    # Le relais serve n'ouvre JAMAIS sa propre connexion MQTT au broker (E1).
    kind = os.environ.get("AGENT_KIND", "agent")
    instance = os.environ.get("AGENT_INSTANCE") or None
    description = os.environ.get("AGENT_DESCRIPTION", "")
    sock = getattr(args, "socket", None)
    autostart = not bool(getattr(args, "no_autostart", False))
    try:
        return serve_via_hub(
            sys.stdin,
            sys.stdout,
            socket_path=sock,
            kind=kind,
            instance=instance,
            description=description,
            autostart=autostart,
        )
    except HubUnavailableError as exc:
        log.error("%s", exc)
        return 69


def cmd_gateway(args) -> int:
    config = load_config({**os.environ, "AGENT_KIND": "gateway", "AGENT_INSTANCE": "gw"})
    gw_cfg = load_gateway_file(Path(args.config).expanduser())
    if not gw_cfg.servers:
        log.error("aucun serveur activé dans %s", args.config)
        return 1
    audit_sink = AuditSink(
        config.audit_log or gw_cfg.audit.path,
        max_bytes=gw_cfg.audit.max_bytes,
        backup_count=gw_cfg.audit.backup_count,
    )
    hosts = build_gateway_hosts(config, gw_cfg.servers, audit=audit_sink)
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
    if not getattr(args, "direct", False):
        sock = default_socket_path(getattr(args, "socket", None))
        try:
            report = query_hub_check(sock, autostart=False)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0 if report.get("connected") else 2
        except HubUnavailableError:
            log.info("hub local absent sur %s ; passage au test direct (--direct)", sock)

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


def cmd_federation(args) -> int:
    """Passerelle entre zones, connecteur d'une zone, ou inscription des appareils : un programme par rôle, jusqu'à SIGTERM."""
    from .federation import entree, lancement
    from .federation.erreurs import ErreurFederation
    from .inscription import lancement as inscription

    fichier = Path(args.fichier).expanduser()
    try:
        a_part = {"inscription": inscription.preparer, "entree": entree.preparer}.get(args.command)
        service = a_part(fichier, essai=args.verifier) if a_part else lancement.preparer(args.command, fichier, essai=args.verifier)
    except ErreurFederation as exc:
        log.error("configuration : %s : %s", exc.code, exc.message)
        return 0 if args.launchd else 78
    if args.verifier:
        log.info("%s : fichier, certificats et droits d'accès justes ; rien n'a été ouvert", args.command)
        return 0
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    service.demarrer()
    log.info("%s en service", args.command)
    try:
        stop.wait()
    finally:
        service.arreter()
    return 0


def cmd_admin(args) -> int:
    from .federation import lecture as l
    from .federation import sortie_etat as se
    from .federation.erreurs import ErreurFederation

    etat = bool(getattr(args, "etat", False))
    caches = se.chemins_a_masquer(args) if etat else ()
    try:
        se.exiger_sans_etat_sur_confirmer(args)
        # Presque tout argument finit à l'écran, souvent juste avant un « oui » : un nom de dossier ne doit rien y effacer.
        for x in (y for v in vars(args).values() for y in (v if isinstance(v, (list, tuple)) else [v])):
            if isinstance(x, (str, Path)) and not str(x).isprintable():
                raise ErreurFederation("champ_invalide", f"{x} : caractère invisible ou de commande dans un nom ; le renommer")
        args.faire(args)
    except ErreurFederation as exc:
        if etat:
            print(f"{exc.code} : {se.nettoyer_texte(exc.message, caches, une_ligne=True)}", file=sys.stderr)
        else:
            print("\n".join(map(l.propre, f"{exc.code} : {exc.message}".split("\n"))), file=sys.stderr)
        return 78
    except (KeyboardInterrupt, EOFError):
        print("\nArrêté.", file=sys.stderr)
        return 130
    return getattr(args, "code", 0)                # « verifier » dit par là ce qu'il a trouvé


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mqtt-agent-bus", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command")

    p_hub = sub.add_parser("hub", help="démon unique par machine (1 seule connexion MQTT)")
    p_hub.add_argument("--socket", default=None, help="chemin du socket Unix (défaut: $XDG_RUNTIME_DIR/mqtt-agent-bus/hub.sock)")
    p_hub.add_argument("--gateway-config", default=None, help="configuration JSON des serveurs MCP exportés (E8d)")

    p_srv = sub.add_parser("serve", help="relais MCP stdio <-> socket Unix du hub (0 connexion broker)")
    p_srv.add_argument("--socket", default=None)
    p_srv.add_argument("--no-autostart", action="store_true", help="ne pas tenter systemctl --user start")

    gw = sub.add_parser("gateway", help="publie des serveurs MCP stdio locaux en MCP over MQTT (mode autonome)")
    gw.add_argument("--config", default=str(DEFAULT_GATEWAY_CONFIG))

    chk = sub.add_parser("check", help="interroge le hub local ou teste la connexion TLS directe")
    chk.add_argument("--timeout", type=float, default=10)
    chk.add_argument("--socket", default=None)
    chk.add_argument("--direct", action="store_true", help="ouvre une connexion directe au broker sans passer par le hub")

    for role, aide in (("passerelle", "relie les zones entre elles"), ("connecteur", "relie le serveur MQTT de cette zone à ses passerelles"),
                       ("inscription", "donne leurs certificats aux appareils invités, en HTTPS"),
                       ("entree", "met en service les listes de révocation du Mosquitto d'une passerelle")):
        p_fed = sub.add_parser(role, help=aide)
        p_fed.add_argument("--fichier", required=True, help="configuration locale (JSON)")
        p_fed.add_argument("--verifier", action="store_true", help="juge le fichier, les clés et les certificats, puis s'arrête sans rien ouvrir")

        p_fed.add_argument("--launchd", action="store_true",
                           help="fichier à corriger : écrit l'erreur puis sort en 0, car launchd relancerait sans fin tout autre code")

    from .federation import administration, attribuer, bloquer, configuration_admin, contrat, demandes, deposer, documents, droits_admin, liens_admin, montrer, nommer, preparer, rendre, remplacer, revoquer, verifier, voler, zones
    from .inscription import inviter, preparation, retenir

    commandes = administration.ajouter_commandes(sub.add_parser("admin", help="crée et administre une organisation et ses zones, sans réseau"))
    demandes.ajouter_commandes(commandes)
    bloquer.ajouter_commandes(commandes)
    attribuer.ajouter_commandes(commandes)
    remplacer.ajouter_commandes(commandes)
    configuration_admin.ajouter_commandes(commandes)
    nommer.ajouter_commandes(commandes)
    voler.ajouter_commandes(commandes)
    rendre.ajouter_commandes(commandes)
    preparer.ajouter_commandes(commandes)
    preparation.ajouter_commandes(commandes)
    inviter.ajouter_commandes(commandes)
    retenir.ajouter_commandes(commandes)
    verifier.ajouter_commandes(commandes)
    montrer.ajouter_commandes(commandes)
    deposer.ajouter_commandes(commandes)
    revoquer.ajouter_commandes(commandes)
    liens_admin.ajouter_commandes(commandes)
    zones.ajouter_commandes(commandes)
    documents.ajouter_commandes(commandes)
    droits_admin.ajouter_commandes(commandes)
    contrat.ajouter_commandes(commandes)

    args = parser.parse_args(argv)

    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    handlers = {
        "hub": cmd_hub,
        "serve": cmd_serve,
        "gateway": cmd_gateway,
        "check": cmd_check,
        "passerelle": cmd_federation,
        "connecteur": cmd_federation,
        "inscription": cmd_federation,
        "entree": cmd_federation,
        "admin": cmd_admin,
        None: cmd_serve,
    }
    try:
        return handlers[args.command](args)
    except ConfigError as exc:
        log.error("configuration : %s", exc)
        return 78


if __name__ == "__main__":
    sys.exit(main())
