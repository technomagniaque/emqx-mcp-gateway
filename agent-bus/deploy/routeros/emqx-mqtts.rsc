# mqtt-agent-bus : MQTTS (8883) vers EMQX sur HAOS, via le nom DDNS IP Cloud de MikroTik,
# joignable depuis Internet (mTLS) ET depuis le LAN / WireGuard (TLS seul, hairpin NAT).
# RouterOS v7. A relire avant import :  /import file-name=emqx-mqtts.rsc
# Retour arriere : supprimer les regles dont le commentaire commence par "mqtt-agent-bus".

:local haosIp "192.168.0.20"
:local lanNet "192.168.0.0/24"
:local mqttsPort "8883"
:local wanListenerPort "8883"
:local lanListenerPort "8885"
:local wanIf "pppoe-out1"

# 1) DDNS IP Cloud (nom en <serial>.sn.mynetname.net)
/ip cloud set ddns-enabled=yes ddns-update-interval=10m update-time=no

# 2) Redirection selon la provenance ; les clients utilisent partout <DDNS>:8883.
#    - Internet (pppoe-out1)            -> EMQX 8883 : mTLS + mot de passe
#    - LAN, wireguard1, back-to-home    -> EMQX 8885 : TLS seul, sans authentification
#    Le port 8885 n'est jamais redirige depuis Internet.
/ip firewall nat
:if ([:len [find comment="mqtt-agent-bus: dstnat WAN MQTTS mTLS"]] = 0) do={
  add chain=dstnat action=dst-nat protocol=tcp in-interface=$wanIf dst-address-type=local \
    dst-port=$mqttsPort to-addresses=$haosIp to-ports=$wanListenerPort \
    comment="mqtt-agent-bus: dstnat WAN MQTTS mTLS"
}
:if ([:len [find comment="mqtt-agent-bus: dstnat LAN MQTTS"]] = 0) do={
  add chain=dstnat action=dst-nat protocol=tcp in-interface-list=LAN dst-address-type=local \
    dst-port=$mqttsPort to-addresses=$haosIp to-ports=$lanListenerPort \
    comment="mqtt-agent-bus: dstnat LAN MQTTS"
}
# 3) Hairpin : les clients du meme LAN que HAOS doivent repasser par le routeur au retour.
:if ([:len [find comment="mqtt-agent-bus: hairpin MQTTS"]] = 0) do={
  add chain=srcnat action=masquerade protocol=tcp src-address=$lanNet dst-address=$haosIp \
    dst-port=$lanListenerPort comment="mqtt-agent-bus: hairpin MQTTS"
}

# 4) Garde-fous cote Internet (listener mTLS 8883) : liste noire temporaire + limite de connexions par source.
/ip firewall filter
:if ([:len [find comment="mqtt-agent-bus: limit per source"]] = 0) do={
  add chain=forward action=add-src-to-address-list address-list=mqtts-abuse \
    address-list-timeout=1h protocol=tcp dst-address=$haosIp dst-port=$wanListenerPort \
    connection-state=new connection-nat-state=dstnat in-interface=$wanIf \
    connection-limit=20,32 comment="mqtt-agent-bus: limit per source"
}
:if ([:len [find comment="mqtt-agent-bus: drop abuse"]] = 0) do={
  add chain=forward action=drop protocol=tcp dst-address=$haosIp dst-port=$wanListenerPort \
    src-address-list=mqtts-abuse comment="mqtt-agent-bus: drop abuse"
}
# Placer les deux regles en tete de la chaine forward (avant un eventuel "drop all").
:local first [:pick [find chain=forward] 0]
:foreach r in=[find comment~"^mqtt-agent-bus: (drop abuse|limit per source)"] do={
  :if ($r != $first) do={ move $r destination=$first }
}

:put ("Nom DDNS : " . [/ip cloud get dns-name] . "  (IP publique : " . [/ip cloud get public-address] . ")")
:put "Verifier que la regle defconf 'drop all from WAN not DSTNATed' est toujours presente."
