FROM agentbus-passerelle-essais:1

RUN groupadd -g 10001 ensemble \
    && useradd -u 10001 -g 10001 -m -s /bin/sh ensemble \
    && mkdir -p /app/src /srv /partage /run/hub /volumes/admin /volumes/mosquitto-p /volumes/passerelle \
       /volumes/inscription /volumes/partage-p /volumes/partage-a \
       /volumes/mosquitto-a /volumes/connecteur-a /volumes/hub-a /volumes/hub-a-run /volumes/hub-a2 /volumes/hub-a2-rempl \
       /volumes/mosquitto-b /volumes/connecteur-b /volumes/hub-b \
    && chown -R 10001:10001 /app /srv /partage /run/hub /volumes \
    && chmod 0700 /srv /run/hub /volumes /volumes/* \
    && chmod 0750 /partage /volumes/partage-p /volumes/partage-a

COPY --chown=10001:10001 src/mqtt_agent_bus /app/src/mqtt_agent_bus
COPY --chown=10001:10001 essais/ensemble/*.py /app/essais/

RUN printf '#!/bin/sh\nexec python3 -m mqtt_agent_bus "$@"\n' > /usr/local/bin/mqtt-agent-bus \
    && chmod 0755 /usr/local/bin/mqtt-agent-bus

ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp

USER 10001:10001
WORKDIR /app
