# Both stages use the same upstream release; no frontend/backend rebuilds.
ARG SECURO_VERSION=0.29.0
FROM ghcr.io/securo-finance/securo-frontend:${SECURO_VERSION} AS frontend
FROM ghcr.io/securo-finance/securo-backend:${SECURO_VERSION}

USER root
RUN . /etc/os-release && test "$VERSION_CODENAME" = trixie \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        nginx postgresql-17 postgresql-17-pgvector redis-server ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /app --shell /usr/sbin/nologin securo \
    && rm -rf /var/lib/postgresql/17/main \
    && rm -f /etc/nginx/sites-enabled/default

COPY --from=frontend /usr/share/nginx/html /opt/securo/frontend
COPY rootfs/ /
RUN python -m compileall -q /opt/ha-securo \
    && test -f /opt/securo/frontend/index.html \
    && test -f /usr/share/postgresql/17/extension/vector.control

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=10s --start-period=300s --retries=3 \
    CMD ["python", "/opt/ha-securo/healthcheck.py"]
ENTRYPOINT ["python", "/opt/ha-securo/launcher.py"]
CMD []

LABEL io.hass.name="Securo" \
      io.hass.description="Securo personal finance app with HTTPS" \
      io.hass.type="addon" \
      io.hass.version="0.1.0" \
      org.opencontainers.image.source="https://github.com/Largelos/homeassistant-securo"