# The Home Assistant app. Build from the root of the repository:
#   docker build -f homeassistant/Dockerfile -t netmaster .
FROM python:3.13-alpine

# tzdata: local time in logs and alerts (Home Assistant sets TZ)
# iw: the Wi-Fi and Zigbee channels module scans nearby Wi-Fi networks with it
RUN apk add --no-cache tzdata iw
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action ignore -r requirements.txt
COPY netmaster netmaster
COPY web web
RUN python -m compileall -q netmaster

ENV NETMASTER_PLATFORM=homeassistant \
    NETMASTER_DATA=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MALLOC_ARENA_MAX=2
CMD ["python", "-m", "netmaster"]

ARG BUILD_VERSION=dev
LABEL io.hass.version="${BUILD_VERSION}" \
      io.hass.type="app" \
      io.hass.arch="aarch64|amd64" \
      org.opencontainers.image.source="https://github.com/nattgud/netmaster" \
      org.opencontainers.image.description="NetMaster for Home Assistant" \
      org.opencontainers.image.licenses="MIT"
