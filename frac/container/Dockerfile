# ============================================================================
# frac/container/Dockerfile -- Turnkey Pure-Softspace v2.0 OCI Container Desktop
#
# Multi-stage Ubuntu 24.04 image building `frac-engine` and serving the
# 4-Pane WebGPU `rgba32float` Container Desktop Portal on port 8443 as
# non-root `fracuser` with strictly 0 B writes outside `/run/frac` tmpfs.
#
# Build:
#   docker build -f frac/container/Dockerfile -t colony/frac:softspace2 .
#
# Zero-Disk Runtime Contract (MANDATORY):
#   docker run --rm --read-only \
#     --tmpfs /run/frac:rw,nosuid,size=2g \
#     -p 8443:8443 \
#     colony/frac:softspace2
# ============================================================================

# ---- Stage 1: Native C++17 + OpenMP Builder ----
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        g++ \
        clang \
        make \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . /src

RUN make CC=gcc CXX=g++ all

# ---- Stage 2: Minimal Zero-Disk Non-Root Runtime ----
FROM ubuntu:24.04 AS runtime

LABEL org.opencontainers.image.title="frac Pure-Softspace v2.0 Container Desktop" \
      org.opencontainers.image.description="Zero-disk Pure-Softspace v2.0 desktop with 8x8 N4/N2 XOR compositor, 1080p orbital video renderer, and 4-pane WebGPU portal" \
      org.opencontainers.image.source="https://github.com/colony-technology/frac" \
      io.colony.frac.runtime-contract="--read-only --tmpfs /run/frac:rw,nosuid,size=2g"

ENV DEBIAN_FRONTEND=noninteractive \
    OMARCHY_PATH=/opt/frac \
    FRAC_SOFTSPACE2=1 \
    FRAC_ZERO_DISK_TMPFS=/run/frac \
    XDG_RUNTIME_DIR=/run/frac \
    FRAC_PORTAL_PORT=8443 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/frac/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 \
        ffmpeg \
        libgomp1 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 fracuser \
    && useradd -m -u 10001 -g 10001 -s /bin/bash fracuser \
    && mkdir -p /opt/frac/frac/container /run/frac \
    && chown 10001:10001 /run/frac

COPY --from=builder /src/bin /opt/frac/bin
COPY --from=builder /src/frac/build /opt/frac/frac/build
COPY --from=builder /src/frac/fixtures /opt/frac/frac/fixtures
COPY --from=builder /src/frac/container/entrypoint.sh /opt/frac/frac/container/entrypoint.sh
COPY --from=builder /src/frac/container/webgpu-portal /opt/frac/frac/container/webgpu-portal
COPY --from=builder /src/frac/omarchy /opt/frac/frac/omarchy
COPY --from=builder /src/frac/visuals /opt/frac/frac/visuals

RUN chmod 0755 /opt/frac/bin/frac /opt/frac/bin/frac-omarchy-fb-bridge /opt/frac/frac/container/entrypoint.sh \
    && chmod -R a+rX /opt/frac

USER fracuser
WORKDIR /opt/frac

EXPOSE 8443

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -B -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/api/telemetry', timeout=2).read()" || exit 1

ENTRYPOINT ["/opt/frac/frac/container/entrypoint.sh"]
