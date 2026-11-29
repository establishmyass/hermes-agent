# syntax=docker/dockerfile:1.7
# Deified Hermes — Hardened Multi-Stage Rootless Runtime Image (WP-04 / WP-16)
#
# Security invariants enforced at build time:
# - Pinned Debian Trixie base digest across build & runtime stages
# - Pinned SQLite >= 3.51.3 (3.53.4) with SHA-256 verification (fixes WAL-reset bug) + FTS5 + SECURE_DELETE
# - Zero compilers (gcc/g++/make/cmake), zero docker-cli, zero sudo in final runtime stage
# - Zero setuid / setgid binaries anywhere in rootfs
# - Immutable /opt/agent and /opt/venv owned by root:root (non-writable by runtime UID 10001)
# - Runs strictly as non-root UID 10001:10001 under tini PID 1 zombie reaper
# - Headless Chromium included for per-workspace isolated browser automation

# ── Stage 1: Pinned SQLite >= 3.51.3 shared library ─────────────────────────────────────
FROM debian:trixie-20261020@sha256:4c25275446ca371766b8b093c696782eabce06263fccacb8d5d813b3dc44b308 AS sqlite_build
ARG SQLITE_AUTOCONF_VERSION=3530400
ARG SQLITE_SHA256=0e9483900e92cd5de8fd48d16bf9200145a61f7fd5be542a5ac81d8a9516eb9c
RUN apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
        build-essential ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    (curl -fsSL --retry 2 --retry-all-errors --connect-timeout 15 --max-time 60 \
        -o /tmp/sqlite.tar.gz \
        "https://sqlite.org/2026/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}.tar.gz" || \
     curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 120 \
        -o /tmp/sqlite.tar.gz \
        "https://sources.buildroot.net/sqlite/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}.tar.gz") && \
    printf '%s  %s\n' "${SQLITE_SHA256}" /tmp/sqlite.tar.gz > /tmp/sqlite.sha256 && \
    sha256sum -c /tmp/sqlite.sha256 && \
    tar -xzf /tmp/sqlite.tar.gz -C /tmp && \
    cd "/tmp/sqlite-autoconf-${SQLITE_AUTOCONF_VERSION}" && \
    CFLAGS="-O2 \
        -DSQLITE_ENABLE_FTS3 \
        -DSQLITE_ENABLE_FTS3_PARENTHESIS \
        -DSQLITE_ENABLE_FTS4 \
        -DSQLITE_ENABLE_FTS5 \
        -DSQLITE_ENABLE_RTREE \
        -DSQLITE_ENABLE_COLUMN_METADATA \
        -DSQLITE_ENABLE_UNLOCK_NOTIFY \
        -DSQLITE_ENABLE_MATH_FUNCTIONS \
        -DSQLITE_SECURE_DELETE \
        -DSQLITE_THREADSAFE=1 \
        -DSQLITE_MAX_VARIABLE_NUMBER=250000" \
        ./configure --prefix=/opt/sqlite-fixed --disable-static && \
    make -j"$(nproc)" && \
    make install

# ── Stage 2: Clean-slate React + Vite PWA static bundle ─────────────────────────────────
FROM node:22-bookworm-slim AS frontend_build
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run typecheck && npm run build

# ── Stage 3: Python runtime virtualenv (compilers stay isolated in this stage) ──────────
FROM debian:trixie-20261020@sha256:4c25275446ca371766b8b093c696782eabce06263fccacb8d5d813b3dc44b308 AS python_build
RUN apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates python3 python3-pip python3-venv python3-dev build-essential libffi-dev && \
    rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv
COPY deploy/requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install --no-cache-dir --upgrade "pip<26" && \
    /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt

# ── Stage 4: Hardened Rootless Production Runtime ───────────────────────────────────────
FROM debian:trixie-20261020@sha256:4c25275446ca371766b8b093c696782eabce06263fccacb8d5d813b3dc44b308 AS runtime

ARG INCLUDE_CHROMIUM=1

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" \
    DEIFY_DATA_ROOT="/data" \
    DEIFY_STATIC_DIR="/opt/agent/frontend/dist" \
    DEIFY_PLUGIN_SANDBOX_MODE="container_subprocess" \
    AGENT_BROKER_SOCKET="/run/agent-broker/broker.sock" \
    HERMES_HOME="/data/hermes" \
    HOME="/data/home" \
    TMPDIR="/tmp"

# Install strictly runtime packages — NO compilers (gcc/g++/make/cmake), NO docker-cli, NO sudo.
RUN apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        iputils-ping \
        libseccomp2 \
        openssh-client \
        procps \
        python3 \
        tini && \
    if [ "${INCLUDE_CHROMIUM}" = "1" ]; then \
        apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
            chromium \
            fonts-dejavu-core \
            fonts-liberation; \
    fi && \
    rm -rf /var/lib/apt/lists/*

# Install pinned SQLite 3.53.4 and prove FTS5 + >= 3.51.3 at image build time.
COPY --from=sqlite_build /opt/sqlite-fixed/lib/libsqlite3.so.3.53.4 /usr/local/lib/
RUN ln -sf libsqlite3.so.3.53.4 /usr/local/lib/libsqlite3.so.0 && \
    ln -sf libsqlite3.so.3.53.4 /usr/local/lib/libsqlite3.so && \
    printf '/usr/local/lib\n' > /etc/ld.so.conf.d/000-sqlite-fixed.conf && \
    ldconfig && \
    python3 -c "import sqlite3, sys; \
assert sqlite3.sqlite_version_info >= (3, 51, 3), sqlite3.sqlite_version; \
db = sqlite3.connect(':memory:'); \
db.execute(\"CREATE VIRTUAL TABLE docs USING fts5(content, tokenize='trigram')\"); \
db.execute(\"INSERT INTO docs VALUES ('deified')\"); \
assert db.execute(\"SELECT count(*) FROM docs WHERE docs MATCH 'fie'\").fetchone()[0] == 1; \
db.close()"

# Copy virtualenv, application source, and built React PWA into immutable /opt paths.
COPY --from=python_build /opt/venv /opt/venv
WORKDIR /opt/agent
COPY *.py pyproject.toml ./
COPY agent/ ./agent/
COPY core/ ./core/
COPY cron/ ./cron/
COPY gateway/ ./gateway/
COPY hermes_cli/ ./hermes_cli/
COPY hermes_platform/ ./hermes_platform/
COPY persistence/ ./persistence/
COPY plugins/ ./plugins/
COPY providers/ ./providers/
COPY tools/ ./tools/
COPY --from=frontend_build /build/frontend/dist /opt/agent/frontend/dist

# Create non-root UID/GID 10001, lock down /opt immutable, prepare /data, and strip all SUID/SGID bits.
RUN groupadd --gid 10001 agent && \
    useradd --uid 10001 --gid 10001 --home-dir /data/home --no-create-home --shell /bin/bash agent && \
    mkdir -p /data/home /data/hermes /data/secrets /data/workspaces /data/plugins && \
    chown -R 10001:10001 /data && \
    chmod 0700 /data /data/secrets && \
    chown -R root:root /opt/agent /opt/venv && \
    chmod -R a-w /opt/agent /opt/venv && \
    find / -xdev \( -perm -4000 -o -perm -2000 \) -exec chmod a-s {} + 2>/dev/null || true

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).read()"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/opt/venv/bin/python", "-m", "hermes_cli.main", "serve", "--host", "0.0.0.0", "--port", "8000"]
