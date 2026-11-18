#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Reasonix container entrypoint.
# Starts the optional local scan engines (sqlmap API, OWASP ZAP) in the
# background, then execs the Node server as PID-ish foreground process.
# Both engines bind to loopback only and are never exposed publicly.
# ---------------------------------------------------------------------------
set -euo pipefail

log() { printf '[entrypoint] %s\n' "$1"; }

# --- sqlmap REST API (port 8775, loopback only, HTTP Basic Auth) ---
# Current sqlmapapi refuses to start a server without --username/--password. When the
# operator has not configured them, generate per-boot credentials and export them so
# the Node server (exec'd below) authenticates with the same values. They never leave
# the container.
SQLMAPAPI_CMD=""
if command -v sqlmapapi >/dev/null 2>&1; then SQLMAPAPI_CMD="sqlmapapi";
elif [ -x /opt/pipx/venvs/sqlmap/bin/sqlmapapi ]; then SQLMAPAPI_CMD="/opt/pipx/venvs/sqlmap/bin/sqlmapapi"; fi
if [ -n "$SQLMAPAPI_CMD" ]; then
    if [ -z "${REASONIX_SQLMAP_API_USERNAME:-}" ] || [ -z "${REASONIX_SQLMAP_API_PASSWORD:-}" ]; then
        REASONIX_SQLMAP_API_USERNAME="reasonix"
        REASONIX_SQLMAP_API_PASSWORD="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        export REASONIX_SQLMAP_API_USERNAME REASONIX_SQLMAP_API_PASSWORD
        log "generated per-boot sqlmap API credentials"
    fi
    log "starting sqlmap API on 127.0.0.1:8775 via $SQLMAPAPI_CMD (basic auth)"
    "$SQLMAPAPI_CMD" -s -H 127.0.0.1 -p 8775 \
        --username "$REASONIX_SQLMAP_API_USERNAME" --password "$REASONIX_SQLMAP_API_PASSWORD" \
        >/tmp/sqlmapapi.log 2>&1 &
else
    log "sqlmap API not found — skipping"
fi

# --- OWASP ZAP daemon (port 8090) ---
# Kali packages ZAP as `zaproxy`; a source install exposes `zap.sh`. Accept both.
ZAP_CMD=""
if command -v zap.sh >/dev/null 2>&1; then ZAP_CMD="zap.sh";
elif command -v zaproxy >/dev/null 2>&1; then ZAP_CMD="zaproxy";
elif [ -x /usr/share/zaproxy/zap.sh ]; then ZAP_CMD="/usr/share/zaproxy/zap.sh"; fi
if [ -n "$ZAP_CMD" ]; then
    ZAP_KEY="${REASONIX_ZAP_API_KEY:-}"
    if [ -n "$ZAP_KEY" ]; then
        log "starting OWASP ZAP daemon on 127.0.0.1:8090 via $ZAP_CMD (api key set)"
        "$ZAP_CMD" -daemon -host 127.0.0.1 -port 8090 \
            -config api.key="$ZAP_KEY" \
            -config api.addrs.addr.name=127.0.0.1 \
            >/tmp/zap.log 2>&1 &
    else
        log "REASONIX_ZAP_API_KEY not set — ZAP daemon not started"
    fi
else
    log "ZAP not found — skipping"
fi

# --- MobSF (optional; only when explicitly enabled) ---
if [ "${REASONIX_START_MOBSF:-}" = "true" ] && command -v mobsf >/dev/null 2>&1; then
    log "starting MobSF on 127.0.0.1:8000"
    mobsf 127.0.0.1:8000 >/tmp/mobsf.log 2>&1 &
fi

log "launching application: $*"
exec "$@"
