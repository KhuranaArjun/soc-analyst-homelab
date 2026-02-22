#!/bin/bash
# =============================================================================
# agent_health_check.sh
# =============================================================================
# Checks the status of all enrolled Wazuh agents and reports:
#   - Active vs disconnected vs never-connected agents
#   - Agent version and last keepalive time
#   - Alerts if any agent has been disconnected > THRESHOLD minutes
#
# Run from the Wazuh Manager host.
# Can be scheduled via cron for automated monitoring:
#   */15 * * * * /var/ossec/scripts/agent_health_check.sh >> /var/log/wazuh-health.log 2>&1
#
# Author: Arjun Khurana
# Lab: SOC Analyst Home Lab
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
WAZUH_API_URL="https://localhost:55000"
WAZUH_USER="wazuh"
WAZUH_PASS="${WAZUH_API_PASS:-}"  # Set via environment variable for security
DISCONNECT_THRESHOLD_MINUTES=5   # Alert if agent disconnected longer than this

LOG_PREFIX="[agent-health-check]"

# Color codes for terminal output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RESET='\033[0m'

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
log()    { echo "$(date '+%Y-%m-%d %H:%M:%S') ${LOG_PREFIX} $*"; }
ok()     { echo -e "${GREEN}✓${RESET} $*"; }
warn()   { echo -e "${YELLOW}⚠${RESET} $*"; }
error()  { echo -e "${RED}✗${RESET} $*"; }
info()   { echo -e "${BLUE}ℹ${RESET} $*"; }

check_deps() {
    local missing=()
    for cmd in curl jq; do
        if ! command -v "${cmd}" &>/dev/null; then
            missing+=("${cmd}")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        error "Missing dependencies: ${missing[*]}"
        error "Install with: sudo apt-get install -y ${missing[*]}"
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Wazuh API authentication — get JWT token
# ---------------------------------------------------------------------------
get_auth_token() {
    local token
    token=$(curl -s -k -u "${WAZUH_USER}:${WAZUH_PASS}" \
        -X POST "${WAZUH_API_URL}/security/user/authenticate" \
        | jq -r '.data.token // empty')

    if [[ -z "${token}" ]]; then
        error "Failed to authenticate with Wazuh API at ${WAZUH_API_URL}"
        error "Check WAZUH_API_PASS environment variable and API credentials"
        exit 1
    fi
    echo "${token}"
}

# ---------------------------------------------------------------------------
# Query agents from Wazuh API
# ---------------------------------------------------------------------------
get_all_agents() {
    local token="$1"
    curl -s -k -X GET \
        "${WAZUH_API_URL}/agents?limit=500&select=id,name,ip,status,lastKeepAlive,version,os.name" \
        -H "Authorization: Bearer ${token}" \
        | jq -r '.data.affected_items // []'
}

# ---------------------------------------------------------------------------
# Calculate minutes since a timestamp
# ---------------------------------------------------------------------------
minutes_since() {
    local ts="$1"
    if [[ -z "${ts}" || "${ts}" == "null" ]]; then
        echo "9999"
        return
    fi
    local then now diff_seconds
    then=$(date -d "${ts}" +%s 2>/dev/null || echo 0)
    now=$(date +%s)
    diff_seconds=$(( now - then ))
    echo $(( diff_seconds / 60 ))
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    echo "============================================================"
    log "Wazuh Agent Health Check — $(date '+%Y-%m-%d %H:%M:%S')"
    echo "============================================================"

    check_deps

    # Check if WAZUH_PASS is set
    if [[ -z "${WAZUH_PASS}" ]]; then
        # Fallback: read from file if running on manager
        if [[ -f /var/ossec/.api_pass ]]; then
            WAZUH_PASS=$(cat /var/ossec/.api_pass)
        else
            error "WAZUH_API_PASS not set. Export it before running:"
            error "  export WAZUH_API_PASS='your-password'"
            exit 1
        fi
    fi

    log "Authenticating with Wazuh API..."
    TOKEN=$(get_auth_token)
    ok "Authenticated successfully"

    log "Fetching agent list..."
    AGENTS_JSON=$(get_all_agents "${TOKEN}")

    TOTAL=$(echo "${AGENTS_JSON}" | jq 'length')
    ACTIVE=$(echo "${AGENTS_JSON}" | jq '[.[] | select(.status == "active")] | length')
    DISCONNECTED=$(echo "${AGENTS_JSON}" | jq '[.[] | select(.status == "disconnected")] | length')
    NEVER_CONNECTED=$(echo "${AGENTS_JSON}" | jq '[.[] | select(.status == "never_connected")] | length')
    PENDING=$(echo "${AGENTS_JSON}" | jq '[.[] | select(.status == "pending")] | length')

    echo ""
    echo "  SUMMARY"
    echo "  ─────────────────────────────────"
    info "  Total agents enrolled : ${TOTAL}"
    ok   "  Active                : ${ACTIVE}"
    [[ "${DISCONNECTED}" -gt 0 ]] && warn "  Disconnected          : ${DISCONNECTED}" \
        || ok "  Disconnected          : ${DISCONNECTED}"
    [[ "${NEVER_CONNECTED}" -gt 0 ]] && warn "  Never connected       : ${NEVER_CONNECTED}" \
        || ok "  Never connected       : ${NEVER_CONNECTED}"
    [[ "${PENDING}" -gt 0 ]] && warn "  Pending               : ${PENDING}" \
        || ok "  Pending               : ${PENDING}"
    echo ""

    # ---------------------------------------------------------------------------
    # Per-agent detail
    # ---------------------------------------------------------------------------
    echo "  AGENT DETAILS"
    echo "  ─────────────────────────────────────────────────────────"
    printf "  %-6s %-20s %-16s %-14s %-10s %s\n" \
        "ID" "Name" "IP" "Status" "LastSeen" "OS/Version"
    echo "  ─────────────────────────────────────────────────────────"

    ALERT_AGENTS=()

    while IFS= read -r agent; do
        id=$(echo "${agent}" | jq -r '.id')
        name=$(echo "${agent}" | jq -r '.name')
        ip=$(echo "${agent}" | jq -r '.ip // "N/A"')
        status=$(echo "${agent}" | jq -r '.status')
        last_keepalive=$(echo "${agent}" | jq -r '.lastKeepAlive // ""')
        version=$(echo "${agent}" | jq -r '.version // "unknown"')
        os_name=$(echo "${agent}" | jq -r '.os.name // "unknown"')

        # Calculate how long since last keepalive
        minutes_ago=$(minutes_since "${last_keepalive}")
        if [[ "${minutes_ago}" -ge 60 ]]; then
            last_seen="${minutes_ago}m ago" # Could format as hours for large values
        else
            last_seen="${minutes_ago}m ago"
        fi
        [[ "${minutes_ago}" -eq 9999 ]] && last_seen="never"

        # Color-code by status
        case "${status}" in
            active)
                status_display="${GREEN}active${RESET}"
                ;;
            disconnected)
                status_display="${RED}disconnected${RESET}"
                if [[ "${minutes_ago}" -gt "${DISCONNECT_THRESHOLD_MINUTES}" ]]; then
                    ALERT_AGENTS+=("${name} (${ip}) — disconnected ${last_seen}")
                fi
                ;;
            never_connected)
                status_display="${YELLOW}never_connected${RESET}"
                ;;
            pending)
                status_display="${YELLOW}pending${RESET}"
                ;;
            *)
                status_display="${status}"
                ;;
        esac

        printf "  %-6s %-20s %-16s %-22b %-10s %s/%s\n" \
            "${id}" "${name}" "${ip}" "${status_display}" "${last_seen}" "${os_name}" "${version}"

    done < <(echo "${AGENTS_JSON}" | jq -c '.[]')

    echo ""

    # ---------------------------------------------------------------------------
    # Alerts for disconnected agents
    # ---------------------------------------------------------------------------
    if [[ ${#ALERT_AGENTS[@]} -gt 0 ]]; then
        echo "  ⚠ ALERT: AGENTS DISCONNECTED > ${DISCONNECT_THRESHOLD_MINUTES} MINUTES"
        echo "  ─────────────────────────────────────────────────────────"
        for agent_alert in "${ALERT_AGENTS[@]}"; do
            warn "    ${agent_alert}"
        done
        echo ""
        warn "  ACTION REQUIRED: Investigate disconnected agents."
        warn "  Check: network connectivity, agent service status, disk space."
        echo ""

        # Log to syslog for Wazuh to pick up
        for agent_alert in "${ALERT_AGENTS[@]}"; do
            logger -t wazuh-health "DISCONNECTED AGENT: ${agent_alert}"
        done

        # Exit with non-zero for cron/monitoring system to detect
        exit 2
    else
        ok "All agents are healthy and reporting within threshold."
    fi

    echo "============================================================"
    log "Health check complete."
    echo "============================================================"
}

main "$@"
