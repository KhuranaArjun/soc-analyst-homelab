#!/bin/bash
# =============================================================================
# active_response_block.sh
# =============================================================================
# Wazuh Active Response script — blocks a source IP via iptables
#
# This script is called automatically by the Wazuh Manager when a high-
# severity rule fires (e.g., rule 100101 or 100102). Wazuh passes the
# attacker's IP as an argument.
#
# Wazuh Active Response integration (ossec.conf snippet):
#
#   <active-response>
#     <command>iptables-block</command>
#     <location>local</location>
#     <rules_id>100101,100102,100103</rules_id>
#     <timeout>300</timeout>  <!-- Block for 5 minutes, then auto-unblock -->
#   </active-response>
#
#   <command>
#     <name>iptables-block</name>
#     <executable>active_response_block.sh</executable>
#     <expect>srcip</expect>
#   </command>
#
# Author: Arjun Khurana
# Lab: SOC Analyst Home Lab
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_FILE="/var/ossec/logs/active-responses.log"
SCRIPT_NAME="active_response_block.sh"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') [${SCRIPT_NAME}] $*" | tee -a "${LOG_FILE}"
}

# ---------------------------------------------------------------------------
# Validate arguments (Wazuh passes: action srcip alertid rulelevel)
# ---------------------------------------------------------------------------
ACTION="${1:-}"         # "add" (block) or "delete" (unblock)
USER="${2:-}"           # Not used for network-level blocks
IP="${3:-}"             # Source IP to block

if [[ -z "${ACTION}" || -z "${IP}" ]]; then
    log "ERROR: Missing required arguments. Usage: $0 <add|delete> <user> <srcip>"
    exit 1
fi

# Validate IP format (basic regex — Wazuh should send a valid IP but validate anyway)
if ! [[ "${IP}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    log "ERROR: Invalid IP address format: ${IP}"
    exit 1
fi

# Safety: never block private RFC1918 or loopback addresses
# This prevents misconfigured rules from locking out internal management access
is_private_ip() {
    local ip="$1"
    # 10.x.x.x
    [[ "${ip}" =~ ^10\. ]] && return 0
    # 172.16.x.x - 172.31.x.x
    [[ "${ip}" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 0
    # 192.168.x.x
    [[ "${ip}" =~ ^192\.168\. ]] && return 0
    # 127.x.x.x (loopback)
    [[ "${ip}" =~ ^127\. ]] && return 0
    return 1
}

if is_private_ip "${IP}"; then
    log "SKIP: ${IP} is a private/internal IP — not blocking to protect internal connectivity"
    exit 0
fi

# ---------------------------------------------------------------------------
# iptables block / unblock
# ---------------------------------------------------------------------------
CHAIN="WAZUH_AR_BLOCK"

# Ensure our custom chain exists (idempotent)
setup_chain() {
    if ! iptables -L "${CHAIN}" &>/dev/null 2>&1; then
        iptables -N "${CHAIN}"
        iptables -I INPUT  -j "${CHAIN}"
        iptables -I FORWARD -j "${CHAIN}"
        log "Created iptables chain: ${CHAIN}"
    fi
}

block_ip() {
    local ip="$1"
    setup_chain

    if iptables -C "${CHAIN}" -s "${ip}" -j DROP &>/dev/null 2>&1; then
        log "SKIP: ${ip} already blocked in ${CHAIN}"
    else
        iptables -A "${CHAIN}" -s "${ip}" -j DROP
        log "BLOCKED: ${ip} added to ${CHAIN} (DROP rule)"

        # Log to syslog as well for Wazuh to ingest
        logger -t wazuh-ar "Active Response: BLOCKED source IP ${ip} via iptables (rule: ${CHAIN})"
    fi
}

unblock_ip() {
    local ip="$1"
    if iptables -C "${CHAIN}" -s "${ip}" -j DROP &>/dev/null 2>&1; then
        iptables -D "${CHAIN}" -s "${ip}" -j DROP
        log "UNBLOCKED: ${ip} removed from ${CHAIN}"
        logger -t wazuh-ar "Active Response: UNBLOCKED source IP ${ip} from iptables"
    else
        log "SKIP: ${ip} was not in ${CHAIN} (nothing to remove)"
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
case "${ACTION}" in
    add)
        log "Action=BLOCK ip=${IP}"
        block_ip "${IP}"
        ;;
    delete)
        log "Action=UNBLOCK ip=${IP}"
        unblock_ip "${IP}"
        ;;
    *)
        log "ERROR: Unknown action '${ACTION}'. Expected 'add' or 'delete'."
        exit 1
        ;;
esac

exit 0
