#!/usr/bin/env python3
"""
alert_enricher.py
-----------------
Enriches Wazuh alert data with external context:
  - IP geolocation (via ip-api.com — free, no API key needed)
  - AbuseIPDB reputation (optional, requires API key)
  - Internal asset inventory lookup

Usage:
    python3 alert_enricher.py --alerts-log /var/ossec/logs/alerts/alerts.json
    python3 alert_enricher.py --srcip 1.2.3.4
    python3 alert_enricher.py --alerts-log alerts.json --output enriched_alerts.json

Author: Arjun Khurana
Lab: SOC Analyst Home Lab — Wazuh + Kali
"""

import json
import sys
import time
import ipaddress
import argparse
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

GEO_API_URL = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"
GEO_RATE_LIMIT_DELAY = 0.5  # ip-api.com: 45 req/min on free tier → ~1.3s safe interval

# Optional: set your AbuseIPDB key here or via environment variable ABUSEIPDB_KEY
ABUSEIPDB_KEY: Optional[str] = None

# Internal asset inventory — in production this would be a CMDB query
# Format: { "ip": { "hostname": "...", "owner": "...", "criticality": "..." } }
ASSET_INVENTORY = {
    "192.168.56.10": {"hostname": "wazuh-manager",  "owner": "IT-Ops",   "criticality": "critical"},
    "192.168.56.20": {"hostname": "linux-victim",   "owner": "IT-Ops",   "criticality": "high"},
    "192.168.56.30": {"hostname": "win-victim",     "owner": "IT-Ops",   "criticality": "high"},
    "192.168.56.40": {"hostname": "kali-attacker",  "owner": "SecOps",   "criticality": "lab-only"},
}

# Rule IDs that warrant geolocation enrichment (high severity, network-related)
ENRICH_RULE_IDS = {
    "100101", "100102", "100103",  # SSH brute force
    "100301", "100302",            # Network scan
    "5712",                        # Wazuh built-in brute force
}


# ---------------------------------------------------------------------------
# Helper — RFC1918 private IP detection
# ---------------------------------------------------------------------------

def is_private_ip(ip_str: str) -> bool:
    """Return True if the IP address is an RFC1918 private address or loopback."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Geolocation enrichment
# ---------------------------------------------------------------------------

def geolocate_ip(ip: str) -> dict:
    """
    Query ip-api.com for geolocation data.
    Returns a dict with country, city, ISP, ASN etc.
    Falls back gracefully if the API is unreachable.
    """
    if is_private_ip(ip):
        return {
            "type": "private_rfc1918",
            "note": "Internal IP — no geolocation available",
            "country": "Internal",
            "city": "Internal",
            "isp": "Internal Network",
        }

    url = GEO_API_URL.format(ip=ip)
    try:
        resp = requests.get(url, timeout=5)
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") == "success":
            return {
                "type": "public",
                "country": data.get("country", "Unknown"),
                "region": data.get("regionName", "Unknown"),
                "city": data.get("city", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
                "asn": data.get("as", "Unknown"),
            }
        else:
            return {"type": "lookup_failed", "note": f"ip-api returned status: {data.get('status')}"}
    except requests.RequestException as exc:
        log.warning("Geolocation request failed for %s: %s", ip, exc)
        return {"type": "error", "note": str(exc)}


# ---------------------------------------------------------------------------
# Asset inventory lookup
# ---------------------------------------------------------------------------

def lookup_asset(ip: str) -> dict:
    """Look up an IP in the local asset inventory."""
    if ip in ASSET_INVENTORY:
        asset = ASSET_INVENTORY[ip].copy()
        asset["found"] = True
        return asset
    return {
        "found": False,
        "note": "IP not in asset inventory — unknown or unregistered host",
    }


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

def compute_risk_score(alert: dict, geo: dict, asset: dict) -> dict:
    """
    Simple heuristic risk scoring for enriched alerts.
    Returns a score (0-100) and a list of contributing factors.
    """
    score = 0
    factors = []

    rule_level = int(alert.get("rule", {}).get("level", 0))
    score += min(rule_level * 4, 60)
    factors.append(f"Rule severity level {rule_level} (+{min(rule_level * 4, 60)} pts)")

    if geo.get("type") == "public":
        score += 20
        factors.append("External public IP (+20 pts)")

    if not asset.get("found"):
        score += 15
        factors.append("Unknown/unregistered source host (+15 pts)")

    if asset.get("criticality") in ("critical", "high"):
        score += 10
        factors.append(f"Target asset criticality: {asset.get('criticality')} (+10 pts)")

    score = min(score, 100)

    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "score": score,
        "severity": severity,
        "factors": factors,
    }


# ---------------------------------------------------------------------------
# Core enrichment pipeline
# ---------------------------------------------------------------------------

def enrich_alert(alert: dict) -> dict:
    """
    Enrich a single Wazuh alert JSON object with geo, asset, and risk data.
    """
    rule_id = str(alert.get("rule", {}).get("id", ""))
    src_ip = alert.get("data", {}).get("srcip") or alert.get("srcip", "")

    enriched = {
        "original_alert": alert,
        "enrichment_timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": rule_id,
        "src_ip": src_ip,
        "geo": {},
        "asset": {},
        "risk": {},
        "analyst_note": "",
    }

    if src_ip and rule_id in ENRICH_RULE_IDS:
        log.info("Enriching alert rule=%s src_ip=%s", rule_id, src_ip)

        enriched["geo"] = geolocate_ip(src_ip)
        time.sleep(GEO_RATE_LIMIT_DELAY)

        enriched["asset"] = lookup_asset(src_ip)
        enriched["risk"] = compute_risk_score(alert, enriched["geo"], enriched["asset"])

        # Generate a short analyst note
        severity = enriched["risk"]["severity"]
        country = enriched["geo"].get("country", "Unknown")
        hostname = enriched["asset"].get("hostname", "unknown host")

        if enriched["geo"].get("type") == "private_rfc1918":
            enriched["analyst_note"] = (
                f"Internal source {src_ip} ({hostname}) triggered rule {rule_id}. "
                f"Risk: {severity}. Review for lateral movement or insider threat."
            )
        else:
            enriched["analyst_note"] = (
                f"External source {src_ip} ({country}) triggered rule {rule_id}. "
                f"Risk: {severity}. Verify if IP is on known blocklist and consider firewall block."
            )
    else:
        enriched["analyst_note"] = f"Rule {rule_id} not in enrichment list — basic logging only."

    return enriched


def process_alerts_log(log_path: Path, output_path: Optional[Path] = None) -> None:
    """
    Read a Wazuh alerts.json file (one JSON object per line),
    enrich each alert, and write results.
    """
    enriched_results = []
    errors = 0
    processed = 0

    log.info("Processing alerts from: %s", log_path)

    with log_path.open("r", encoding="utf-8") as fh:
        for line_num, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
                enriched = enrich_alert(alert)
                enriched_results.append(enriched)
                processed += 1
            except json.JSONDecodeError as exc:
                log.warning("Line %d: JSON parse error — %s", line_num, exc)
                errors += 1

    log.info("Processed %d alerts, %d errors", processed, errors)

    output = {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source_file": str(log_path),
            "total_alerts": processed,
            "parse_errors": errors,
            "tool": "alert_enricher.py — SOC Home Lab",
        },
        "alerts": enriched_results,
    }

    if output_path:
        with output_path.open("w", encoding="utf-8") as fh:
            json.dump(output, fh, indent=2)
        log.info("Enriched alerts written to: %s", output_path)
    else:
        print(json.dumps(output, indent=2))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Wazuh alert enricher — adds geolocation, asset, and risk context"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--alerts-log",
        type=Path,
        metavar="PATH",
        help="Path to Wazuh alerts.json log file (one JSON object per line)",
    )
    group.add_argument(
        "--srcip",
        metavar="IP",
        help="Single IP address to enrich (for quick ad-hoc lookup)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="PATH",
        help="Output file path for enriched JSON (default: stdout)",
    )
    args = parser.parse_args()

    if args.srcip:
        # Quick single-IP mode
        geo = geolocate_ip(args.srcip)
        asset = lookup_asset(args.srcip)
        result = {
            "src_ip": args.srcip,
            "geo": geo,
            "asset": asset,
            "is_private": is_private_ip(args.srcip),
        }
        print(json.dumps(result, indent=2))
        return

    if not args.alerts_log.exists():
        log.error("Alert log file not found: %s", args.alerts_log)
        sys.exit(1)

    process_alerts_log(args.alerts_log, args.output)


if __name__ == "__main__":
    main()
