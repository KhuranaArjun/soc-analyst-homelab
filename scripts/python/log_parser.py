#!/usr/bin/env python3
"""
log_parser.py
-------------
Parses Wazuh alerts.json (one JSON object per line) into a structured CSV
for analysis in Excel, pandas, or SIEM-adjacent tooling.

Also produces a quick summary of:
  - Top 10 fired rules
  - Top 10 source IPs
  - Alert distribution by severity level
  - Timeline of alerts (hourly buckets)

Usage:
    python3 log_parser.py --input /var/ossec/logs/alerts/alerts.json
    python3 log_parser.py --input alerts.json --output parsed_alerts.csv --summary

Author: Arjun Khurana
Lab: SOC Analyst Home Lab — Wazuh + Kali
"""

import csv
import json
import sys
import argparse
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger(__name__)


# CSV column definitions — extracted from Wazuh alert JSON structure
CSV_COLUMNS = [
    "timestamp",
    "alert_id",
    "rule_id",
    "rule_level",
    "rule_description",
    "rule_groups",
    "agent_id",
    "agent_name",
    "agent_ip",
    "src_ip",
    "src_user",
    "dst_ip",
    "dst_port",
    "mitre_id",
    "mitre_tactic",
    "mitre_technique",
    "full_log",
]


def parse_alert(raw: dict) -> dict:
    """
    Flatten a Wazuh alert JSON object into a single-level dict
    matching CSV_COLUMNS. Missing fields default to empty string.
    """
    rule = raw.get("rule", {})
    agent = raw.get("agent", {})
    data = raw.get("data", {})
    mitre = rule.get("mitre", {})

    mitre_ids = "|".join(mitre.get("id", []))
    mitre_tactics = "|".join(mitre.get("tactic", []))
    mitre_techniques = "|".join(mitre.get("technique", []))
    groups = "|".join(rule.get("groups", []))

    return {
        "timestamp":        raw.get("timestamp", ""),
        "alert_id":         raw.get("id", ""),
        "rule_id":          rule.get("id", ""),
        "rule_level":       rule.get("level", ""),
        "rule_description": rule.get("description", ""),
        "rule_groups":      groups,
        "agent_id":         agent.get("id", ""),
        "agent_name":       agent.get("name", ""),
        "agent_ip":         agent.get("ip", ""),
        "src_ip":           data.get("srcip", raw.get("srcip", "")),
        "src_user":         data.get("srcuser", raw.get("srcuser", "")),
        "dst_ip":           data.get("dstip", ""),
        "dst_port":         data.get("dstport", ""),
        "mitre_id":         mitre_ids,
        "mitre_tactic":     mitre_tactics,
        "mitre_technique":  mitre_techniques,
        "full_log":         raw.get("full_log", ""),
    }


def read_alerts(log_path: Path) -> Iterator[dict]:
    """Yield parsed alert dicts from a Wazuh alerts.json file."""
    with log_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_num, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                yield parse_alert(raw)
            except json.JSONDecodeError as exc:
                log.debug("Line %d: skipping malformed JSON — %s", line_num, exc)


def write_csv(alerts: list[dict], output_path: Path) -> None:
    """Write a list of parsed alert dicts to a CSV file."""
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(alerts)
    log.info("CSV written: %s (%d rows)", output_path, len(alerts))


def print_summary(alerts: list[dict]) -> None:
    """Print a human-readable summary of the parsed alerts."""
    if not alerts:
        print("No alerts parsed.")
        return

    total = len(alerts)
    rule_counter: Counter = Counter()
    ip_counter: Counter = Counter()
    level_distribution: Counter = Counter()
    hourly_buckets: defaultdict = defaultdict(int)

    for alert in alerts:
        rule_label = f"{alert['rule_id']} — {alert['rule_description'][:60]}"
        rule_counter[rule_label] += 1

        if alert["src_ip"]:
            ip_counter[alert["src_ip"]] += 1

        level = int(alert["rule_level"]) if str(alert["rule_level"]).isdigit() else 0
        if level >= 14:
            level_distribution["Critical (14+)"] += 1
        elif level >= 12:
            level_distribution["High (12-13)"] += 1
        elif level >= 10:
            level_distribution["Medium (10-11)"] += 1
        elif level >= 7:
            level_distribution["Low (7-9)"] += 1
        else:
            level_distribution["Info (0-6)"] += 1

        ts = alert["timestamp"]
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                bucket = dt.strftime("%Y-%m-%d %H:00")
                hourly_buckets[bucket] += 1
            except ValueError:
                pass

    sep = "─" * 70

    print(f"\n{'='*70}")
    print(f"  WAZUH ALERT SUMMARY — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"{'='*70}")
    print(f"  Total alerts parsed: {total}")
    print()

    print(f"  SEVERITY DISTRIBUTION")
    print(sep)
    for label, count in sorted(level_distribution.items(), reverse=True):
        bar = "█" * min(int(count / total * 40), 40)
        print(f"  {label:<22} {count:>5}  {bar}")
    print()

    print(f"  TOP 10 RULES FIRED")
    print(sep)
    for i, (rule, count) in enumerate(rule_counter.most_common(10), start=1):
        print(f"  {i:>2}. [{count:>4}]  {rule}")
    print()

    print(f"  TOP 10 SOURCE IPs")
    print(sep)
    for i, (ip, count) in enumerate(ip_counter.most_common(10), start=1):
        print(f"  {i:>2}. [{count:>4}]  {ip}")
    print()

    if hourly_buckets:
        print(f"  ALERT TIMELINE (hourly buckets)")
        print(sep)
        for bucket in sorted(hourly_buckets)[-24:]:  # Last 24 hours
            count = hourly_buckets[bucket]
            bar = "▪" * min(count, 50)
            print(f"  {bucket}  {count:>4}  {bar}")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Wazuh alerts.json into CSV with optional summary report"
    )
    parser.add_argument(
        "--input", "-i",
        type=Path,
        required=True,
        metavar="PATH",
        help="Path to Wazuh alerts.json log file"
    )
    parser.add_argument(
        "--output", "-o",
        type=Path,
        metavar="PATH",
        default=None,
        help="Output CSV path (default: alerts_parsed_<timestamp>.csv)"
    )
    parser.add_argument(
        "--summary", "-s",
        action="store_true",
        help="Print a text summary report to stdout"
    )
    parser.add_argument(
        "--level-min",
        type=int,
        default=0,
        metavar="N",
        help="Only include alerts at or above this Wazuh rule level (default: 0 = all)"
    )
    args = parser.parse_args()

    if not args.input.exists():
        log.error("Input file not found: %s", args.input)
        sys.exit(1)

    log.info("Reading alerts from: %s", args.input)
    alerts = list(read_alerts(args.input))
    log.info("Total alerts read: %d", len(alerts))

    if args.level_min > 0:
        before = len(alerts)
        alerts = [a for a in alerts if int(a["rule_level"] or 0) >= args.level_min]
        log.info("Filtered to level >= %d: %d → %d alerts", args.level_min, before, len(alerts))

    output_path = args.output or Path(
        f"alerts_parsed_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    write_csv(alerts, output_path)

    if args.summary:
        print_summary(alerts)


if __name__ == "__main__":
    main()
