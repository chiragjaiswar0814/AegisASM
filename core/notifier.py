from __future__ import annotations

from datetime import datetime, timezone


def risk_rating(summary: dict) -> str:
    score = 0

    shodan = summary.get("shodan") or {}
    analysis = summary.get("analysis") or {}

    vuln_count = int(shodan.get("vulnerability_count") or 0)
    exposed_git = int(analysis.get("exposed_git_count") or 0)
    admin_hits = int(analysis.get("admin_panel_count") or 0)
    open_port_count = int(shodan.get("open_port_count") or 0)

    score += vuln_count * 20
    score += exposed_git * 25
    score += admin_hits * 10
    score += min(open_port_count, 50)

    if vuln_count > 0 or exposed_git > 0:
        return "Critical"

    if score >= 40:
        return "High"

    return "Medium"


def build_discord_embed(target: str, summary: dict, scan_id: int) -> dict:
    risk = risk_rating(summary)
    now = datetime.now(timezone.utc).isoformat()

    fields = [
        {"name": "Scan ID", "value": str(scan_id), "inline": True},
        {"name": "Risk Rating", "value": risk, "inline": True},
        {
            "name": "Assets",
            "value": (
                f"Subdomains: {summary.get('discovery', {}).get('subdomain_count', 0)}\n"
                f"IPs: {summary.get('discovery', {}).get('ip_count', 0)}"
            ),
            "inline": True,
        },
        {
            "name": "Shodan",
            "value": (
                f"Open ports: {summary.get('shodan', {}).get('open_port_count', 0)}\n"
                f"Vulnerabilities: {summary.get('shodan', {}).get('vulnerability_count', 0)}"
            ),
            "inline": True,
        },
        {
            "name": "Low Hanging Fruit",
            "value": (
                f"Exposed .git: {summary.get('analysis', {}).get('exposed_git_count', 0)}\n"
                f"Admin panels: {summary.get('analysis', {}).get('admin_panel_count', 0)}"
            ),
            "inline": True,
        },
    ]

    color = {
        "Critical": 0xD0021B,
        "High": 0xF5A623,
        "Medium": 0x4A90E2,
    }.get(risk, 0x4A90E2)

    return {
        "embeds": [
            {
                "title": f"AegisASM Scan Complete: {target}",
                "description": "Attack Surface Summary",
                "color": color,
                "timestamp": now,
                "fields": fields,
            }
        ]
    }


def build_slack_message(target: str, summary: dict, scan_id: int) -> dict:
    risk = risk_rating(summary)

    text = (
        f"*AegisASM Scan Complete*\n"
        f"*Target:* {target}\n"
        f"*Scan ID:* {scan_id}\n"
        f"*Risk Rating:* {risk}\n\n"
        f"*Discovery*\n"
        f"Subdomains: {summary.get('discovery', {}).get('subdomain_count', 0)}\n"
        f"IPs: {summary.get('discovery', {}).get('ip_count', 0)}\n\n"
        f"*Shodan*\n"
        f"Open ports: {summary.get('shodan', {}).get('open_port_count', 0)}\n"
        f"Vulnerabilities: {summary.get('shodan', {}).get('vulnerability_count', 0)}\n\n"
        f"*Low Hanging Fruit*\n"
        f"Exposed .git: {summary.get('analysis', {}).get('exposed_git_count', 0)}\n"
        f"Admin panels: {summary.get('analysis', {}).get('admin_panel_count', 0)}"
    )

    return {"text": text}
