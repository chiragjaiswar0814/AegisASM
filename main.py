import argparse
import asyncio
import json
import sqlite3
from datetime import datetime, timezone

import aiohttp
import requests
from rich.console import Console
from rich.table import Table

from config.settings import Settings
from core.discovery import discover
from core.notifier import build_discord_embed, risk_rating
from core.scanner import scan_ips


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _init_db(db_path: str) -> None:
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                risk TEXT NOT NULL,
                summary_json TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                asset_type TEXT NOT NULL,
                asset_key TEXT NOT NULL,
                data_json TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
            """
        )
        con.commit()
    finally:
        con.close()


def _insert_scan(db_path: str, target: str, started_at: str, finished_at: str, risk: str, summary: dict) -> int:
    con = sqlite3.connect(db_path)
    try:
        cur = con.cursor()
        cur.execute(
            "INSERT INTO scans(target, started_at, finished_at, risk, summary_json) VALUES(?,?,?,?,?)",
            (target, started_at, finished_at, risk, json.dumps(summary, separators=(",", ":"))),
        )
        scan_id = int(cur.lastrowid)
        con.commit()
        return scan_id
    finally:
        con.close()


def _insert_asset(db_path: str, scan_id: int, asset_type: str, asset_key: str, data: dict) -> None:
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "INSERT INTO assets(scan_id, asset_type, asset_key, data_json) VALUES(?,?,?,?)",
            (scan_id, asset_type, asset_key, json.dumps(data, separators=(",", ":"))),
        )
        con.commit()
    finally:
        con.close()


def _probe_url(url: str, timeout: float) -> tuple[int | None, str | None]:
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True, verify=False, headers={"User-Agent": "AegisASM"})
        return r.status_code, r.url
    except requests.RequestException:
        return None, None


def analyze_low_hanging_fruit(subdomains: list[str], timeout: float = 6.0, workers: int = 30) -> dict:
    admin_paths = (
        "/admin",
        "/wp-admin/",
        "/phpmyadmin/",
        "/administrator/",
        "/login",
        "/console",
    )

    findings = {
        "exposed_git": [],
        "admin_panels": [],
    }

    def _check(host: str) -> dict:
        out = {"host": host, "exposed_git": False, "admin_paths": []}

        bases = (f"https://{host}", f"http://{host}")

        for base in bases:
            code, _ = _probe_url(f"{base}/.git/HEAD", timeout)
            if code == 200:
                out["exposed_git"] = True
                break

        for base in bases:
            for p in admin_paths:
                code, final = _probe_url(f"{base}{p}", timeout)
                if code in (200, 301, 302, 401, 403) and final:
                    out["admin_paths"].append({"path": p, "status": code, "url": final})

            if out["admin_paths"]:
                break

        return out

    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futures = [ex.submit(_check, s) for s in subdomains]
        for fut in concurrent.futures.as_completed(futures):
            r = fut.result()
            if r["exposed_git"]:
                findings["exposed_git"].append(r["host"])
            if r["admin_paths"]:
                findings["admin_panels"].append({"host": r["host"], "hits": r["admin_paths"]})

    findings["exposed_git"].sort()
    findings["admin_panels"].sort(key=lambda x: x.get("host") or "")
    return findings


async def _post_webhook(url: str, payload: dict) -> tuple[bool, str]:
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if 200 <= resp.status < 300:
                    return True, f"{resp.status}"
                text = await resp.text()
                return False, f"{resp.status}: {text[:300]}"
    except Exception as e:
        return False, str(e)


def _summarize_shodan(shodan_results: list[dict]) -> dict:
    open_ports = 0
    vulns = 0
    for r in shodan_results:
        if r.get("error"):
            continue
        open_ports += len(r.get("ports") or [])
        vulns += len(r.get("vulns") or [])

    return {
        "open_port_count": open_ports,
        "vulnerability_count": vulns,
    }


def _summarize_analysis(analysis_results: dict) -> dict:
    return {
        "exposed_git_count": len(analysis_results.get("exposed_git") or []),
        "admin_panel_count": len(analysis_results.get("admin_panels") or []),
    }


def main() -> int:
    parser = argparse.ArgumentParser(prog="AegisASM", add_help=True)
    parser.add_argument("target", help="Target root domain (e.g. example.com)")
    parser.add_argument("--wordlist", help="Subdomain wordlist file", default=None)
    parser.add_argument("--threads", type=int, default=80)
    parser.add_argument("--db", default="results.sqlite")
    parser.add_argument("--no-notify", action="store_true")
    args = parser.parse_args()

    console = Console()
    settings = Settings.load()

    _init_db(args.db)

    started_at = _utc_now()
    console.print(f"[bold]Target[/bold]: {args.target}")

    resolved_map, subdomains, ips = discover(args.target, wordlist_path=args.wordlist, threads=args.threads)

    subdomains_list = sorted(subdomains)
    ips_list = sorted(ips)

    async def _run_parallel() -> tuple[dict, list[dict]]:
        analysis_task = asyncio.to_thread(analyze_low_hanging_fruit, subdomains_list)

        if settings.shodan_api_key and ips_list:
            shodan_task = asyncio.to_thread(scan_ips, settings.shodan_api_key, ips_list)
        else:
            async def _empty_shodan() -> list[dict]:
                return []
            shodan_task = _empty_shodan()

        analysis_results, shodan_results = await asyncio.gather(analysis_task, shodan_task)
        return analysis_results, shodan_results

    analysis_results, shodan_results = asyncio.run(_run_parallel())

    summary = {
        "discovery": {
            "subdomain_count": len(subdomains_list),
            "ip_count": len(ips_list),
        },
        "analysis": _summarize_analysis(analysis_results),
        "shodan": _summarize_shodan(shodan_results),
    }

    risk = risk_rating(summary)

    finished_at = _utc_now()
    scan_id = _insert_scan(args.db, args.target, started_at, finished_at, risk, summary)

    for host, host_ips in resolved_map.items():
        _insert_asset(args.db, scan_id, "subdomain", host, {"ips": host_ips})

    for item in shodan_results:
        ip = item.get("ip") or "unknown"
        _insert_asset(args.db, scan_id, "ip", ip, item)

    _insert_asset(args.db, scan_id, "analysis", "low_hanging_fruit", analysis_results)

    table = Table(title=f"AegisASM Summary (Scan {scan_id})")
    table.add_column("Category")
    table.add_column("Value")
    table.add_row("Risk Rating", risk)
    table.add_row("Subdomains", str(summary["discovery"]["subdomain_count"]))
    table.add_row("IPs", str(summary["discovery"]["ip_count"]))
    table.add_row("Open Ports (Shodan)", str(summary["shodan"]["open_port_count"]))
    table.add_row("Vulnerabilities (Shodan)", str(summary["shodan"]["vulnerability_count"]))
    table.add_row("Exposed .git", str(summary["analysis"]["exposed_git_count"]))
    table.add_row("Admin Panels", str(summary["analysis"]["admin_panel_count"]))
    console.print(table)

    if not args.no_notify and settings.discord_webhook:
        payload = build_discord_embed(args.target, summary, scan_id)
        ok, msg = asyncio.run(_post_webhook(settings.discord_webhook, payload))
        if ok:
            console.print("[green]Discord webhook delivered[/green]")
        else:
            console.print(f"[yellow]Discord webhook failed[/yellow]: {msg}")

    if not settings.shodan_api_key and ips_list:
        console.print("[yellow]SHODAN_API_KEY not set; skipping Shodan enrichment[/yellow]")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
