import concurrent.futures
import socket
from collections.abc import Iterable

import requests


_DEFAULT_WORDLIST = (
    "www",
    "api",
    "dev",
    "staging",
    "test",
    "admin",
    "portal",
    "app",
    "beta",
    "vpn",
    "mail",
    "smtp",
    "owa",
    "autodiscover",
    "cdn",
    "static",
    "assets",
    "status",
    "dashboard",
    "internal",
    "jira",
    "confluence",
    "git",
    "gitlab",
    "github",
    "registry",
)


def _load_wordlist(wordlist_path: str | None) -> list[str]:
    if not wordlist_path:
        return list(_DEFAULT_WORDLIST)

    words: list[str] = []
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if not w:
                continue
            words.append(w)
    return words


def resolve_hostname(hostname: str) -> list[str]:
    try:
        _, _, ips = socket.gethostbyname_ex(hostname)
        return sorted(set(ips))
    except socket.gaierror:
        return []


def fetch_crtsh_subdomains(domain: str, timeout: float = 20.0) -> set[str]:
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}

    r = requests.get(url, params=params, timeout=timeout, headers={"User-Agent": "AegisASM"})
    if r.status_code != 200:
        return set()

    try:
        data = r.json()
    except ValueError:
        return set()

    out: set[str] = set()
    for row in data:
        name_value = (row.get("name_value") or "").strip()
        if not name_value:
            continue
        for entry in name_value.splitlines():
            entry = entry.strip().lower()
            if entry.startswith("*."):
                entry = entry[2:]
            if entry.endswith("." + domain.lower()) or entry == domain.lower():
                out.add(entry)

    return out


def bruteforce_subdomains(
    domain: str,
    words: Iterable[str],
    threads: int = 80,
) -> dict[str, list[str]]:
    def _try(word: str) -> tuple[str, list[str]]:
        host = f"{word}.{domain}".lower()
        return host, resolve_hostname(host)

    results: dict[str, list[str]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futures = [ex.submit(_try, w) for w in words]
        for fut in concurrent.futures.as_completed(futures):
            host, ips = fut.result()
            if ips:
                results[host] = ips

    return results


def discover(
    domain: str,
    wordlist_path: str | None = None,
    threads: int = 80,
) -> tuple[dict[str, list[str]], set[str], set[str]]:
    words = _load_wordlist(wordlist_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        fut_crt = ex.submit(fetch_crtsh_subdomains, domain)
        fut_brute = ex.submit(bruteforce_subdomains, domain, words, threads)

        brute_map = fut_brute.result()
        crt_subs = fut_crt.result()

    crt_resolved: dict[str, list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 100))) as ex:
        futures = {ex.submit(resolve_hostname, s): s for s in crt_subs}
        for fut in concurrent.futures.as_completed(futures):
            sub = futures[fut]
            ips = fut.result()
            if ips:
                crt_resolved[sub] = ips

    merged: dict[str, list[str]] = dict(brute_map)
    merged.update(crt_resolved)

    subdomains = set(merged.keys())
    ips: set[str] = set()
    for ip_list in merged.values():
        ips.update(ip_list)

    return merged, subdomains, ips
