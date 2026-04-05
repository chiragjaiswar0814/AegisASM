import concurrent.futures

import shodan


class ShodanScanner:
    def __init__(self, api_key: str):
        self._api = shodan.Shodan(api_key)

    def scan_ip(self, ip: str) -> dict:
        try:
            host = self._api.host(ip)
        except shodan.APIError as e:
            return {
                "ip": ip,
                "error": str(e),
            }

        ports = sorted(set(host.get("ports") or []))
        vulns_raw = host.get("vulns") or {}
        if isinstance(vulns_raw, dict):
            vulns = sorted(vulns_raw.keys())
        elif isinstance(vulns_raw, list):
            vulns = sorted(set(vulns_raw))
        else:
            vulns = []

        banners = []
        for item in host.get("data") or []:
            banners.append(
                {
                    "port": item.get("port"),
                    "transport": item.get("transport"),
                    "product": item.get("product"),
                    "version": item.get("version"),
                    "banner": (item.get("data") or "")[:500],
                }
            )

        return {
            "ip": ip,
            "ports": ports,
            "hostnames": host.get("hostnames") or [],
            "org": host.get("org"),
            "isp": host.get("isp"),
            "os": host.get("os"),
            "country": (host.get("location") or {}).get("country_name"),
            "city": (host.get("location") or {}).get("city"),
            "tags": host.get("tags") or [],
            "vulns": vulns,
            "banners": banners,
        }


def scan_ips(api_key: str, ips: list[str], max_workers: int = 6) -> list[dict]:
    scanner = ShodanScanner(api_key)

    def _scan(ip: str) -> dict:
        return scanner.scan_ip(ip)

    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, max_workers)) as ex:
        futures = [ex.submit(_scan, ip) for ip in ips]
        for fut in concurrent.futures.as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda x: x.get("ip") or "")
    return results
