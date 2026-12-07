"""Small read-only companion service for PocketSec."""
import ipaddress
import json
import shutil
import os
import re
from urllib.parse import urlencode
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

app = FastAPI(title="PocketSec", docs_url=None, redoc_url=None)


@app.get("/health", response_class=PlainTextResponse)
def health():
    return "PocketSec server OK"


@app.get("/status", response_class=PlainTextResponse)
def status():
    disk = shutil.disk_usage("/")
    return (f"Load (1 min): {os.getloadavg()[0]:.2f}\n"
            f"Disk free: {disk.free // (1024 ** 2)} MiB")


@app.get("/lookup/{kind}/{domain}", response_class=PlainTextResponse)
def lookup(kind: str, domain: str):
    kind = kind.upper()
    labels = domain.rstrip(".").split(".")
    if (kind not in {"A", "AAAA", "MX", "TXT", "NS"} or len(domain) > 253
            or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                       for label in labels)):
        raise HTTPException(400, "Invalid DNS query")
    query = urlencode({"name": domain, "type": kind})
    request = Request(f"https://cloudflare-dns.com/dns-query?{query}",
                      headers={"Accept": "application/dns-json"})
    try:
        with urlopen(request, timeout=4) as response:
            data = json.loads(response.read(65536))
        if data.get("Status") != 0:
            return f"DNS result code {data.get('Status')}"
        answers = [str(item["data"]).encode("ascii", "replace").decode()[:96]
                   for item in data.get("Answer", [])[:7] if "data" in item]
        return "\n".join(answers) or "No records"
    except (URLError, OSError, ValueError):
        raise HTTPException(502, "DNS resolver unavailable") from None


@app.get("/rdap/{address}", response_class=PlainTextResponse)
def rdap(address: str):
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise HTTPException(400, "Expected public IPv4") from None
    if not ip.is_global or ip.is_multicast:
        raise HTTPException(400, "Expected public IPv4")
    request = Request(f"https://rdap.arin.net/registry/ip/{ip}",
                      headers={"Accept": "application/rdap+json"})
    try:
        with urlopen(request, timeout=4) as response:
            data = json.loads(response.read(256 * 1024))
        fields = ("name", "handle", "startAddress", "endAddress", "country")
        return "\n".join(f"{key}: {str(data[key])[:64]}" for key in fields if key in data) or "No network fields"
    except HTTPError as err:
        raise HTTPException(404 if err.code == 404 else 502, "Registry lookup failed") from None
    except (URLError, OSError, ValueError):
        raise HTTPException(502, "Registry unavailable") from None


def public_ip(address: str):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise HTTPException(400, "Expected public IP") from None
    if not ip.is_global or ip.is_multicast:
        raise HTTPException(400, "Expected public IP")
    return ip


def fetch_json(url: str, api_key=None, limit=1_048_576):
    request = Request(url)
    if api_key:
        request.add_unredirected_header("x-apikey", api_key)
    try:
        with urlopen(request, timeout=5) as response:
            data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Upstream response too large")
        return json.loads(data)
    except HTTPError as error:
        if error.code == 404:
            raise HTTPException(404, "No upstream record") from None
        if error.code == 429:
            raise HTTPException(429, "Upstream rate limited") from None
        raise HTTPException(502, "Upstream request failed") from None
    except (OSError, ValueError):
        raise HTTPException(502, "Upstream unavailable") from None


@app.get("/asn/{address}", response_class=PlainTextResponse)
def asn(address: str):
    ip = public_ip(address)
    query = urlencode({"resource": str(ip)})
    response = fetch_json(f"https://stat.ripe.net/data/network-info/data.json?{query}")
    if not isinstance(response, dict) or not isinstance(response.get("data"), dict):
        raise HTTPException(502, "Unexpected RIPEstat response")
    data = response["data"]
    numbers = ["AS" + str(item) for item in (data.get("asns") or [])[:8] if str(item).isdigit()]
    return (f"Prefix: {data.get('prefix') or 'Unknown'}\n"
            f"Origin: {', '.join(numbers) if numbers else 'No observed ASN'}")


@app.get("/ct/{domain}", response_class=PlainTextResponse)
def ct(domain: str):
    if len(domain) > 253 or not all(
        re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
        for label in domain.rstrip(".").split(".")
    ):
        raise HTTPException(400, "Invalid DNS name")
    query = urlencode({"domain": domain.rstrip("."), "expand": "dns_names"})
    certs = fetch_json(f"https://api.certspotter.com/v1/issuances?{query}")
    if not isinstance(certs, list):
        raise HTTPException(502, "Unexpected CT response")
    if not certs:
        return "No unexpired issuances returned."
    lines = ["Recent from returned CT page"]
    for cert in sorted(certs, key=lambda item: int(item.get("id", "0")) if str(item.get("id", "0")).isdigit() else 0,
                       reverse=True)[:5]:
        names = ", ".join(str(name) for name in cert.get("dns_names", [])[:3])
        expires = str(cert.get("not_after", ""))[:10]
        lines.append(f"{names[:88]} expires {expires}")
    return "\n".join(lines)


@app.get("/vt/{digest}", response_class=PlainTextResponse)
def vt(digest: str):
    if not re.fullmatch(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})", digest):
        raise HTTPException(400, "Expected MD5, SHA-1 or SHA-256")
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        raise HTTPException(503, "Configure VIRUSTOTAL_API_KEY")
    response = fetch_json(f"https://www.virustotal.com/api/v3/files/{digest.lower()}", api_key=key)
    try:
        attributes = response["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
        labels = ("malicious", "suspicious", "harmless", "undetected")
        summary = "\n".join(f"{label}: {int(stats.get(label, 0))}" for label in labels)
        return f"SHA256: {attributes['sha256']}\n{summary}"
    except (TypeError, KeyError, ValueError):
        raise HTTPException(502, "Unexpected VirusTotal response") from None
