#!/usr/bin/env python3
import sys, os, json, hashlib
import xml.etree.ElementTree as ET
from collections import defaultdict, Counter

SEV_LABELS = {"4":"Critical","3":"High","2":"Medium","1":"Low","0":"Informational"}

def load_xml(path: str):
    with open(path, "rb") as f:
        data = f.read()
    root = ET.fromstring(data)
    return root, data

def extract_report(root):
    report = root.find(".//Report")
    if report is None:
        raise ValueError("Nincs <Report> a fájlban.")
    items = []
    hosts = {}
    host2counts = defaultdict(Counter)

    for rh in report.findall("./ReportHost"):
        hostname = rh.get("name") or "unknown"
        host_props = {}
        for t in rh.findall("./HostProperties/tag"):
            k = t.get("name") or ""
            host_props[k] = (t.text or "").strip() if t.text else ""
        hosts[hostname] = host_props

        for ri in rh.findall("./ReportItem"):
            sev = ri.get("severity","0")
            plugin_id = ri.get("pluginID","")
            plugin_name = ri.get("pluginName","")
            port = ri.get("port","")
            proto = ri.get("protocol","")
            svc = ri.get("svc_name","")
            family = ri.get("pluginFamily","")

            # Determinisztikus item ID (host|plugin_id|port|protocol)
            raw_identity = f"{hostname}|{plugin_id}|{port}|{proto}".encode()
            item_id = hashlib.sha1(raw_identity).hexdigest()[:12]

            rec = {
                "id": item_id,
                "host": hostname,
                "severity": int(sev),
                "severity_label": SEV_LABELS.get(sev, sev),
                "plugin_id": plugin_id,
                "plugin_name": plugin_name,
                "plugin_family": family,
                "port": port,
                "protocol": proto,
                "service": svc,
                "synopsis": "",
                "description": "",
                "solution": "",
                "see_also": "",
                "risk_factor": "",
                "cvss3_base_score": "",
                "cvss_base_score": "",
                "cvss3_vector": "",
                "cvss_vector": "",
                "plugin_output": "",
            }

            for child in ri:
                tag = (child.tag or "").lower()
                val = (child.text or "").strip()
                if tag in rec:
                    rec[tag] = val

            items.append(rec)
            host2counts[hostname][sev] += 1

    return items, hosts, host2counts

def choose_url_for_item(it, host_props):
    """Épít egy URL-t. Ha web-port (80/443/8080/8443), akkor http/https; különben 'host: ..., port: .../proto'."""
    fqdn = (host_props.get("host-fqdn") or "").strip()
    ip   = (host_props.get("host-ip") or "").strip()
    host = fqdn or ip or it.get("host") or ""

    port = (it.get("port") or "").strip()
    proto = (it.get("protocol") or "").strip().lower()

    def default_or_port(scheme, host, port):
        if (scheme == "http" and port in ("", "80")) or (scheme == "https" and port in ("", "443")):
            return f"{scheme}://{host}/"
        return f"{scheme}://{host}:{port}/" if port else f"{scheme}://{host}/"

    # Web-szerű portok → építsünk URL-t
    if host:
        if port in ("443","8443"):
            return default_or_port("https", host, port)
        if port in ("80","8080","8000"):
            return default_or_port("http", host, port)

    # Ha nincs értelmes web-URL, akkor a kért formátum:
    pieces = []
    if host:
        pieces.append(f"host: {host}")
    if port:
        pieces.append(f"port: {port}/{proto or 'tcp'}")
    return ", ".join(pieces) if pieces else host or ""

def item_confidence(it):
    # Egyszerű heurisztika: ha van plugin_output → High; ha van CVSS → Medium; különben Low
    if (it.get("plugin_output") or "").strip():
        return "High"
    if (it.get("cvss3_base_score") or it.get("cvss_base_score") or "").strip():
        return "Medium"
    return "Low"

def normalize_item(it, hosts):
    """Visszaadja a KÉRT mezőkre szűkített objektumot: alert, confidence, description, id, risk, solution, url"""
    host_props = hosts.get(it["host"], {})
    url = choose_url_for_item(it, host_props)

    alert = (it.get("plugin_name") or "").strip() or "Nessus Finding"
    # description: synopsis + description összefűzve
    parts = []
    if (it.get("synopsis") or "").strip():
        parts.append(it["synopsis"].strip())
    if (it.get("description") or "").strip():
        parts.append(it["description"].strip())
    description = "\n\n".join(parts) if parts else (it.get("synopsis") or it.get("description") or "").strip()

    solution = (it.get("solution") or "").strip() or "n/a"

    return {
        "alert": alert,
        "confidence": item_confidence(it),
        "description": description,
        "id": it["id"],
        "risk": it.get("severity_label") or "Informational",
        "solution": solution,
        "url": url  # ide tesszük: pl. https://fqdn:port/ vagy "host: 1.2.3.4, port: 22/tcp"
    }

def sha1_short(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()[:8]

def main():
    if len(sys.argv) < 2:
        print("Használat: python3 nessus_to_json.py <report.nessus>")
        sys.exit(1)
    src = sys.argv[1]
    if not os.path.isfile(src):
        print("Nem találom a fájlt:", src); sys.exit(2)

    try:
        root, raw_bytes = load_xml(src)
        items, hosts, host2counts = extract_report(root)
    except Exception as e:
        print(json.dumps({"ok": False, "error": f"Parse hiba: {e}"}))
        sys.exit(3)

    # Teljes export ID (összefoglalóhoz – megtartjuk)
    rec_id = sha1_short(raw_bytes)

    # NORMALIZÁLT ELEMEK (MIND az előírt mezőkkel)
    norm_items = [normalize_item(it, hosts) for it in items]

    # Kimeneti JSON: összefoglaló + normalizált találatok
    # (A blokklánc-feltöltőd a norm_items tömb elemeit tudja egyesével felhasználni.)
        # Kimeneti JSON: összefoglaló + normalizált találatok
    RISK_ORDER = {"Informational":0, "Low":1, "Medium":2, "High":3, "Critical":4}
    summary_risk = "Informational"
    if norm_items:
        summary_risk = max(norm_items, key=lambda x: RISK_ORDER.get(x["risk"], 0))["risk"]

    summary = {
        "alert": "Nessus Scan Findings Summary",
        "confidence": "High" if any(x["risk"] in ("Critical","High","Medium") for x in norm_items) else "Low",
        "description": f"Report: {os.path.basename(src)}. Hosts: {len(hosts)}. Findings: {len(norm_items)}.",
        "id": rec_id,
        "risk": summary_risk,
        "solution": "Review per-item remediation steps below.",
        "url": ""
    }

    export_dir = os.path.join(os.path.dirname(__file__), "exports")
    os.makedirs(export_dir, exist_ok=True)
    out_path = os.path.join(export_dir, "Nessus_scan_results.json")

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "items": norm_items}, f, ensure_ascii=False, indent=2)

    print("OK:", out_path)

if __name__ == "__main__":
    main()