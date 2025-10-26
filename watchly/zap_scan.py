import sys
import time
import os
import argparse
import threading
from datetime import datetime
import subprocess



try:
    from zapv2 import ZAPv2
except ImportError:
    print("Hiányzik a 'python-owasp-zap-v2.4' csomag. Telepítsd: pip install python-owasp-zap-v2.4")
    sys.exit(1)


def show_spinner(event, label="⏳ ZAP fut..."):
    spinner = ['|', '/', '-', '\\']
    i = 0
    while not event.is_set():
        sys.stdout.write(f"\r{label} {spinner[i % len(spinner)]}")
        sys.stdout.flush()
        i += 1
        time.sleep(0.25)
    sys.stdout.write("\rZAP szkennelés befejeződött.           \n")


def wait_for_status(get_status_fn, done_event, poll_interval=2.0, prefix="Haladás"):
    while True:
        try:
            status = int(get_status_fn())
        except Exception:
            status = -1
        if 0 <= status <= 100:
            sys.stdout.write(f"\r{prefix}: {status:3d}%   ")
            sys.stdout.flush()
            if status >= 100:
                break
        time.sleep(poll_interval)
    done_event.set()
    time.sleep(0.1)


def ensure_exports_dir(base_path):
    exports_dir = os.path.join(base_path, "exports")
    os.makedirs(exports_dir, exist_ok=True)
    return exports_dir


def main():
    parser = argparse.ArgumentParser(description="Automatizált OWASP ZAP webapp szkennelő")
    parser.add_argument("-u", "--url", required=True, help="Célsite kezdő URL (pl. http://testphp.vulnweb.com/)")
    parser.add_argument("--zap-url", default="http://127.0.0.1", help="ZAP host (alapértelmezés: http://127.0.0.1)")
    parser.add_argument("--zap-port", default=8090, type=int, help="ZAP API port (alapértelmezés: 8090)")
    parser.add_argument("--apikey", default="", help="ZAP API key (ha engedélyezve van)")
    parser.add_argument("--no-active", action="store_true", help="Csak spider + passzív scan, aktív ne fusson")
    parser.add_argument("--ajax", action="store_true", help="AJAX Spider is fusson (SPA-khoz hasznos)")
    parser.add_argument("--context", default=None, help="Opcionális ZAP context név")
    parser.add_argument("--risk-level", default=None, choices=["0","1","2","3"], help="Aktív scan risk level (0-3)")
    parser.add_argument("--scan-policy", default=None, help="Aktív scan policy neve (ha van definiálva)")
    args = parser.parse_args()

    target = args.url.rstrip("/")
    proxy_base = f"{args.zap_url}:{args.zap_port}"

    zap = ZAPv2(
        apikey=args.apikey,
        proxies={
            'http': proxy_base,
            'https': proxy_base,
        }
    )

    print(f"🔌 Kapcsolódás ZAP-hoz: {proxy_base}")
    try:
        version = zap.core.version
        print(f"✅ ZAP elérhető. Verzió: {version}")
    except Exception as e:
        print("❌ Nem érem el a ZAP API-t. Biztos fut a daemon? Példa indítás Dockerrel:")
        print("   docker run -u zap -p 8090:8090 -p 8091:8091 -i ghcr.io/zaproxy/zaproxy:stable "
              "zap.sh -daemon -port 8090 -host 0.0.0.0 "
              "-config api.addrs.addr.name=.* -config api.addrs.addr.regex=true")
        print(f"Hiba: {e}")
        sys.exit(2)

    # 1) Cél „felismertetése” a ZAP-pal
    print(f"🌐 Cél beállítása: {target}")
    try:
        zap.urlopen(target)
        time.sleep(1)
    except Exception:
        pass

    # 2) Spider
    print("🕷️ Spider indul...")
    spider_id = zap.spider.scan(url=target, contextname=args.context or "", apikey=args.apikey)
    spinner_done = threading.Event()
    spinner_thread = threading.Thread(target=show_spinner, args=(spinner_done, "⏳ Spider fut..."))
    spinner_thread.start()
    wait_for_status(lambda: zap.spider.status(spider_id), spinner_done, poll_interval=2.0, prefix="Spider")

    # AJAX Spider (opcionális)
    if args.ajax:
        print("\n⚡ AJAX Spider indul...")
        spinner_done = threading.Event()
        spinner_thread = threading.Thread(target=show_spinner, args=(spinner_done, "⏳ AJAX Spider fut..."))
        spinner_thread.start()
        zap.ajaxSpider.scan(target)
        while True:
            status = zap.ajaxSpider.status  # "stopped" vagy "running"
            if status == 'stopped':
                break
            time.sleep(2.0)
        spinner_done.set()
        spinner_thread.join()
        print("AJAX Spider kész.")

    # 3) Passzív szkennelés befejezésének megvárása
    print("\n🛡️ Várakozás a passzív szkennelésre...")
    spinner_done = threading.Event()
    spinner_thread = threading.Thread(target=show_spinner, args=(spinner_done, "⏳ Passzív szkennelés..."))
    spinner_thread.start()
    while True:
        try:
            remaining = int(zap.pscan.records_to_scan)
        except Exception:
            remaining = 0
        if remaining <= 0:
            break
        sys.stdout.write(f"\rHátralévő rekordok (pscan): {remaining}   ")
        sys.stdout.flush()
        time.sleep(2.0)
    spinner_done.set()
    spinner_thread.join()
    print("Passzív szken kész.")

    # 4) Aktív szken (ha nincs tiltva)
    if not args.no_active:
        print("\n🔥 Aktív szken indul...")
        scan_kwargs = {"url": target, "recurse": True}
        if args.scan_policy:
            scan_kwargs["scanpolicyname"] = args.scan_policy
        active_id = zap.ascan.scan(**scan_kwargs)
        spinner_done = threading.Event()
        spinner_thread = threading.Thread(target=show_spinner, args=(spinner_done, "⏳ Aktív szken..."))
        spinner_thread.start()
        wait_for_status(lambda: zap.ascan.status(active_id), spinner_done, poll_interval=2.0, prefix="Aktív szken")
    else:
        print("\n⏭️ Aktív szken kihagyva (--no-active)")

    # 5) Riasztások lekérése
    print("\n🔎 Riasztások lekérése...")
    alerts = []
    start = 0
    page_size = 500
    while True:
        chunk = zap.core.alerts(baseurl=target, start=start, count=page_size)
        if not chunk:
            break
        alerts.extend(chunk)
        start += page_size

    # 6) Riportok mentése
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_dir = os.path.dirname(os.path.abspath(__file__))
    exports = ensure_exports_dir(base_dir)

    html_report_path = os.path.join(exports, f"zap_report_{timestamp}.html")
    json_alerts_path = os.path.join(exports, f"zap_alerts_{timestamp}.json")
    txt_summary_path = os.path.join(exports, f"zap_summary_{timestamp}.txt")

    print(f"📝 HTML riport mentése: {html_report_path}")
    try:
        html = zap.core.htmlreport()
        with open(html_report_path, "w", encoding="utf-8") as f:
            f.write(html)
    except Exception as e:
        print(f"⚠️ HTML riport írása sikertelen: {e}")

    print(f"📝 JSON riasztások mentése: {json_alerts_path}")
    
    parsed_alerts = [alert for alert in alerts]
    print("példa:")
    print(len(parsed_alerts))





    try:
        import json
        with open(json_alerts_path, "w", encoding="utf-8") as f:
            json.dump(alerts, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"⚠️ JSON mentés sikertelen: {e}")

    # Rövid összefoglaló TXT
    risk_order = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0}
    alerts_sorted = sorted(alerts, key=lambda a: risk_order.get(a.get("risk", "Informational"), 0), reverse=True)

    total = len(alerts_sorted)
    by_risk = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for a in alerts_sorted:
        by_risk[a.get("risk", "Informational")] = by_risk.get(a.get("risk", "Informational"), 0) + 1

    try:
        with open(txt_summary_path, "w", encoding="utf-8") as f:
            f.write(f"Cél: {target}\n")
            f.write(f"Dátum: {timestamp}\n")
            f.write(f"Összes riasztás: {total} (High: {by_risk.get('High',0)}, "
                    f"Medium: {by_risk.get('Medium',0)}, Low: {by_risk.get('Low',0)}, "
                    f"Informational: {by_risk.get('Informational',0)})\n\n")
            for a in alerts_sorted:
                f.write(f"[{a.get('risk', 'Info')}] {a.get('alert', 'N/A')} - {a.get('url', '')}\n")
                if a.get('evidence'):
                    f.write(f"  Evidence: {a['evidence']}\n")
                if a.get('param'):
                    f.write(f"  Param: {a['param']}\n")
                if a.get('attack'):
                    f.write(f"  Attack: {a['attack']}\n")
                if a.get('cweid'):
                    f.write(f"  CWE: {a['cweid']}\n")
                if a.get('wascid'):
                    f.write(f"  WASC: {a['wascid']}\n")
                f.write("\n")
    except Exception as e:
        print(f"⚠️ Összefoglaló írása sikertelen: {e}")

    print("\n📁 Eredmények:")
    print(f" - {html_report_path}")
    print(f" - {json_alerts_path}")
    print(f" - {txt_summary_path}")
    print("\n✅ Kész.")



if __name__ == "__main__":
    main()


