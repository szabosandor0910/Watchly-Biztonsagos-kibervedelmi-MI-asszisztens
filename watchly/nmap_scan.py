import subprocess
import xml.etree.ElementTree as ET
import threading
import time
import sys
import argparse
import os

def show_spinner(event):
    spinner = ['|', '/', '-', '\\']
    idx = 0
    while not event.is_set():
        sys.stdout.write(f"\r⏳ Nmap fut... {spinner[idx % len(spinner)]}")
        sys.stdout.flush()
        idx += 1
        time.sleep(0.3)
    sys.stdout.write("\r✅ Nmap befejeződött.                         \n")

def run_nmap_scan(target):
    print(f"📡 Vizsgálat indul: {target}")
    print("⏱ Kérlek, várj... Ez akár több percig is eltarthat.")

    done_event = threading.Event()
    spinner_thread = threading.Thread(target=show_spinner, args=(done_event,))
    spinner_thread.start()

    try:
        result = subprocess.run(
            [
                "nmap", "-sV", "-sC", "-T4", "-Pn",
                "-oX", "-", target
            ],
            capture_output=True,
            text=True
        )
    except FileNotFoundError:
        done_event.set()
        spinner_thread.join()
        print("❌ Hiba: Az 'nmap' nem található. Telepítsd: brew install nmap")
        return []

    finally:
        done_event.set()
        spinner_thread.join()

    if result.returncode != 0:
        print("❌ Nmap hiba:", result.stderr.strip())
        return []

    findings = []
    try:
        root = ET.fromstring(result.stdout)
    except ET.ParseError:
        print("❌ XML feldolgozási hiba: üres vagy hibás Nmap kimenet.")
        return []

    for host in root.findall("host"):
        addr_elem = host.find("address")
        if addr_elem is None:
            continue

        addr = addr_elem.attrib.get("addr", "N/A")
        ports = host.find("ports")

        if ports is not None:
            for port in ports.findall("port"):
                state = port.find("state").attrib.get("state")
                if state == "open":
                    service = port.find("service")
                    service_name = service.attrib.get("name", "unknown")
                    product = service.attrib.get("product", "")
                    version = service.attrib.get("version", "")
                    extra = service.attrib.get("extrainfo", "")

                    findings.append({
                        "ip": addr,
                        "port": port.attrib["portid"],
                        "protocol": port.attrib["protocol"],
                        "service": service_name,
                        "product": product,
                        "version": version,
                        "extra": extra
                    })

    return findings

def write_results_to_file(results, filename):
    with open(filename, "w", encoding="utf-8") as f:
        f.write(f"🔍 Talált nyitott szolgáltatások száma: {len(results)}\n\n")
        for r in results:
            line = (
                f"➡️  {r['ip']}:{r['port']} ({r['protocol']}) → "
                f"{r['service']} | {r['product']} {r['version']} {r['extra']}\n"
            )
            f.write(line)

# 🧪 Főprogram
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Nmap alapú port- és szolgáltatásvizsgáló")
    parser.add_argument("target", help="IP-cím, hosztnév vagy tartomány pl.: 192.168.1.1, 192.168.1.0/24, scanme.nmap.org")
    args = parser.parse_args()

    results = run_nmap_scan(args.target)

    print(f"\n🔍 Talált nyitott szolgáltatások száma: {len(results)}\n")
    for r in results:
        print(
            f"➡️  {r['ip']}:{r['port']} ({r['protocol']}) → "
            f"{r['service']} | {r['product']} {r['version']} {r['extra']}"
        )

    # 📄 Eredmények mentése
    output_file = os.path.join(os.path.dirname(__file__), "scan_results.txt")
    write_results_to_file(results, output_file)
    print(f"\n📁 Eredmények mentve ide: {output_file}")


#Futtatás:
#python3 nmap_scan.py scanme.nmap.org
#python3 nmap_scan.py 192.168.1.1