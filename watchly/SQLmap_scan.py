import subprocess, threading, time, sys, argparse, os
from datetime import datetime

def show_spinner(event):
    spinner = ['|', '/', '-', '\\']
    i = 0
    while not event.is_set():
        sys.stdout.write(f"\r⏳ SQLMap fut... {spinner[i % len(spinner)]}")
        sys.stdout.flush()
        i += 1
        time.sleep(0.3)
    sys.stdout.write("\rSQLMap befejeződött.                   \n")

def run_sqlmap(args_list):
    done = threading.Event()
    t = threading.Thread(target=show_spinner, args=(done,))
    t.start()
    try:
        result = subprocess.run(args_list, capture_output=True, text=True)
    finally:
        done.set()
        t.join()
    return result

def main():
    parser = argparse.ArgumentParser(description="Automatizált SQLMap teszt")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-u", "--url", help="Tesztelendő URL (pl. http://test.com/vuln?id=1)")
    group.add_argument("-r", "--req", help="HTTP kérés fájl (.req formátum)")
    parser.add_argument("--batch", action="store_true", help="Nem-interaktív módban fusson")
    parser.add_argument("--dump", action="store_true", help="Adatbázis tartalom dumpja")
    args = parser.parse_args()

    cmd = ["sqlmap"]
    if args.url:
        cmd += ["-u", args.url]
    else:
        cmd += ["-r", args.req]

    cmd += ["--batch", "--dbs", "-v", "2"]
    if args.dump:
        cmd += ["--tables", "--columns", "--dump"]

    print("🔍 Start:", " ".join(cmd))
    result = run_sqlmap(cmd)

    if result.returncode != 0:
        print("Hiba:", result.stderr.strip())
        return

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"sqlmap_results_{timestamp}.txt"
    path = os.path.join(os.path.dirname(__file__)+"/exports", fname)
    print(path)
    #path = "/Users/szabosandor/Desktop/TDK_dolgozat/TDK_golgozat_2025/program/exports"
    with open(path, "w", encoding="utf-8") as f:
        f.write(result.stdout)

    print(f"\n📁 Eredmények mentve ide: {path}")

if __name__ == "__main__":
    main()