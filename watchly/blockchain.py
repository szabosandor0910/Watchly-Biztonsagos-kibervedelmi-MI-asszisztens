# file: blockchain.py
import argparse
import json
import os
import sys
import subprocess
from pathlib import Path
from typing import Tuple, Dict, Any, List

try:
    import requests  # IPFS HTTP API-hoz
except ImportError:
    print(json.dumps({"ok": False, "error": "Missing 'requests' package. pip install requests"}))
    sys.exit(4)


# -----------------------------
# Segédek
# -----------------------------
def run(cmd: List[str], env: Dict[str, str]) -> Tuple[int, str, str]:
    """Futtat egy parancsot és visszaadja (rc, stdout, stderr)."""
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()


def find_testnet_dir(script_dir: Path) -> Path:
    """
    Próbáljuk kitalálni a fabric-samples/test-network helyét,
    ha nincs megadva --testnet-dir.
    """
    # 1) A korábbi projektstruktúrádhoz illeszkedő próbálkozás
    candidate1 = script_dir / "hyperledger-fabric-env/venv/bin/fabric-samples/test-network"
    if (candidate1 / "organizations").exists():
        return candidate1.resolve()

    # 2) Gyakori elhelyezés: <repo_root>/fabric-samples/test-network
    candidate2 = script_dir.parent / "fabric-samples" / "test-network"
    if (candidate2 / "organizations").exists():
        return candidate2.resolve()

    # 3) Felfelé sétálva keressük a 'fabric-samples/test-network'-et (max 4 szint)
    cur = script_dir
    for _ in range(4):
        cand = cur / "fabric-samples" / "test-network"
        if (cand / "organizations").exists():
            return cand.resolve()
        cur = cur.parent

    return script_dir  # fallback (később ellenőrizzük az organizations mappát)


# -----------------------------
# 2) Fabric környezet
# -----------------------------
def build_env(test_network_dir: Path, channel: str, cc_name: str) -> Dict[str, str]:
    env = os.environ.copy()

    # PATH-ba a bin
    bins = test_network_dir.parent / "bin"
    env["PATH"] = f"{bins}:{env.get('PATH','')}"

    # Alapok
    env["FABRIC_CFG_PATH"] = str(test_network_dir.parent / "config")
    env["CHANNEL_NAME"] = channel
    env["CC_NAME"] = cc_name

    # TLS CA-k
    env["ORDERER_CA"] = str(
        test_network_dir / "organizations" / "ordererOrganizations" / "example.com" / "tlsca" / "tlsca.example.com-cert.pem"
    )
    env["PEER0_ORG1_CA"] = str(
        test_network_dir / "organizations" / "peerOrganizations" / "org1.example.com" / "tlsca" / "tlsca.org1.example.com-cert.pem"
    )
    env["PEER0_ORG2_CA"] = str(
        test_network_dir / "organizations" / "peerOrganizations" / "org2.example.com" / "tlsca" / "tlsca.org2.example.com-cert.pem"
    )

    # Peer környezet (Org1 admin)
    env["CORE_PEER_TLS_ENABLED"] = "true"
    env["CORE_PEER_LOCALMSPID"] = "Org1MSP"
    env["CORE_PEER_ADDRESS"] = "localhost:7051"
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = env["PEER0_ORG1_CA"]
    env["CORE_PEER_MSPCONFIGPATH"] = str(
        test_network_dir
        / "organizations"
        / "peerOrganizations"
        / "org1.example.com"
        / "users"
        / "Admin@org1.example.com"
        / "msp"
    )

    return env


# -----------------------------
# 3) IPFS feltöltés
# -----------------------------
def ipfs_add_json(obj: Dict[str, Any], ipfs_api_base: str) -> str:
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    url = f"{ipfs_api_base.rstrip('/')}/api/v0/add"
    files = {"file": ("alert.json", payload, "application/json")}
    params = {"pin": "true"}

    print("IPFS feltöltés…", file=sys.stderr)
    r = requests.post(url, files=files, params=params, timeout=30)
    if not r.ok:
        raise RuntimeError(f"IPFS add failed: HTTP {r.status_code} {r.text}")
    try:
        data = r.json()
    except Exception as e:
        raise RuntimeError(f"IPFS add parse error: {e}\nRaw: {r.text[:500]}")

    cid = data.get("Hash")
    if not cid:
        raise RuntimeError(f"IPFS add response missing 'Hash': {data}")
    print(f"CID: {cid}", file=sys.stderr)
    return cid


# -----------------------------
# 4) Ledger műveletek
# -----------------------------
def fabric_put_record(env: Dict[str, str], alert_id: str, record: Dict[str, Any]) -> Tuple[int, str, str]:
    value_json = json.dumps(record, ensure_ascii=False)
    args = [
        "peer", "chaincode", "invoke",
        "-o", "localhost:7050", "--ordererTLSHostnameOverride", "orderer.example.com",
        "--tls", "--cafile", env["ORDERER_CA"],
        "-C", env["CHANNEL_NAME"], "-n", env["CC_NAME"],
        "--peerAddresses", "localhost:7051", "--tlsRootCertFiles", env["PEER0_ORG1_CA"],
        "--peerAddresses", "localhost:9051", "--tlsRootCertFiles", env["PEER0_ORG2_CA"],
        "-c", json.dumps({"Args": ["Put", alert_id, value_json]})
    ]
    print("Invoke (Put)…", file=sys.stderr)
    return run(args, env)


def fabric_get_record(env: Dict[str, str], alert_id: str) -> Tuple[int, str, str]:
    args = [
        "peer", "chaincode", "query",
        "-C", env["CHANNEL_NAME"], "-n", env["CC_NAME"],
        "-c", json.dumps({"Args": ["Get", alert_id]})
    ]
    print("Query (Get)…", file=sys.stderr)
    return run(args, env)


# -----------------------------
# 5) Bemenet olvasás
# -----------------------------
def read_alert_from_stdin() -> Any:
    try:
        raw = sys.stdin.read()
        return json.loads(raw)
    except Exception as e:
        raise RuntimeError(f"STDIN JSON parse hiba: {e}")


def read_alert_from_file(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
        return json.loads(raw)
    except Exception as e:
        raise RuntimeError(f"File JSON parse hiba ({path}): {e}")


def ensure_id_is_string(alert: Dict[str, Any]) -> str:
    if "id" not in alert:
        raise RuntimeError("Hiányzik az 'id' mező a bemenetből.")
    return str(alert["id"])


# -----------------------------
# 6) Fő folyamat
# -----------------------------
def process_one_alert(
    alert: Dict[str, Any],
    testnet_dir: Path,
    ipfs_api: str,
    channel: str,
    cc_name: str,
    skip_query: bool
) -> Dict[str, Any]:
    alert_id = ensure_id_is_string(alert)

    # IPFS
    cid = ipfs_add_json(alert, ipfs_api)

    # Ledger record
    record = {
        "id": alert_id,
        "cid": cid,
        "data": alert
    }

    # Fabric env
    env = build_env(testnet_dir, channel, cc_name)

    # Invoke
    rc_i, out_i, err_i = fabric_put_record(env, alert_id, record)

    # Ha már létezik (500), továbbmehetünk a query-re (idempotens viselkedés)
    invoke_ok = (rc_i == 0)
    if not invoke_ok and ("already exists" in (out_i + err_i).lower()):
        print(f"ℹ️ '{alert_id}' már létezik a ledgeren – folytatom a lekérdezéssel.", file=sys.stderr)

    # Query (opcionális, retry-vel)
    query_rc = query_out = query_err = ""
    if not skip_query:
        max_tries = 6  # ~ 0.5 + 1 + 2 + 2 + 2 + 2 = ~9.5s max
        delay = 0.5
        last = (1, "", "Query not attempted")
        for i in range(max_tries):
            rc_q, out_q, err_q = fabric_get_record(env, alert_id)
            if rc_q == 0 and out_q:
                query_rc, query_out, query_err = rc_q, out_q, err_q
                break
            last = (rc_q, out_q, err_q)
            try:
                import time
                time.sleep(delay)
            except Exception:
                pass
            # növeljük picit a várakozást
            if delay < 2.0:
                delay = min(2.0, delay * 2)
        else:
            # ha nem sikerült, térjünk vissza az utolsó hibával
            query_rc, query_out, query_err = last

    return {
        "ok": invoke_ok or ("already exists" in (out_i + err_i).lower()),
        "id": alert_id,
        "cid": cid,
        "invoke": {"rc": rc_i, "out": out_i, "err": err_i},
        "query": {"rc": query_rc, "out": query_out, "err": query_err}
    }


def main():
    parser = argparse.ArgumentParser(description="Alert JSON -> IPFS + Fabric ledger (alerts chaincode)")
    parser.add_argument("--stdin", action="store_true", help="Bemenet STDIN-ről (egy alert objektum vagy lista).")
    parser.add_argument("--json-file", type=str, help="Bemenet fájlból (egy alert objektum vagy lista).")
    parser.add_argument("--testnet-dir", type=str, help="fabric-samples/test-network abszolút útvonala.")
    parser.add_argument("--ipfs-api", type=str, default="http://127.0.0.1:5001", help="IPFS HTTP API base URL.")
    parser.add_argument("--channel", type=str, default="mychannel", help="Fabric csatorna neve.")
    parser.add_argument("--cc", type=str, default="alerts", help="Chaincode neve (K/V).")
    parser.add_argument("--skip-query", action="store_true", help="Put után ne kérdezzen vissza.")
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent

    # Test-network helye
    testnet_dir = None
    if args.testnet_dir:
        testnet_dir = Path(args.testnet_dir).expanduser().resolve()
    else:
        testnet_dir = find_testnet_dir(script_dir)

    if not (testnet_dir / "organizations").exists():
        print(json.dumps({
            "ok": False,
            "error": f"Nem találom az 'organizations' mappát itt: {str(testnet_dir)}. Add meg --testnet-dir kapcsolóval."
        }))
        sys.exit(4)

    # Bemenet olvasás
    try:
        if args.stdin:
            data = read_alert_from_stdin()
        elif args.json_file:
            data = read_alert_from_file(Path(args.json_file))
        else:
            print(json.dumps({"ok": False, "error": "Adj meg --stdin vagy --json-file kapcsolót!"}))
            sys.exit(4)
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        sys.exit(4)

    # Egy elem vagy lista?
    try:
        if isinstance(data, list):
            results = []
            for item in data:
                if not isinstance(item, dict):
                    raise RuntimeError("A bemeneti lista elemeinek objektumnak kell lenniük.")
                res = process_one_alert(item, testnet_dir, args.ipfs_api, args.channel, args.cc, args.skip_query)
                results.append(res)
            print(json.dumps(results, ensure_ascii=False))
            # ha bármelyik sikertelen volt, nem 0-val térünk vissza
            sys.exit(0 if all(r.get("ok") for r in results) else 3)
        elif isinstance(data, dict):
            res = process_one_alert(data, testnet_dir, args.ipfs_api, args.channel, args.cc, args.skip_query)
            print(json.dumps(res, ensure_ascii=False))
            sys.exit(0 if res.get("ok") else 3)
        else:
            raise RuntimeError("A bemenet sem objektum, sem lista (JSON).")
    except RuntimeError as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        sys.exit(3)
    except Exception as e:
        print(json.dumps({"ok": False, "error": f"Ismeretlen hiba: {e}"}))
        sys.exit(3)


if __name__ == "__main__":
    main()