from flask import Flask, request, jsonify, make_response
from flask_cors import CORS, cross_origin
import subprocess
from pathlib import Path
import shlex
import json
import sys
import os
from threading import Lock
import requests
from flask import make_response
import re


BASE_DIR = Path(__file__).resolve().parent
IDS_DIR = BASE_DIR / "runtime"
IDS_FILE = IDS_DIR / "alert_ids.txt"
_IDS_LOCK = Lock()

_IDS_LOCK = Lock()

def _append_id_to_file(alert_id: str, url: str | None = None):
    """Szálbiztos, append-only mentés egy sorba.
    Ha van url, akkor <id>;<url> formátumban írjuk.
    """
    if not alert_id:
        return
    IDS_DIR.mkdir(parents=True, exist_ok=True)
    line = str(alert_id).strip()
    if url:
        u = str(url).strip().replace("\n", " ").replace("\r", "")
        line = f"{line};{u}"
    with _IDS_LOCK:
        with open(IDS_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")

app = Flask(__name__)
CORS(
    app,
    resources={r"/*": {"origins": "*"}},
    supports_credentials=False
)

# 0. Segéd: preflight válasz
def _ok_preflight():
    resp = make_response("", 204)
    origin = request.headers.get("Origin", "*")
    req_hdrs = request.headers.get("Access-Control-Request-Headers", "Content-Type, Authorization")

    resp.headers["Access-Control-Allow-Origin"] = origin if origin else "*"
    resp.headers["Vary"] = "Origin"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = req_hdrs
    resp.headers["Access-Control-Max-Age"] = "600"

    # Private Network Access (Chrome)
    if request.headers.get("Access-Control-Request-Private-Network", "").lower() == "true":
        resp.headers["Access-Control-Allow-Private-Network"] = "true"
    else:
        # a tényleges válaszokra is rátehetjük — nem árt
        resp.headers.setdefault("Access-Control-Allow-Private-Network", "true")

    return resp












# egyszerű CID-v0/v1 felismerés (bővíthető)
_CIDV0_RE = re.compile(r"^Qm[1-9A-HJ-NP-Za-km-z]{44}$")
_CIDV1_RE = re.compile(r"^(b[A-Za-z0-9]+|z[Base58Multi])?.*$")  # egyszerűsített; elsősorban Qm... támogatva

def _looks_like_cid(s: str) -> bool:
    if not s or not isinstance(s, str):
        return False
    s = s.strip()
    if _CIDV0_RE.match(s):
        return True
    # egyszerű további próbálkozás: base58/base32-szerű token
    if len(s) >= 4 and len(s) <= 128 and all(c.isalnum() or c in "-_" for c in s):
        # ez túlengedő lehet, de itt csak második lépcső
        return True
    return False

def _extract_payload_and_cid(obj: dict | None, raw_text: str | None = None) -> tuple[dict | None, str | None]:
    """
    Visszaad (payload_dict, cid) párost.
    Kezeli:
      - top-level obj cid mezőit (cid/ipfs_cid/ipfsCid)
      - obj.data / obj.value / obj.Record / obj.record
      - ha obj None de raw_text egy idézőjeles stringként szerepel (pl. "\"Qm...\""), vagy sima "Qm..." akkor azt is felismeri
      - ha lánc JSON stringet tárol (pl. '"{"cid":"Qm...","id":"717"}"') akkor kettős unquote-oljuk és parse-oljuk
    """
    # 1) objektumból próbáljuk meg
    try:
        if isinstance(obj, dict):
            candidates = [obj, obj.get("data"), obj.get("value"), obj.get("Record"), obj.get("record")]
            for cand in candidates:
                if isinstance(cand, dict):
                    for key in ("cid", "ipfs_cid", "ipfsCid"):
                        if key in cand and cand[key]:
                            return cand, str(cand[key])
            # ha top-level string mező van (pl. obj == {"": "Qm..."}), nézzük meg az összes string mezőt
            for k, v in obj.items():
                if isinstance(v, str) and _looks_like_cid(v):
                    return obj, v
    except Exception:
        pass

    # 2) raw_text feldolgozása: ha a stdout maga CID vagy idézőjeles CID, vagy JSON-string
    if raw_text:
        txt = raw_text.strip()
        # ha idézőjeles JSON string (pl. "\"{\\\"cid\\\":\\\"Qm...\\\"}\"" vagy '"Qm..."')
        # próbáljuk unquote-olni és parse-olni
        try:
            # ha txt egy JSON stringként van, json.loads visszaadja a belső stringet
            inner = json.loads(txt)
            if isinstance(inner, str):
                inner_str = inner.strip()
                # inner lehet maga JSON ({"cid":"Qm..."}), próbáljuk parse-olni
                try:
                    j = json.loads(inner_str)
                    if isinstance(j, dict):
                        cand, cid = _extract_payload_and_cid(j, None)
                        if cid:
                            return cand, cid
                except Exception:
                    # nem JSON, lehet CID
                    if _looks_like_cid(inner_str):
                        return None, inner_str
            elif isinstance(inner, dict):
                cand, cid = _extract_payload_and_cid(inner, None)
                if cid:
                    return cand, cid
        except Exception:
            # nem JSON-string, folytatjuk
            pass

        # ha txt maga egy rövid CID-szerű token
        if _looks_like_cid(txt):
            return None, txt

        # megpróbáljuk kinyerni a CID-et egy JSON töredékből (pl. ... "cid":"Qm..." ...)
        m = re.search(r'"?(?:cid|ipfs_cid|ipfsCid)"?\s*[:=]\s*"?([A-Za-z0-9_\-\.]+)"?', txt)
        if m:
            candidate = m.group(1)
            if _looks_like_cid(candidate):
                return None, candidate

    return None, None
# ------------------- SQLMAP (okosított) -------------------
@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route('/run-sqlmap', methods=['POST', 'OPTIONS'])
def run_sqlmap():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    body = request.get_json(silent=True) or {}
    # Visszafelé kompatibilis kulcsnév: 'network' == url
    url = (body.get('url') or body.get('network') or "").strip()
    if not url:
        return jsonify({'ok': False, 'error': "Hiányzó 'url' (vagy 'network') paraméter."}), 400

    # Opcionális paraméterek
    method      = (body.get('method') or "").upper().strip()       # "GET" | "POST"
    data        = body.get('data')                                  # pl. "a=1&b=2"
    cookie      = body.get('cookie')                                # pl. "session=abc; csrftoken=xyz"
    headers     = body.get('headers')                                # dict vagy list("K: V", ...)
    crawl       = body.get('crawl')                                  # int, pl. 2
    forms       = body.get('forms')                                  # bool
    level       = body.get('level')                                  # 1..5
    risk        = body.get('risk')                                   # 1..3
    technique   = body.get('technique')                              # pl. "BEUSTQ"
    threads     = body.get('threads')                                # int
    timeout     = body.get('timeout')                                # sec
    param_spec  = body.get('param')                                  # pl. "id,user"
    ua          = body.get('user_agent')                             # explicit UA
    batch       = body.get('batch', True)                            # default: True
    smart       = body.get('smart', True)                            # default: True

    # Parancs alap
    cmd = ['sqlmap', '-u', url]

    # Random agent / batch
    if ua:
        cmd += ['--user-agent', str(ua)]
    else:
        cmd += ['--random-agent']
    if batch:
        cmd += ['--batch']

    # Ha POST-ot akarunk
    if method == 'POST' or (data and method == ''):
        if isinstance(data, dict):
            from urllib.parse import urlencode
            data = urlencode(data)
        if data:
            cmd += ['--data', str(data)]

    # Cookie / Headers
    if cookie:
        cmd += ['--cookie', str(cookie)]

    if headers:
        if isinstance(headers, dict):
            for k, v in headers.items():
                cmd += ['--headers', f"{k}: {v}"]
        elif isinstance(headers, (list, tuple)):
            for line in headers:
                line = str(line).strip()
                if line:
                    cmd += ['--headers', line]

    # Műszaki finomhangolás
    if isinstance(crawl, int):
        cmd += ['--crawl', str(max(0, crawl))]
    if forms is True:
        cmd += ['--forms']
    if level:
        cmd += ['--level', str(level)]
    if risk:
        cmd += ['--risk', str(risk)]
    if technique:
        cmd += ['--technique', str(technique)]
    if threads:
        cmd += ['--threads', str(threads)]
    if timeout:
        cmd += ['--timeout', str(timeout)]

    if smart:
        cmd += ['--smart']

    # Ha sem GET param, sem --data nincs megadva, adjunk „észszerű” alapokat
    from urllib.parse import urlparse
    parsed = urlparse(url)
    has_query = bool(parsed.query)
    has_data  = bool(data)
    if not has_query and not has_data:
        if crawl is None:
            cmd += ['--crawl', '2']
        if forms is None:
            cmd += ['--forms']

    if param_spec:
        cmd += ['-p', str(param_spec)]

    try:
        # Futtatás
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        out_stripped = out.strip()

        # Próbáljuk meg kinyerni az egyszerűsített (blokklánc-szerű) rekordot is
        parsed_item = None
        try:
            # parse_sqlmap_to_blockchain fent van a fájlban; ha parse hiba, csak None lesz
            parsed_item = parse_sqlmap_to_blockchain(out_stripped)
        except Exception as _parse_exc:
            parsed_item = None

        # Válasz: megtartjuk az eredeti 'output'-ot, és hozzáadjuk az összes (raw) kimenetet 'full' mezőben,
        # illetve ha van, a 'parsed' egyszerűsített objektumot
        response = {
            'ok': True,
            'rc': proc.returncode,
            'cmd': cmd,
            'output': out_stripped,
            # új mezők:
            'parsed': parsed_item,   # egyszerűsített JSON (ha sikerült)
            'full': out              # teljes, nyers sqlmap kimenet (az "utolsó mező")
        }

        return jsonify(response), 200
    except FileNotFoundError:
        return jsonify({
            'ok': False,
            'error': "Az 'sqlmap' bináris nem található. Telepítsd: pipx install sqlmap vagy apt/brew csomagból; "
                     "vagy állítsd vissza a régi parancsot (python3 SQLmap_scan.py)."
        }), 500
    except Exception as e:
        return jsonify({'ok': False, 'error': f'Futtatási hiba: {e}'}), 500

# ------------------- ZAP (OWASP ZAP) -------------------
@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route('/run-zap', methods=['POST', 'OPTIONS'])
def run_zap():
    """
    Body minta:
    {
      "url": "http://testphp.vulnweb.com/",
      "options": {
        "apikey": "mysecret",
        "no_active": true,
        "ajax_spider": false,
        "zap_url": "http://127.0.0.1",
        "zap_port": 8090
      }
    }
    """
    if request.method == 'OPTIONS':
        return _ok_preflight()

    data = request.get_json(silent=True) or {}
    target_url = (data.get('url') or "").strip()
    options = data.get('options') or {}

    if not target_url:
        return jsonify({'error': "Hiányzó 'url' paraméter."}), 400

    # Opcionális paraméterek alapértékekkel
    apikey    = (options.get('apikey') or "").strip()
    no_active = bool(options.get('no_active', False))
    ajax_spider = bool(options.get('ajax_spider', False))
    zap_url  = (options.get('zap_url') or "http://127.0.0.1").strip()
    zap_port = options.get('zap_port', 8090)

    # Parancs összeállítása a zap_scan.py-hez
    # python zap_scan.py -u "<url>" --apikey ... --zap-url ... --zap-port ... [--no-active] [--ajax]
    cmd = ['python3', 'zap_scan.py', '-u', target_url, '--zap-url', zap_url, '--zap-port', str(zap_port)]
    if apikey:
        cmd += ['--apikey', apikey]
    if no_active:
        cmd += ['--no-active']
    if ajax_spider:
        cmd += ['--ajax']

    try:
        # Lefuttatjuk és visszaadjuk a kimenetet (stdout vagy stderr)
        result = subprocess.run(cmd, capture_output=True, text=True)
        output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        # 200-at adunk vissza akkor is, ha a folyamat nem 0-val tér vissza, hogy a UI-n megjelenhessen a kimenet
        return jsonify({'output': output.strip()}), 200
    except Exception as e:
        return jsonify({'error': f"ZAP futtatási hiba: {str(e)}"}), 500



# ------------------- AI PROCESSORS (ChatGPT) -------------------
AI_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")  # tetszés szerint: 'gpt-4o-mini', 'gpt-4.1-mini', stb.
AI_API_URL = os.environ.get("OPENAI_API_URL", "https://api.openai.com/v1/chat/completions")  # klasszikus Chat Completions
AI_TIMEOUT = float(os.environ.get("OPENAI_TIMEOUT", "30"))  # mp

def _build_messages(mode: str, record: dict) -> list:
    """
    Összeállítja a ChatGPT beszélgetést. Magyar nyelvű, célzott promptok.
    """
    # Közös rendszerprompt – magyar, biztonsági fókusz
    system_prompt = (
        "Te egy alkalmazásbiztonsági asszisztens vagy. "
        "Válaszaid legyenek tömörek, pontosak és magyar nyelvűek. "
        "Ha kevés az adat, jelezd a feltételezéseket. "
        "A kódpéldák legyenek rövidek és lényegre törőek."
    )

    # Feladatspecifikus utasítások
    if mode == "summary":
        user_task = (
            "Feladat: készíts rövid (4–6 mondatos) összefoglalót nem-technikusi közönségnek. "
            "Térj ki a probléma lényegére, üzleti hatásra, érintett komponensekre és tipikus támadási mintára."
        )
    elif mode == "classification":
        user_task = (
            "Feladat: készíts kockázat-besorolást. "
            "Adj választ szigorúan JSON-ként a következő kulcsokkal: "
            '{"severity":"Low|Medium|High|Critical","cvss_guess":"pl. 7.5",'
            '"stride_guess":"pl. Tampering, Information Disclosure","priority":"P1|P2|P3|P4",'
            '"reasoning":"rövid indoklás"} '
            "Ne adj hozzá extra szöveget a JSON elé vagy mögé."
        )
    else:  # fixes
        user_task = (
            "Feladat: adj javítási javaslatokat. "
            "Sorold fel a konkrét lépéseket (bullet pontok), és ha hasznos, egy rövid kódrészletet is adj. "
            "Prioritás szerint rendezd (magas → alacsony)."
        )

    # A bejövő rekordot is átadjuk a modellnek, hogy minden adat látszódjon
    user_payload = {
        "instruction": user_task,
        "record": record or {}
    }

    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)}
    ]


def _call_chatgpt(mode: str, record: dict) -> tuple[int, dict]:
    """
    Meghívja a Chat Completions API-t. Vissza: (http_status, json_response)
    Siker esetén json_response: {"ok": True, "output": "..."}.
    """
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return 500, {"ok": False, "error": "Hiányzik az OPENAI_API_KEY környezeti változó."}

    messages = _build_messages(mode, record)

    try:
        resp = requests.post(
            AI_API_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": AI_MODEL,
                "messages": messages,
                "temperature": 0.3,
                "max_tokens": 600,
            },
            timeout=AI_TIMEOUT,
        )
    except requests.RequestException as e:
        return 500, {"ok": False, "error": f"Hálózati hiba a ChatGPT hívásnál: {e}"}

    text = ""
    try:
        data = resp.json()
        # OpenAI chat completions formátum
        text = (data.get("choices", [{}])[0].get("message", {}) or {}).get("content", "") or ""
        if not text and "error" in data:
            # OpenAI hiba formátum
            return resp.status_code, {"ok": False, "error": data["error"].get("message", "Ismeretlen OpenAI hiba")}
    except Exception:
        # Nem JSON válasz
        text = resp.text or ""

    if not resp.ok:
        return resp.status_code, {"ok": False, "error": text or f"OpenAI HTTP {resp.status_code}"}

    # Ha classification mód és JSON-t várunk, ne tördeljük át – a frontend tud JSON-t is kirakni
    return 200, {"ok": True, "output": text.strip() or "(üres válasz)"}


# --- Közös handler a 3 végponthoz ---
def _ai_handler(mode: str):
    if request.method == 'OPTIONS':
        return _ok_preflight()

    data = request.get_json(silent=True) or {}
    record = data.get("record")
    if not isinstance(record, dict):
        return jsonify({"ok": False, "error": "Hiányzó vagy hibás 'record' objektum a body-ban."}), 400

    status, payload = _call_chatgpt(mode, record)
    return jsonify(payload), status


@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route("/ai/summary", methods=["POST", "OPTIONS"])
def ai_summary():
    return _ai_handler("summary")


@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route("/ai/classify", methods=["POST", "OPTIONS"])
def ai_classify():
    return _ai_handler("classification")


@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route("/ai/fixes", methods=["POST", "OPTIONS"])
def ai_fixes():
    return _ai_handler("fixes")





# ------------------- AI PROCESSORS (Gemini) — predictable init -------------------
import os
import json
import requests
from flask import jsonify, request
from flask_cors import cross_origin

GEMINI_TIMEOUT = float(os.environ.get("GEMINI_TIMEOUT", "30"))

# Alapértelmezésként jó, mert a te fiókodban is szerepel
GEMINI_FORCE_MODEL = "gemini-2.5-flash"
GEMINI_FORCE_API_VERSION = "v1"  # REST API verzió a generativelanguage.googleapis.com-hoz

# Választható stratégia: 'force' | 'env' | 'auto'
# - force: a lenti beégetett modellt használja
# - env  : GEMINI_MODEL / GEMINI_API_VERSION környezeti változókból olvas
# - auto : /models listából preferált modellt keres
GEMINI_CONFIG_STRATEGY = (os.environ.get("GEMINI_CONFIG_STRATEGY", "force") or "force").strip().lower()

def _normalize_model_name(name: str) -> str:
    if not name:
        return name
    if name.startswith("models/"):
        name = name.split("/", 1)[1]
    return name.strip()

def _api_url(ver: str, model: str) -> str:
    return f"https://generativelanguage.googleapis.com/{ver}/models/{model}:generateContent"

def _gemini_list_models(api_key: str, api_version: str) -> tuple[int, dict]:
    url = f"https://generativelanguage.googleapis.com/{api_version}/models"
    try:
        r = requests.get(url, params={"key": api_key}, timeout=15)
        try:
            data = r.json()
        except Exception:
            data = {"raw": r.text}
        return r.status_code, data
    except requests.RequestException as e:
        return 0, {"error": f"ListModels hálózati hiba ({api_version}): {e}"}

def _auto_pick_model() -> tuple[str, str, str] | None:
    """
    A /models listából választ egy jó text generáló modellt.
    Preferencia (gyors → erős): 2.5-flash, 2.5-pro, 2.0-flash, 2.0-flash-lite.
    """
    api_key = (os.environ.get("GEMINI_API_KEY", "") or "").strip()
    if not api_key:
        return None

    preferred_order = [
        "gemini-2.5-flash",
        "gemini-2.5-pro",
        "gemini-2.0-flash",
        "gemini-2.0-flash-001",
        "gemini-2.0-flash-lite",
        "gemini-2.0-flash-lite-001",
        "gemini-2.5-flash-lite",
    ]

    ver = "v1"
    code, data = _gemini_list_models(api_key, ver)
    models = (data or {}).get("models") or []
    available = {_normalize_model_name(m.get("name") or ""): set(m.get("supportedGenerationMethods") or []) for m in models}

    for cand in preferred_order:
        methods = available.get(cand)
        if methods and ("generateContent" in methods or "generateText" in methods):
            return cand, ver, _api_url(ver, cand)

    # Ha nincs preferált, vegyük az első generateContent-képes modellt
    for short, methods in available.items():
        if "generateContent" in methods or "generateText" in methods:
            return short, ver, _api_url(ver, short)

    return None

def _init_gemini():
    """
    Vissza: (model, api_version, api_url, source) where source ∈ {force, env, auto, fallback}
    """
    # 1) FORCE
    if GEMINI_CONFIG_STRATEGY == "force":
        model = _normalize_model_name(GEMINI_FORCE_MODEL)
        ver = GEMINI_FORCE_API_VERSION
        return model, ver, _api_url(ver, model), "force"

    # 2) ENV
    if GEMINI_CONFIG_STRATEGY == "env":
        env_model = _normalize_model_name((os.environ.get("GEMINI_MODEL", "") or "").strip())
        env_ver = (os.environ.get("GEMINI_API_VERSION", "") or "v1").strip()
        if env_model:
            return env_model, env_ver, _api_url(env_ver, env_model), "env"
        # ha nincs ENV modell, essünk vissza a force-ra
        model = _normalize_model_name(GEMINI_FORCE_MODEL)
        ver = GEMINI_FORCE_API_VERSION
        return model, ver, _api_url(ver, model), "env-fallback"

    # 3) AUTO
    auto = _auto_pick_model()
    if auto:
        m, v, u = auto
        return m, v, u, "auto"

    # Fallback
    model = _normalize_model_name(GEMINI_FORCE_MODEL)
    ver = GEMINI_FORCE_API_VERSION
    return model, ver, _api_url(ver, model), "fallback"

# Init és globálisok
GEMINI_MODEL, GEMINI_API_VERSION, GEMINI_API_URL, GEMINI_SOURCE = _init_gemini()

@app.route("/ai/gemini/ping", methods=["GET", "OPTIONS"])
@cross_origin(origins="*", methods=["GET", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
def ai_gemini_ping():
    if request.method == 'OPTIONS':
        return _ok_preflight()
    return jsonify({
        "ok": True,
        "model": GEMINI_MODEL,
        "api_version": GEMINI_API_VERSION,
        "url": GEMINI_API_URL,
        "source": GEMINI_SOURCE,
        "env": {
            "GEMINI_MODEL": os.environ.get("GEMINI_MODEL"),
            "GEMINI_API_VERSION": os.environ.get("GEMINI_API_VERSION"),
            "GEMINI_API_URL": os.environ.get("GEMINI_API_URL"),
            "GEMINI_CONFIG_STRATEGY": os.environ.get("GEMINI_CONFIG_STRATEGY"),
        }
    }), 200

# --- Gemini prompt + hívás (v1-kompatibilis, stabil) ---

def _build_gemini_prompt(mode: str, record: dict) -> str:
    """Egyetlen user-üzenetbe tesszük a 'system' stílusú instrukciót + feladatot + rekordot."""
    system = (
        "Te egy alkalmazásbiztonsági asszisztens vagy. "
        "Válaszaid legyenek tömörek, pontosak és magyar nyelvűek. "
        "Ha kevés az adat, jelezd a feltételezéseket. "
        "A kódpéldák legyenek rövidek és lényegre törőek."
    )
    if mode == "summary":
        task = ("Feladat: készíts rövid (4–6 mondatos) összefoglalót technikusi közönségnek. "
                "Térj ki a probléma lényegére, üzleti hatásra, érintett komponensekre és tipikus támadási mintára.")
    elif mode == "classification":
        task = ('Feladat: készíts kockázat-besorolást. '
                'Adj választ SZIGORÚAN JSON-ként a következő kulcsokkal: '
                '{"severity":"Low|Medium|High|Critical","cvss_guess":"pl. 7.5",'
                '"stride_guess":"pl. Tampering, Information Disclosure","priority":"P1|P2|P3|P4",'
                '"reasoning":"rövid indoklás"} '
                'Ne adj semmilyen extra szöveget a JSON elé vagy mögé.')
    else:
        task = ("Feladat: adj javítási javaslatokat. "
                "Sorold fel a konkrét lépéseket (bullet pontok), és ha hasznos, adj rövid kódrészletet. "
                "Prioritás szerint rendezd (magas → alacsony).")

    return f"{system}\n\n{task}\n\nREKORD:\n{json.dumps(record or {}, ensure_ascii=False, indent=2)}"


def _call_gemini(mode: str, record: dict) -> tuple[int, dict]:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return 500, {"ok": False, "error": "Hiányzik a GEMINI_API_KEY környezeti változó."}

    def _make_body(user_text: str, max_out: int):
        gen_cfg = {
            "temperature": 0.3,
            "maxOutputTokens": max_out,
            "candidateCount": 1
        }
        body = {
            "contents": [{"role": "user", "parts": [{"text": user_text}]}],
            "generationConfig": gen_cfg,
            "safetySettings": [
                {"category": "HARM_CATEGORY_HARASSMENT",           "threshold": "BLOCK_ONLY_HIGH"},
                {"category": "HARM_CATEGORY_HATE_SPEECH",          "threshold": "BLOCK_ONLY_HIGH"},
                {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT",    "threshold": "BLOCK_ONLY_HIGH"},
                {"category": "HARM_CATEGORY_DANGEROUS_CONTENT",    "threshold": "BLOCK_ONLY_HIGH"},
                {"category": "HARM_CATEGORY_CIVIC_INTEGRITY",      "threshold": "BLOCK_ONLY_HIGH"}
            ]
        }
        return body

    user_text = _build_gemini_prompt(mode, record)

    # 1. próbálkozás nagyobb limittel
    first_max = int(os.environ.get("GEMINI_MAX_OUTPUT_TOKENS", "2048"))
    try:
        resp = requests.post(
            GEMINI_API_URL,
            params={"key": api_key},
            headers={"Content-Type": "application/json"},
            json=_make_body(user_text, first_max),
            timeout=GEMINI_TIMEOUT,
        )
    except requests.RequestException as e:
        return 500, {"ok": False, "error": f"Hálózati hiba a Gemini hívásnál: {e}"}

    try:
        data = resp.json()
    except Exception:
        return resp.status_code, {"ok": False, "error": resp.text or f"HTTP {resp.status_code}"}

    if not resp.ok:
        msg = (data.get("error") or {}).get("message") or resp.text or f"HTTP {resp.status_code}"
        return resp.status_code, {
            "ok": False,
            "error": msg,
            "model": GEMINI_MODEL,
            "api_version": GEMINI_API_VERSION,
            "url": GEMINI_API_URL
        }

    def _extract_text(d: dict) -> str:
        cands = d.get("candidates") or []
        if not cands:
            return ""
        parts = ((cands[0].get("content") or {}).get("parts") or [])
        texts = [p.get("text") for p in parts if isinstance(p.get("text"), str)]
        return ("\n".join(texts)).strip()

    out_text = _extract_text(data)
    finish_reason = ((data.get("candidates") or [{}])[0]).get("finishReason")

    # Ha MAX_TOKENS és üres, próbálkozzunk még egyszer nagyobb limittel
    if (not out_text) and (finish_reason == "MAX_TOKENS"):
        try:
            resp2 = requests.post(
                GEMINI_API_URL,
                params={"key": api_key},
                headers={"Content-Type": "application/json"},
                json=_make_body(user_text, 4096),
                timeout=GEMINI_TIMEOUT,
            )
            data2 = resp2.json()
        except Exception as e:
            # legalább visszaadunk diagnosztikát
            return 200, {
                "ok": True,
                "output": "(üres válasz)",
                "finishReason": finish_reason,
                "note": f"Újrapróbálás közben hiba: {e}"
            }
        out_text = _extract_text(data2)
        finish_reason = ((data2.get("candidates") or [{}])[0]).get("finishReason")
        if out_text:
            return 200, {"ok": True, "output": out_text}

        return 200, {
            "ok": True,
            "output": "(üres válasz)",
            "finishReason": finish_reason,
            "promptFeedback": data2.get("promptFeedback"),
            "safetyRatings": ((data2.get("candidates") or [{}])[0]).get("safetyRatings"),
            "note": "Második próbálkozás után sincs szöveg."
        }

    if out_text:
        return 200, {"ok": True, "output": out_text}

    # Egyéb eset: nincs candidate/üres kimenet
    return 200, {
        "ok": True,
        "output": "(üres válasz)",
        "finishReason": finish_reason,
        "promptFeedback": data.get("promptFeedback"),
        "safetyRatings": ((data.get("candidates") or [{}])[0]).get("safetyRatings"),
        "note": "A válasz nem tartalmazott szöveget."
    }

def _ai_gemini_handler(mode: str):
    if request.method == 'OPTIONS':
        return _ok_preflight()
    data = request.get_json(silent=True) or {}
    record = data.get("record")
    if not isinstance(record, dict) or not record:
        return jsonify({"ok": False, "error": "Hiányzó vagy üres 'record' objektum a body-ban."}), 400
    status, payload = _call_gemini(mode, record)
    return jsonify(payload), status


@cross_origin(origins="*", methods=["POST", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
@app.route("/ai/gemini/summary", methods=["POST", "OPTIONS"])
def ai_gemini_summary():
    return _ai_gemini_handler("summary")

@cross_origin(origins="*", methods=["POST", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
@app.route("/ai/gemini/classification", methods=["POST", "OPTIONS"])
def ai_gemini_classify():
    return _ai_gemini_handler("classification")

@cross_origin(origins="*", methods=["POST", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
@app.route("/ai/gemini/fixes", methods=["POST", "OPTIONS"])
def ai_gemini_fixes():
    return _ai_gemini_handler("fixes")
# ------------------- /AI PROCESSORS (Gemini) -------------------





# ------------------- SQLMAP NORMALIZER (blockchain) -------------------
import re, hashlib

def _findall(pattern: str, text: str, flags=0):
    return list(re.finditer(pattern, text, flags))

def _sha1_short(s: str) -> str:
    return "sqlmap-" + hashlib.sha1(s.encode("utf-8")).hexdigest()[:8]

def _derive_confidence_and_risk(techniques: list, dbms: str, payloads: list):
    """
    Egyszerű szabályok confidence/risk becslésre (csak ha van adat).
    - Ha több, erős technika: High/High
    - 2 technika: Medium/Medium
    - 1 technika vagy csak payload/dbms: Medium/Low
    - nincs adat: omitted (ne találja ki)
    """
    if not techniques and not dbms and not payloads:
        return None, None
    tech_names = {t.get("type","").lower() for t in techniques}
    if {"error-based", "union query", "time-based blind"}.issubset(tech_names) or len(tech_names) >= 3:
        return "High", "High"
    if len(tech_names) >= 2:
        return "Medium", "Medium"
    # ha van dbms és payload legalább 1 -> confidence Medium
    if dbms or payloads:
        return "Medium", "Low"
    return "Low", "Low"

def parse_sqlmap_to_blockchain(raw: str, url_hint: str | None = None, param_hint: str | None = None) -> dict:
    """
    Visszaad egy JSON-compatibilis objektumot, amely a blokklánc által keresett mezőket tartalmazza:
      { alert, confidence, description, id, risk, solution, url }
    Csak azokat a mezőket tölti, amelyek közvetlenül kinyerhetők a nyers kimenetből
    (illetve egy determinisztikus id-t készít a nyers kimenetből).
    """
    raw = raw or ""
    # Kezdeti id (determinista a teljes nyers kimenet alapján)
    rec = {"id": _sha1_short(raw)}

    # url
    if url_hint:
        rec["url"] = url_hint
    else:
        # megkíséreljük a host/útvonal kinyerését az output könyvtárból vagy host sorból
        m_host = re.search(r"output/([a-zA-Z0-9\.\-]+)", raw)
        if m_host:
            rec["url"] = f"http://{m_host.group(1)}"

    # Parameter + method
    param = param_hint
    if not param:
        m_param = re.search(r"Parameter:\s*([^\s]+)\s*\((GET|POST)[^)]+\)", raw, re.IGNORECASE)
        if m_param:
            param = m_param.group(1)
            rec["url"] = rec.get("url", "")  # url lehet hiányzó, de param jöhet
    if param:
        # alert mező: egyszerű, a blokklánc példái rövid, olvasható címeket várnak
        rec["alert"] = f"SQL Injection detected ({param})"

    # DBMS
    m_dbms = re.search(r"the back-end DBMS is\s+([^\n]+)", raw, re.IGNORECASE) or \
            re.search(r"back-end DBMS:\s*([^\n]+)", raw, re.IGNORECASE)
    dbms = m_dbms.group(1).strip() if m_dbms else None
    if dbms:
        # description részébe bele lehet tenni a pontos DBMS-t (nem találgatunk)
        # (description-hez csak a ténylegesen talált tényeket adjuk össze)
        pass

    # web stack (opcionális)
    m_os = re.search(r"web server operating system:\s*([^\n]+)", raw, re.IGNORECASE)
    m_tech = re.search(r"web application technology:\s*([^\n]+)", raw, re.IGNORECASE)
    web_os = m_os.group(1).strip() if m_os else None
    web_tech = m_tech.group(1).strip() if m_tech else None

    # technikák + title + payload-ok kigyűjtése (az SQLmap által kiírt blokkokból)
    techniques = []
    section_start = raw.find("sqlmap resumed the following injection point")
    section = raw[section_start:] if section_start != -1 else raw

    for m in _findall(r"^\s*Type:\s*(.+)$", section, re.IGNORECASE | re.MULTILINE):
        # vegyük a chunk-ot a Type-tól az első üres sorig
        start = m.start()
        # következő üres sor index
        end_idx = section.find("\n\n", m.end())
        chunk = section[start: end_idx if end_idx != -1 else None]
        tech = m.group(1).strip()
        title_m = re.search(r"^\s*Title:\s*(.+)$", chunk, re.IGNORECASE | re.MULTILINE)
        payload_m = re.search(r"^\s*Payload:\s*(.+)$", chunk, re.IGNORECASE | re.MULTILINE)
        entry = {"type": tech}
        if title_m:
            entry["title"] = title_m.group(1).strip()
        if payload_m:
            entry["payload"] = payload_m.group(1).strip()
        techniques.append(entry)

    # payload-ok külön lista (ahogy megjelennek)
    payloads = [m.group(1).strip() for m in _findall(r"^\s*Payload:\s*(.+)$", raw, re.IGNORECASE | re.MULTILINE)]

    # adatbázis-lista, ha van
    databases = []
    if "available databases" in raw:
        start = raw.find("available databases")
        block = raw[start:start+2000]
        for m in _findall(r"^\[\*\]\s*([a-zA-Z0-9_\-]+)\s*$", block, re.MULTILINE):
            databases.append(m.group(1))

    # MOST készítünk description-t — **csak** a ténylegesen megtalált tényekből:
    desc_parts = []
    if dbms:
        desc_parts.append(f"DBMS: {dbms}.")
    if param:
        desc_parts.append(f"Parameter: {param}.")
    if techniques:
        # felsoroljuk a technikák típusait és (ha van) a title-t
        for t in techniques:
            typ = t.get("type")
            ttl = t.get("title")
            if ttl:
                desc_parts.append(f"{typ}: {ttl}.")
            else:
                desc_parts.append(f"{typ}.")
    if databases:
        desc_parts.append(f"Databases: {', '.join(databases)}.")
    if web_tech:
        desc_parts.append(f"Web app: {web_tech}.")
    if web_os:
        desc_parts.append(f"OS: {web_os}.")
    # payload minta megjelenítése (max 4)
    if payloads:
        short = payloads[:4]
        desc_parts.append("Sample payloads: " + "; ".join(short) + ".")

    if desc_parts:
        # description mező: összefűzött, de **nem** tartalmaz találgatást, kizárólag tényeket
        rec["description"] = " ".join(desc_parts)

    # confidence / risk becslés (ha van mit alapul venni)
    confidence, risk = _derive_confidence_and_risk(techniques, dbms, payloads)
    if confidence:
        rec["confidence"] = confidence
    if risk:
        rec["risk"] = risk

    # solution: blokkláncon általában elvárt, de nem találgatunk túl sokat —
    # visszaadunk egy rövid, standard SQLi remediation-t **csak akkor**, ha találtunk technikát/payloadot
    if techniques or payloads or dbms:
        rec["solution"] = (
            "Use parameterized queries / prepared statements; validate and whitelist input; "
            "avoid string concatenation for SQL; apply least-privilege DB accounts; enable monitoring and WAF rules for SQLi."
        )

    # alert: ha még nem állt be korábban (pl. param megvolt), állítsunk egy rövid címkét a megtalált tények alapján
    if "alert" not in rec:
        if techniques:
            # rövid: SQL Injection detected
            rec["alert"] = "SQL Injection detected"
        elif dbms:
            rec["alert"] = f"Possible SQLi (DBMS: {dbms})"

    # végül: ha van target url, biztosítsuk, hogy szerepeljen
    if "url" not in rec and url_hint:
        rec["url"] = url_hint

    # Takarítsuk ki a kulcsokat, ha üresek (ne küldjünk üres stringet)
    cleaned = {}
    for k, v in rec.items():
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        cleaned[k] = v

    return cleaned


@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route("/normalize/sqlmap", methods=["POST", "OPTIONS"])
def normalize_sqlmap_endpoint():
    if request.method == "OPTIONS":
        return _ok_preflight()

    body = request.get_json(silent=True) or {}
    raw = body.get("raw") or ""
    url = body.get("url")
    param = body.get("param")

    if not raw.strip():
        return jsonify({"ok": False, "error": "Hiányzik a 'raw' sqlmap kimenet a body-ban."}), 400

    try:
        item = parse_sqlmap_to_blockchain(raw, url_hint=url, param_hint=param)
        return jsonify({"ok": True, "item": item}), 200
    except Exception as e:
        return jsonify({"ok": False, "error": f"Parser hiba: {e}"}), 500


# ------------------- LOCAL IPFS CACHE -------------------
IPFS_CACHE_DIR = BASE_DIR / "runtime" / "ipfs_cache"
IPFS_CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Alap IPFS API (állítható környezeti változóval)
DEFAULT_IPFS_API = os.environ.get("IPFS_API", "http://127.0.0.1:5001").rstrip("/")

def _cache_path_for_cid(cid: str) -> Path:
    safe = "".join(ch for ch in str(cid) if ch.isalnum() or ch in "-_")
    return IPFS_CACHE_DIR / f"{safe}.json"

def _cache_put_cid(cid: str, obj: dict) -> None:
    if not cid or not isinstance(obj, dict):
        return
    p = _cache_path_for_cid(cid)
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[cache] mentési hiba {p}: {e}")

def _cache_get_cid(cid: str) -> dict | None:
    if not cid:
        return None
    p = _cache_path_for_cid(cid)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[cache] beolvasási hiba {p}: {e}")
        return None

def _ipfs_cat_json(cid: str, ipfs_api: str | None = None, timeout_sec: int = 15) -> tuple[bool, dict | str]:
    """
    IPFS 'cat' a megadott CID-re, JSON-nek feltételezve a tartalmat.
    Fontos: az IPFS HTTP API /api/v0/cat végpontja **POST**-ot vár.
    Vissza: (ok, obj_vagy_hiba)
    """
    if not cid:
        return False, "Üres CID"
    base = (ipfs_api or DEFAULT_IPFS_API).rstrip("/")
    url = f"{base}/api/v0/cat"
    try:
        # IPFS HTTP API: /api/v0/cat POST + ?arg=<cid>
        r = requests.post(url, params={"arg": cid}, timeout=timeout_sec)
    except requests.RequestException as e:
        return False, f"IPFS kérés hiba: {e}"
    if not r.ok:
        return False, f"IPFS HTTP {r.status_code}: {r.text[:300]}"
    txt = r.text or ""
    try:
        obj = json.loads(txt)
        if not isinstance(obj, dict):
            return False, "IPFS tartalom nem JSON objektum (lehet tömb/nyers szöveg)."
        return True, obj
    except Exception as e:
        return False, f"IPFS JSON parse hiba: {e}"


# ------------------- LOCAL IPFS CACHE -------------------
IPFS_CACHE_DIR = BASE_DIR / "runtime" / "ipfs_cache"
IPFS_CACHE_DIR.mkdir(parents=True, exist_ok=True)

def _cache_path_for_cid(cid: str) -> Path:
    safe = "".join(ch for ch in str(cid) if ch.isalnum() or ch in "-_")
    return IPFS_CACHE_DIR / f"{safe}.json"

def _cache_put_cid(cid: str, obj: dict) -> None:
    """Elmenti a beküldött objektumot egy <cid>.json fájlba (append nélküli, idempotens felülírás)."""
    if not cid or not isinstance(obj, dict):
        return
    p = _cache_path_for_cid(cid)
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[cache] mentési hiba {p}: {e}")

def _cache_get_cid(cid: str) -> dict | None:
    """Visszaadja a cache-elt JSON objektumot a CID alapján, ha létezik."""
    if not cid:
        return None
    p = _cache_path_for_cid(cid)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[cache] beolvasási hiba {p}: {e}")
        return None




@cross_origin(origins="*",
              methods=["GET", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route('/blockchain/list-cids', methods=['GET', 'OPTIONS'])
def blockchain_list_cids():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    try:
        items = []
        if IPFS_CACHE_DIR.exists():
            for p in IPFS_CACHE_DIR.glob("*.json"):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                except Exception:
                    data = None
                rec_id = data.get("id") if isinstance(data, dict) else None
                items.append({
                    "cid": p.stem,
                    "id": rec_id,                 # ha a JSON-ben van saját id
                    "size": p.stat().st_size,     # fájlméret ellenőrzéshez
                    "path": str(p)
                })
        return jsonify({"ok": True, "count": len(items), "items": items}), 200
    except Exception as e:
        return jsonify({"ok": False, "error": f"Nem sikerült felsorolni a CID-eket: {e}"}), 500







def _cache_file_for_cid(cid: str) -> Path:
    return _cache_path_for_cid(cid)

def _json_hash(obj: dict) -> str:
    try:
        # normál formában hash-eljük (kulcsrendezett, unicode-safe)
        dumped = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        import hashlib
        return hashlib.sha256(dumped.encode("utf-8")).hexdigest()
    except Exception:
        return ""

def _json_diff(a: dict, b: dict, prefix="") -> list[dict]:
    """
    Egyszerű, mélyre menő diff: kulcsonként jelzi, ha hiányzik, új, vagy más az érték.
    Csak a legfontosabb eseteket fedi le (dict-ekre fókuszál).
    """
    diffs = []
    a_keys = set(a.keys()) if isinstance(a, dict) else set()
    b_keys = set(b.keys()) if isinstance(b, dict) else set()
    for k in sorted(a_keys | b_keys):
        path = f"{prefix}.{k}" if prefix else k
        in_a = k in a_keys
        in_b = k in b_keys
        if not in_a:
            diffs.append({"path": path, "type": "added_in_fresh", "fresh": b.get(k)})
            continue
        if not in_b:
            diffs.append({"path": path, "type": "missing_in_fresh", "cached": a.get(k)})
            continue
        va, vb = a.get(k), b.get(k)
        if isinstance(va, dict) and isinstance(vb, dict):
            diffs.extend(_json_diff(va, vb, path))
        else:
            if va != vb:
                diffs.append({"path": path, "type": "changed", "cached": va, "fresh": vb})
    return diffs

# ------------------- BLOCKCHAIN: put alert(s) -------------------
@cross_origin(origins="*",
              methods=["POST", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"],
              send_wildcard=True)
@app.route('/blockchain/put-alert', methods=['POST', 'OPTIONS'])
def blockchain_put_alert():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"ok": False, "error": "Hiányzó vagy hibás JSON body."}), 400

    TESTNET_DIR = Path("/Users/szabosandor/fabric-samples/test-network")
    IPFS_API   = "http://127.0.0.1:5001"
    CHANNEL    = "mychannel"
    CC_NAME    = "alerts"
    skip_query = request.args.get("skip_query", "false").lower() in ("1", "true", "yes")

    def _run_blockchain(one_obj: dict) -> dict:
        cmd = [
            sys.executable, "blockchain.py",
            "--stdin",
            "--testnet-dir", str(TESTNET_DIR),
            "--ipfs-api", IPFS_API,
            "--channel", CHANNEL,
            "--cc", CC_NAME,
        ]
        if skip_query:
            cmd.append("--skip-query")

        print(">>> Futtatandó parancs:", " ".join(map(str, cmd)))

        env = os.environ.copy()
        env["CORE_PEER_ADDRESS"] = "127.0.0.1:7051"

        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(one_obj, ensure_ascii=False),
                text=True,
                capture_output=True,
                timeout=300,
                cwd=BASE_DIR,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "blockchain.py timeout", "rc": 124}
        except FileNotFoundError as e:
            return {"ok": False, "error": f"Futtatható nem található: {e}"}
        except Exception as e:
            return {"ok": False, "error": f"Kivétel: {e}"}

        stdout_txt = (proc.stdout or "").strip()
        stderr_txt = (proc.stderr or "").strip()
        if stderr_txt:
            print(">>> blockchain.py STDERR:\n", stderr_txt[:4000])

        try:
            out_json = json.loads(stdout_txt) if stdout_txt else {}
        except Exception:
            out_json = {"raw_stdout": stdout_txt}

        out_json.setdefault("ok", proc.returncode == 0)
        out_json.setdefault("rc", proc.returncode)
        if stderr_txt:
            out_json["stderr"] = stderr_txt

        # ha jött CID, cache-eljük a beküldött objektumot
        if out_json.get("ok"):
            cid = out_json.get("cid") or out_json.get("ipfs_cid") or out_json.get("ipfsCid")
            if cid:
                _cache_put_cid(str(cid), one_obj)

        return out_json

    # --- Egy elem vagy tömb kezelése + ID mentés ---
    if isinstance(payload, list):
        if not payload:
            return jsonify({"ok": False, "error": "Üres lista érkezett."}), 400

        results = []
        overall_ok = True
        for idx, item in enumerate(payload, start=1):
            if not isinstance(item, dict):
                results.append({"ok": False, "error": f"{idx}. elem nem objektum."})
                overall_ok = False
                continue

            res = _run_blockchain(item)
            results.append(res)

            if res.get("ok"):
                id_to_save = res.get("id") or item.get("id")
                url_to_save = res.get("url") or item.get("url")
                if id_to_save:
                    _append_id_to_file(str(id_to_save), str(url_to_save) if url_to_save else None)
            else:
                overall_ok = False

        return jsonify({
            "ok": overall_ok,
            "batch": True,
            "count": len(results),
            "results": results
        }), (200 if overall_ok else 207)

    else:
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "A body nem objektum és nem tömb."}), 400

        res = _run_blockchain(payload)

        if res.get("ok"):
            id_to_save = res.get("id") or payload.get("id")
            url_to_save = res.get("url") or payload.get("url")
            if id_to_save:
                _append_id_to_file(str(id_to_save), str(url_to_save) if url_to_save else None)

        status = 200 if res.get("ok") else 500
        return jsonify(res), status
# ------------------- BLOCKCHAIN: list alerts -------------------
@cross_origin(origins="*",
              methods=["GET", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route('/blockchain/list-alerts', methods=['GET', 'OPTIONS'])
def blockchain_list_alerts():
    """
    Lekéri az összes alertet a Fabric ledgerből a lánckód 'GetAll' függvényével.
    Visszatérés: { "items": [ /* a lánckód által adott objektumok tömbje */ ] }

    Opcionális query paramok (ha támogatja a lánckód):
      - start: kezdő kulcs (GetRange/Scan esetén)
      - end:   záró kulcs (GetRange/Scan esetén, exkluzív)
    """
    if request.method == 'OPTIONS':
        return _ok_preflight()

    # --- Környezet és alapok (ugyanazokat az útvonalakat használjuk, mint a put-alert) ---
    BASE_DIR   = Path(__file__).resolve().parent
    TESTNET_DIR = Path("/Users/szabosandor/fabric-samples/test-network")
    IPFS_API   = "http://127.0.0.1:5001"  # itt nem használjuk, csak konzisztencia kedvéért
    CHANNEL    = "mychannel"
    CC_NAME    = "alerts"

    # peer CLI környezet (Org1 admin)
    env = os.environ.copy()
    env["PATH"] = f"{TESTNET_DIR.parent}/bin:{env.get('PATH','')}"
    env["FABRIC_CFG_PATH"] = str(TESTNET_DIR.parent / "config")
    env["ORDERER_CA"] = str(TESTNET_DIR / "organizations" / "ordererOrganizations" / "example.com" / "tlsca" / "tlsca.example.com-cert.pem")
    env["PEER0_ORG1_CA"] = str(TESTNET_DIR / "organizations" / "peerOrganizations" / "org1.example.com" / "tlsca" / "tlsca.org1.example.com-cert.pem")
    env["CORE_PEER_TLS_ENABLED"] = "true"
    env["CORE_PEER_LOCALMSPID"] = "Org1MSP"
    env["CORE_PEER_ADDRESS"] = "localhost:7051"
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = env["PEER0_ORG1_CA"]
    env["CORE_PEER_MSPCONFIGPATH"] = str(
        TESTNET_DIR
        / "organizations" / "peerOrganizations" / "org1.example.com"
        / "users" / "Admin@org1.example.com" / "msp"
    )



# ------------------- BLOCKCHAIN: list saved IDs -------------------
@cross_origin(origins="*",
              methods=["GET", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"],
              send_wildcard=True)
@app.route('/blockchain/list-ids', methods=['GET', 'OPTIONS'])
def blockchain_list_ids():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    BASE_DIR = Path(__file__).resolve().parent
    IDS_FILE = BASE_DIR / "runtime" / "alert_ids.txt"  # ugyanaz a hely, ahová a put ment

    try:
        if not IDS_FILE.exists():
            return jsonify({"ok": True, "ids": [], "count": 0}), 200

        # fájl sorainak beolvasása, trimmelés, üresek kiszűrése
        lines = [ln.strip() for ln in IDS_FILE.read_text(encoding="utf-8").splitlines()]
        seen = set()
        uniq = []
        for x in lines:
            if x and x not in seen:
                seen.add(x)
                uniq.append(x)
        return jsonify({"ok": True, "ids": uniq, "count": len(uniq)}), 200
    except Exception as e:
        return jsonify({"ok": False, "error": f"Nem sikerült beolvasni az ID-kat: {e}"}), 500

# ------------------- BLOCKCHAIN: get alert by ID -------------------

@cross_origin(origins="*",
              methods=["GET", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"],
              send_wildcard=True)
@app.route('/blockchain/get-alert', methods=['GET', 'OPTIONS'])
def blockchain_get_alert():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    alert_id = (request.args.get("id") or "").strip()
    if not alert_id:
        return jsonify({"ok": False, "error": "Hiányzó 'id' paraméter."}), 400

    # --- Ha az 'id' maga CID, közvetlen IPFS letöltés (NINCS cache fallback) ---
    if _looks_like_cid(alert_id):
        cid = alert_id
        ok_ipfs, ipfs_obj_or_err = _ipfs_cat_json(cid, DEFAULT_IPFS_API, timeout_sec=15)
        if ok_ipfs:
            return jsonify({"ok": True, "item": ipfs_obj_or_err, "cid": cid, "source": "ipfs"}), 200
        return jsonify({
            "ok": False,
            "error": "IPFS letöltés sikertelen.",
            "cid": cid,
            "ipfs_error": ipfs_obj_or_err
        }), 502

    # --- Nem CID: kérdezzük le a láncból a CID-et, majd IPFS-ről az adatot ---
    TESTNET_DIR = Path("/Users/szabosandor/fabric-samples/test-network")
    CHANNEL     = "mychannel"
    CC_NAME     = "alerts"

    env = os.environ.copy()
    env["PATH"] = f"{TESTNET_DIR.parent}/bin:{env.get('PATH','')}"
    env["FABRIC_CFG_PATH"] = str(TESTNET_DIR.parent / "config")
    env["ORDERER_CA"] = str(TESTNET_DIR / "organizations" / "ordererOrganizations" / "example.com" / "tlsca" / "tlsca.example.com-cert.pem")
    env["PEER0_ORG1_CA"] = str(TESTNET_DIR / "organizations" / "peerOrganizations" / "org1.example.com" / "tlsca" / "tlsca.org1.example.com-cert.pem")
    env["CORE_PEER_TLS_ENABLED"] = "true"
    env["CORE_PEER_LOCALMSPID"] = "Org1MSP"
    env["CORE_PEER_ADDRESS"] = "localhost:7051"
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = env["PEER0_ORG1_CA"]
    env["CORE_PEER_MSPCONFIGPATH"] = str(
        TESTNET_DIR
        / "organizations" / "peerOrganizations" / "org1.example.com"
        / "users" / "Admin@org1.example.com" / "msp"
    )

    cid = None
    chain_raw = ""
    chain_err = ""
    try:
        invoke_spec = {"Args": ["Get", alert_id]}
        cmd = [
            "peer", "chaincode", "query",
            "-C", CHANNEL, "-n", CC_NAME,
            "-c", json.dumps(invoke_spec),
        ]
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            cwd=BASE_DIR, env=env, timeout=15   # ← 15 mp
        )
        chain_raw = (proc.stdout or "").strip()
        chain_err = (proc.stderr or "").strip()

        if proc.returncode == 0 and chain_raw:
            try:
                parsed = json.loads(chain_raw)
                payload, cid_found = _extract_payload_and_cid(parsed, chain_raw)
                if cid_found:
                    cid = cid_found
                elif isinstance(parsed, str) and _looks_like_cid(parsed):
                    cid = parsed
            except Exception:
                payload, cid_found = _extract_payload_and_cid(None, chain_raw)
                if cid_found:
                    cid = cid_found
    except subprocess.TimeoutExpired:
        chain_err = "peer query timeout (15s)"
    except FileNotFoundError as e:
        chain_err = f"peer binary not found: {e}"
    except Exception as e:
        chain_err = f"query error: {e}"

    if not cid:
        return jsonify({
            "ok": False,
            "error": "Nem sikerült CID-et kinyerni az azonosítóból.",
            "chain_raw": chain_raw,
            "chain_stderr": chain_err,
            "hint": "Ellenőrizd, hogy a lánckód Get válasza tartalmazza a cid/ipfs_cid/ipfsCid mezőt."
        }), 404

    # CID → IPFS (NINCS cache fallback)
    ok_ipfs, ipfs_obj_or_err = _ipfs_cat_json(cid, DEFAULT_IPFS_API, timeout_sec=15)
    if ok_ipfs:
        return jsonify({"ok": True, "item": ipfs_obj_or_err, "cid": cid, "source": "ipfs"}), 200

    return jsonify({
        "ok": False,
        "error": "IPFS letöltés sikertelen.",
        "cid": cid,
        "ipfs_error": ipfs_obj_or_err,
        "chain_raw": chain_raw,
        "chain_stderr": chain_err
    }), 502

# ------------------- NESSUS (egyszerű REST wrapper + végpontok) -------------------
import os
from urllib.parse import urljoin

# Kötelező környezeti változók:
#   NESSUS_URL (pl. https://127.0.0.1:8834)
#   NESSUS_ACCESS_KEY
#   NESSUS_SECRET_KEY
NESSUS_URL    = os.environ.get("NESSUS_URL", "").rstrip("/")
NESSUS_ACCESS = os.environ.get("NESSUS_ACCESS_KEY", "").strip()
NESSUS_SECRET = os.environ.get("NESSUS_SECRET_KEY", "").strip()

# Opcionális: saját policy UUID/ID (ha ezt megadod, a kód nem keres)
NESSUS_POLICY_ID = os.environ.get("NESSUS_POLICY_ID", "").strip()

def _bool_env(name: str, default: bool = False) -> bool:
    v = (os.environ.get(name, str(default)) or str(default)).strip().lower()
    return v in ("1", "true", "yes", "on")

# TLS ellenőrzés (self-signed Nessus esetén hasznos):
#   NESSUS_VERIFY=false (alapértelmezett) -> tanúsítvány ellenőrzés kikapcsolva
#   NESSUS_VERIFY=true  -> ellenőrzés bekapcsolva (rendszer CA)
#   NESSUS_CA_BUNDLE=/path/to/ca.pem -> ezzel ellenőriz
_raw_verify = (os.environ.get("NESSUS_VERIFY", "false") or "false").strip().lower()
if _raw_verify in ("1", "true", "yes", "on"):
    _NESSUS_VERIFY: bool | str = True
else:
    _NESSUS_VERIFY = False
_NESSUS_CA = os.environ.get("NESSUS_CA_BUNDLE", "").strip()
if _NESSUS_CA:
    _NESSUS_VERIFY = _NESSUS_CA  # requests verify param: str path vagy bool

def _nessus_headers():
    """Nessus API key headerek."""
    if not (NESSUS_ACCESS and NESSUS_SECRET):
        return {}
    return {
        "X-ApiKeys": f"accessKey={NESSUS_ACCESS}; secretKey={NESSUS_SECRET}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

def _nessus_req(method: str, path: str, **kwargs):
    """
    Egyszerű wrapper a Nessus REST API-hoz.
    Visszatér: (ok_bool, status_code, json_vagy_text).
    """
    if not NESSUS_URL:
        return False, 0, {"error": "NESSUS_URL nincs beállítva a környezetben."}
    url = urljoin(NESSUS_URL + "/", path.lstrip("/"))
    headers = _nessus_headers()
    verify = kwargs.pop("verify", _NESSUS_VERIFY)
    timeout = kwargs.pop("timeout", 30)
    try:
        resp = requests.request(method, url, headers=headers, timeout=timeout, verify=verify, **kwargs)
    except requests.RequestException as e:
        return False, 0, {"error": f"Hálózati hiba a Nessus felé: {e}"}
    text = resp.text or ""
    try:
        data = resp.json()
    except Exception:
        data = text
    ok = 200 <= resp.status_code < 300
    return ok, resp.status_code, data

def _pick_policy_or_template() -> str | None:
    """
    Megpróbál használható policy-t választani; ha nincs, visszaesik scan template-re.
    Visszaad: policy ID/UUID vagy template UUID (amit a scan 'uuid' mezőben lehet használni).
    """
    # 1) Saved policies
    ok, code, policies = _nessus_req("GET", "/policies")
    candidates = []
    if ok:
        if isinstance(policies, dict) and "policies" in policies:
            candidates = policies["policies"]
        elif isinstance(policies, list):
            candidates = policies
        # preferált név: basic/advanced/default
        for p in candidates or []:
            name = (p.get("name") or p.get("title") or "").lower()
            pid  = p.get("id") or p.get("policy_id") or p.get("uuid") or p.get("template_uuid")
            if pid and any(k in name for k in ("basic", "advanced", "default")):
                return str(pid)
        if candidates:
            first = candidates[0]
            pid = first.get("id") or first.get("policy_id") or first.get("uuid") or first.get("template_uuid")
            if pid:
                return str(pid)

    # 2) Templates (editor)
    ok2, code2, temps = _nessus_req("GET", "/editor/scan/templates")
    if not ok2:
        return None
    templ_list = []
    if isinstance(temps, dict) and "templates" in temps:
        templ_list = temps["templates"]
    elif isinstance(temps, list):
        templ_list = temps
    # preferált template nevek
    preferred = ("advanced", "basic", "web", "discovery")
    for pref in preferred:
        for t in templ_list or []:
            name = (t.get("name") or t.get("title") or "").lower()
            uuid = t.get("uuid")
            if uuid and pref in name:
                return str(uuid)
    if templ_list:
        uuid = templ_list[0].get("uuid")
        if uuid:
            return str(uuid)
    return None

@app.route('/nessus/version', methods=['GET', 'OPTIONS'])
@cross_origin(origins="*", methods=["GET", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
def nessus_version():
    """Gyors ping: verzió és komponensek."""
    if request.method == "OPTIONS":
        return _ok_preflight()
    if not (NESSUS_URL and NESSUS_ACCESS and NESSUS_SECRET):
        return jsonify({"ok": False, "error": "NESSUS_URL / ACCESS / SECRET nincs beállítva."}), 500
    ok, code, info = _nessus_req("GET", "/server/status")
    if not ok:
        return jsonify({"ok": False, "status": code, "detail": info}), 500
    return jsonify({"ok": True, "item": info}), 200

@app.route('/nessus/policies', methods=['GET', 'OPTIONS'])
@cross_origin(origins="*", methods=["GET", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
def nessus_policies():
    """Mentett policy-k listája (debug/ellenőrzés)."""
    if request.method == "OPTIONS":
        return _ok_preflight()
    ok, code, data = _nessus_req("GET", "/policies")
    if not ok:
        return jsonify({"ok": False, "status": code, "detail": data}), 500
    return jsonify({"ok": True, "items": data}), 200

@app.route('/nessus/templates', methods=['GET', 'OPTIONS'])
@cross_origin(origins="*", methods=["GET", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
def nessus_templates():
    """Scan template-ek listája (debug/ellenőrzés)."""
    if request.method == "OPTIONS":
        return _ok_preflight()
    ok, code, data = _nessus_req("GET", "/editor/scan/templates")
    if not ok:
        return jsonify({"ok": False, "status": code, "detail": data}), 500
    return jsonify({"ok": True, "items": data}), 200

@app.route('/run-nessus', methods=['POST', 'OPTIONS'])
@cross_origin(origins="*", methods=["POST", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
def run_nessus():
    """
    Body (JSON):
    {
      "target": "10.0.0.5"  vagy "host.example.com",
      "scan_name": "My quick scan",
      "policy_id": "opcionális-policy-uuid-vagy-id",
      "start_now": true
    }
    Válasz: { ok, scan_id?, created?, launch_ok?, launch_status?, launch_detail? }
    """
    if request.method == "OPTIONS":
        return _ok_preflight()

    if not (NESSUS_URL and NESSUS_ACCESS and NESSUS_SECRET):
        return jsonify({"ok": False, "error": "NESSUS_URL / NESSUS_ACCESS_KEY / NESSUS_SECRET_KEY nincs beállítva."}), 500

    body = request.get_json(silent=True) or {}
    target = (body.get("target") or "").strip()
    if not target:
        return jsonify({"ok": False, "error": "Hiányzó 'target' a body-ban."}), 400

    scan_name = (body.get("scan_name") or f"scan-{target}").strip()
    policy_id = (body.get("policy_id") or NESSUS_POLICY_ID or "").strip()
    start_now = bool(body.get("start_now", True))

    # 1) Policy / Template kiválasztás
    if not policy_id:
        policy_id = _pick_policy_or_template()
        if not policy_id:
            return jsonify({"ok": False, "error": "Nem találtunk policy-t vagy scan template-et a Nessusban."}), 500

    # 2) Scan létrehozása
    scan_payload = {
        "uuid": str(policy_id),  # policy ID vagy template UUID ide mehet
        "settings": {
            "name": scan_name,
            "text_targets": target
        }
    }
    ok, code, created = _nessus_req("POST", "/scans", json=scan_payload)
    if not ok:
        return jsonify({"ok": False, "error": "Scan létrehozás sikertelen.", "status": code, "detail": created}), 500

    # 3) Scan ID kibányászása
    scan_id = None
    if isinstance(created, dict):
        if isinstance(created.get("scan"), dict):
            scan_id = created["scan"].get("id")
        scan_id = scan_id or created.get("id") or created.get("scan_id") or created.get("scanId")

    result = {"ok": True, "created": created}
    if scan_id:
        result["scan_id"] = scan_id

    # 4) Indítás (opcionális)
    if scan_id and start_now:
        ok2, code2, launched = _nessus_req("POST", f"/scans/{scan_id}/launch")
        if not ok2:
            result.update({"launch_ok": False, "launch_status": code2, "launch_detail": launched})
            return jsonify(result), 200
        result.update({"launch_ok": True, "launch_detail": launched})

    return jsonify(result), 200

@app.route('/nessus/scan-status', methods=['GET', 'OPTIONS'])
@cross_origin(origins="*", methods=["GET", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])
def nessus_scan_status():
    """
    GET /nessus/scan-status?id=<scan_id>
    Visszaadja a /scans/{id} eredményt (állapot + talált elemek).
    """
    if request.method == "OPTIONS":
        return _ok_preflight()

    scan_id = request.args.get("id")
    if not scan_id:
        return jsonify({"ok": False, "error": "Hiányzó 'id' query param."}), 400

    ok, code, data = _nessus_req("GET", f"/scans/{scan_id}")
    if not ok:
        return jsonify({"ok": False, "status": code, "detail": data}), 500
    return jsonify({"ok": True, "item": data}), 200


   # ------------------- BLOCKCHAIN: list alerts (robusztus) -------------------
@cross_origin(origins="*",
              methods=["GET", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route('/blockchain/list-alerts2', methods=['GET', 'OPTIONS'])
def blockchain_list_alerts2():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    BASE_DIR    = Path(__file__).resolve().parent
    TESTNET_DIR = Path("/Users/szabosandor/fabric-samples/test-network")
    CHANNEL     = "mychannel"
    CC_NAME     = "alerts"

    env = os.environ.copy()
    env["PATH"] = f"{TESTNET_DIR.parent}/bin:{env.get('PATH','')}"
    env["FABRIC_CFG_PATH"] = str(TESTNET_DIR.parent / "config")
    env["ORDERER_CA"] = str(TESTNET_DIR / "organizations" / "ordererOrganizations" / "example.com" / "tlsca" / "tlsca.example.com-cert.pem")
    env["PEER0_ORG1_CA"] = str(TESTNET_DIR / "organizations" / "peerOrganizations" / "org1.example.com" / "tlsca" / "tlsca.org1.example.com-cert.pem")
    env["CORE_PEER_TLS_ENABLED"] = "true"
    env["CORE_PEER_LOCALMSPID"] = "Org1MSP"
    env["CORE_PEER_ADDRESS"] = "localhost:7051"
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = env["PEER0_ORG1_CA"]
    env["CORE_PEER_MSPCONFIGPATH"] = str(
        TESTNET_DIR / "organizations" / "peerOrganizations" / "org1.example.com"
        / "users" / "Admin@org1.example.com" / "msp"
    )

    start = request.args.get("start")
    end   = request.args.get("end")

    # Próbálható függvénynevek – állítsd be a saját lánckódodhoz ha tudod a pontos nevet!
    list_candidates  = ["List", "GetAll", "QueryAll", "All"]
    range_candidates = ["GetRange", "Range", "Scan"]

    tried = []
    last_rc = None
    last_stdout = ""
    last_stderr = ""

    def _try_call(fn_name: str, args: list[str]):
        invoke_spec = {"Args": [fn_name, *args]}
        cmd = [
            "peer", "chaincode", "query",
            "-C", CHANNEL, "-n", CC_NAME,
            "-c", json.dumps(invoke_spec),
        ]
        p = subprocess.run(
            cmd, capture_output=True, text=True,
            cwd=BASE_DIR, env=env, timeout=60
        )
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip(), cmd

    # 1) Ha start/end nincs: listázó függvények
    if not start and not end:
        for fn in list_candidates:
            rc, out, err, cmd = _try_call(fn, [])
            tried.append({"fn": fn, "rc": rc, "stderr": err})
            last_rc, last_stdout, last_stderr = rc, out, err
            if rc == 0:
                # Válasz JSON-osítása
                try:
                    data = json.loads(out) if out else []
                except Exception:
                    # fallback: próbáljuk a legutolsó JSON tömböt kivágni
                    data = []
                    s, e = out.find("["), out.rfind("]")
                    if s != -1 and e != -1 and e > s:
                        try:
                            data = json.loads(out[s:e+1])
                        except Exception:
                            pass
                return jsonify({"ok": True, "items": data, "stderr": err}), 200

    # 2) Ha van start/end: range függvények
    else:
        for fn in range_candidates:
            rc, out, err, cmd = _try_call(fn, [start or "", end or ""])
            tried.append({"fn": fn, "rc": rc, "stderr": err})
            last_rc, last_stdout, last_stderr = rc, out, err
            if rc == 0:
                try:
                    data = json.loads(out) if out else []
                except Exception:
                    data = []
                    s, e = out.find("["), out.rfind("]")
                    if s != -1 and e != -1 and e > s:
                        try:
                            data = json.loads(out[s:e+1])
                        except Exception:
                            pass
                return jsonify({"ok": True, "items": data, "stderr": err}), 200

    # Ha idáig jutunk, egyik fn sem létezik / vagy hibázott
    return jsonify({
        "ok": False,
        "message": "Nem található működő listázó függvény a lánckódban.",
        "tried": tried,
        "rc": last_rc,
        "raw_stdout": last_stdout,
        "stderr": last_stderr,
        "hint": "Adj a lánckódhoz egy listázó függvényt (pl. List vagy GetAll), ami JSON tömböt ad vissza."
    }), 500

# ------------------- BLOCKCHAIN: get all alerts -------------------
@cross_origin(origins="*",
             methods=["GET", "OPTIONS"],
             allow_headers=["Content-Type", "Authorization"])
@app.route('/blockchain/list-alerts3', methods=['GET', 'OPTIONS'])
def blockchain_list_alerts3():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    BASE_DIR    = Path(__file__).resolve().parent
    TESTNET_DIR = Path("/Users/szabosandor/fabric-samples/test-network")
    CHANNEL     = "mychannel"
    CC_NAME     = "alerts"

    env = os.environ.copy()
    env["PATH"] = f"{TESTNET_DIR.parent}/bin:{env.get('PATH','')}"
    env["FABRIC_CFG_PATH"] = str(TESTNET_DIR.parent / "config")
    env["ORDERER_CA"] = str(TESTNET_DIR / "organizations" / "ordererOrganizations" / "example.com" / "tlsca" / "tlsca.example.com-cert.pem")
    env["PEER0_ORG1_CA"] = str(TESTNET_DIR / "organizations" / "peerOrganizations" / "org1.example.com" / "tlsca" / "tlsca.org1.example.com-cert.pem")
    env["CORE_PEER_TLS_ENABLED"] = "true"
    env["CORE_PEER_LOCALMSPID"] = "Org1MSP"
    env["CORE_PEER_ADDRESS"] = "localhost:7051"
    env["CORE_PEER_TLS_ROOTCERT_FILE"] = env["PEER0_ORG1_CA"]
    env["CORE_PEER_MSPCONFIGPATH"] = str(
        TESTNET_DIR / "organizations" / "peerOrganizations" / "org1.example.com"
        / "users" / "Admin@org1.example.com" / "msp"
    )

    try:
        invoke_spec = {"Args": ["GetAllAlerts"]}
        cmd = [
            "peer", "chaincode", "query",
            "-C", CHANNEL, "-n", CC_NAME,
            "-c", json.dumps(invoke_spec),
        ]
        proc = subprocess.run(
            cmd, capture_output=True, text=True,
            cwd=BASE_DIR, env=env, timeout=60
        )
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

    out, err = proc.stdout.strip(), proc.stderr.strip()
    if proc.returncode != 0:
        return jsonify({"ok": False, "stderr": err, "raw": out}), 500

    try:
        items = json.loads(out) if out else []
    except Exception:
        items = []
    return jsonify({"ok": True, "items": items, "stderr": err}), 200

# ------------------- LIST FILES -------------------
@cross_origin(origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"],
              methods=["GET", "OPTIONS"],
              allow_headers=["Content-Type", "Authorization"])
@app.route('/list-files', methods=['GET', 'OPTIONS'])
def list_files():
    if request.method == 'OPTIONS':
        return _ok_preflight()

    raw_path = request.args.get('path', '').strip()
    if not raw_path:
        return jsonify({"error": "Hiányzó 'path' paraméter."}), 400

    try:
        depth = max(0, int(request.args.get('depth', '2')))
    except ValueError:
        depth = 2

    try:
        target = Path(raw_path).expanduser().resolve()
        if not target.exists():
            return jsonify({"error": "Az útvonal nem létezik."}), 404
        if not target.is_dir():
            return jsonify({"error": "A megadott útvonal nem mappa."}), 400

        return jsonify({"items": _build_tree(target, depth)}), 200

    except PermissionError:
        return jsonify({"items": [{"name": "[hozzáférés megtagadva]",
                                   "path": raw_path, "type": "file"}]}), 200
    except Exception as e:
        return jsonify({"error": f"Ismeretlen hiba: {str(e)}"}), 500

def _build_tree(dir_path: Path, depth: int) -> list:
    items = []
    try:
        entries = sorted(dir_path.iterdir(), key=lambda x: (x.is_file(), x.name.lower()))
    except PermissionError:
        return [{"name": "[hozzáférés megtagadva]", "path": str(dir_path), "type": "file"}]
    except FileNotFoundError:
        return []

    for entry in entries:
        if entry.is_dir():
            node = {"name": entry.name, "path": str(entry), "type": "dir"}
            if depth > 0:
                node["children"] = _build_tree(entry, depth - 1)
            items.append(node)
        else:
            items.append({"name": entry.name, "path": str(entry), "type": "file"})
    return items

# 3) Biztos ami biztos: minden válaszra rákerülnek a headerek (hibákra is)
@app.after_request
def add_cors_headers(resp):
    origin = request.headers.get("Origin", "*")
    req_hdrs = request.headers.get("Access-Control-Request-Headers", "Content-Type, Authorization")

    resp.headers["Access-Control-Allow-Origin"] = origin if origin else "*"
    resp.headers["Vary"] = "Origin"
    resp.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
    resp.headers.setdefault("Access-Control-Allow-Headers", req_hdrs)
    resp.headers.setdefault("Access-Control-Allow-Private-Network", "true")
    return resp

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True)