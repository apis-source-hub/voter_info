# api/index.py
# ECI Voter Search API — Vercel Deployment
# GET /voterinfo?voterid=XXXXXXXX
# Credit: alam_web_master

import base64
import json
import os
import time
import traceback
import requests
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = Flask(__name__)

BASE = "https://gateway-voters.eci.gov.in"
CAPTCHA_SOLVER_URL = "https://chaptcha-murex.vercel.app/solve"
MAX_RETRIES = 3
DEBUG = os.environ.get("DEBUG", "1") == "1"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Mobile Safari/537.36",
    "Accept": "application/json, text/plain, */*",
    "Content-Type": "application/json",
    "applicationName": "ELECTORAL-SEARCH",
    "appName": "ELECTORAL-SEARCH",
    "channelidobo": "ELECTORAL-SEARCH",
    "Origin": "https://electoralsearch.eci.gov.in",
    "Referer": "https://electoralsearch.eci.gov.in/",
}

PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArb7++BxL/YN8OIln+6FL
9Gnw5DNmQ/VFZXss+J+TuQyJc891JbqbijxYQNEin2c2u+CnpXpoGQ/1gUSzDMJe
NS3sNSlIUykp2dt7xIm/cmV4sZ/c769vCxVRosMfRaZJnBAah+m1X26lEhnOo0wp
AB9Txr8RIyBe6h7PiQWykeJeh6UacOBBX28kgkq7+vJhW8HgB38lt32XRocznRYw
S9LqR7ZweFmQhTr1+EGrqiEKCOCxMYgHR2SQckb96hZ9kWzfzeun4bUO5oXKJciL
kiS1IgKieADEvYLgu129ZIpn1H+8H+8ikNNVETqEDDMtqcQcQmWppJvcWHaXAs+f
8QIDAQAB
-----END PUBLIC KEY-----"""

PO = "SFfIO0YsOlOKawZe855n97lc4tcPkj7WWsi38yNWpalLBLZzQdkqHWYbZ0=GhSJk2raUo"
PO_SLICE = PO[15:59]


# ─────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────
def log(*args):
    if DEBUG:
        print("[voterinfo]", *args, flush=True)


def load_pub():
    return serialization.load_pem_public_key(PUBLIC_KEY_PEM.encode())


def b64decode_padded(s: str) -> bytes:
    s = str(s).strip()
    return base64.b64decode(s + "=" * ((-len(s)) % 4))


def _normalize_aes_key(raw: bytes) -> bytes:
    """Make any key length valid for AESGCM (16/24/32)."""
    if len(raw) in (16, 24, 32):
        return raw
    if len(raw) > 32:
        return raw[:32]
    # Pad with zeros up to the next valid size
    for size in (16, 24, 32):
        if len(raw) <= size:
            return raw.ljust(size, b"\0")
    return raw[:32]


def encrypt_body(obj: dict) -> dict:
    pub = load_pub()
    aes_key = os.urandom(32)
    iv = os.urandom(12)
    pt = json.dumps(obj, separators=(",", ":")).encode()
    ct = AESGCM(aes_key).encrypt(iv, pt, None)
    enc_key = pub.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "encryptedPayload": base64.b64encode(ct).decode(),
        "encryptedKey": base64.b64encode(enc_key).decode(),
        "iv": base64.b64encode(iv).decode(),
    }


def decrypt_with_po(data_b64: str):
    try:
        raw = b64decode_padded(data_b64)
        if len(raw) < 28:
            log("decrypt: raw too short", len(raw))
            return None
        key = _normalize_aes_key(b64decode_padded(PO_SLICE))
        log("decrypt: raw_len=", len(raw), "key_len=", len(key))
        return AESGCM(key).decrypt(raw[:12], raw[12:], None)
    except Exception as e:
        log("decrypt failed:", repr(e))
        return None


def _extract_solver_text(data) -> str:
    """Handle multiple possible solver response shapes."""
    if isinstance(data, str):
        return data.strip()
    if not isinstance(data, dict):
        return ""
    if data.get("ok") is False:
        return ""
    for k in ("text", "result", "captcha", "solution", "answer", "value"):
        v = data.get(k)
        if v:
            return str(v).strip()
    return ""


def solve_captcha_api(img_b64: str, length: int = None) -> str:
    payload = {
        "image": img_b64,
        "charset": "alnum",
        "min_len": 4,
        "max_len": 8,
    }
    if length:
        payload["length"] = length
    try:
        r = requests.post(CAPTCHA_SOLVER_URL, json=payload, timeout=20)
        log("solver status:", r.status_code)
        log("solver body:", r.text[:300])
        if r.status_code != 200:
            return ""
        try:
            data = r.json()
        except Exception:
            return r.text.strip()
        return _extract_solver_text(data)
    except Exception as e:
        log("solver error:", repr(e))
        return ""


def fetch_and_solve_captcha():
    # Step 1: fetch captcha
    try:
        r = requests.get(
            f"{BASE}/api/v1/captcha-service/getCaptcha/sir",
            headers=HEADERS,
            timeout=10,
        )
        log("captcha fetch status:", r.status_code)
        log("captcha fetch body[:300]:", r.text[:300])
        r.raise_for_status()
        data_b64 = r.json().get("data") or ""
    except Exception as e:
        log("captcha fetch error:", repr(e))
        return None, None

    if not data_b64:
        log("captcha fetch: empty data field")
        return None, None

    # Step 2: decrypt
    pt = decrypt_with_po(data_b64)
    if not pt:
        log("captcha decrypt failed")
        return None, None

    try:
        obj = json.loads(pt.decode())
    except Exception as e:
        log("captcha JSON parse error:", repr(e), "pt[:200]:", pt[:200])
        return None, None

    captcha_id = obj.get("id")
    img_b64 = obj.get("captcha") or ""
    if "," in img_b64:
        img_b64 = img_b64.split(",", 1)[1]
    log("captcha id:", captcha_id, "img_len:", len(img_b64))

    if not captcha_id or not img_b64:
        log("captcha: missing id or image")
        return None, None

    # Step 3: solve
    captcha_text = solve_captcha_api(img_b64)
    if not captcha_text:
        log("captcha solver returned empty")
        return None, None

    log("captcha solved:", captcha_text)
    return captcha_id, captcha_text


def search_epic(epic: str) -> dict:
    """Try up to MAX_RETRIES. Returns dict with success/data/attempts."""
    last_error = "Failed after retries (captcha/network). Try again."
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            log(f"attempt {attempt}: fetching captcha")
            captcha_id, captcha_text = fetch_and_solve_captcha()
            if not captcha_id or not captcha_text:
                last_error = "Captcha fetch/solve failed."
                continue

            payload = {
                "epicNumber": epic,
                "captchaId": captcha_id,
                "captchaData": captcha_text,
                "securityKey": "na",
            }
            body = encrypt_body(payload)

            log(f"attempt {attempt}: posting search")
            r = requests.post(
                f"{BASE}/api/v1/elastic/search-by-epic-from-national-display-v1",
                headers=HEADERS,
                json=body,
                timeout=15,
            )
            log("search status:", r.status_code)
            log("search body[:400]:", r.text[:400])

            if r.status_code == 400:
                last_error = "Search rejected (likely wrong captcha)."
                time.sleep(0.6)
                continue
            if r.status_code != 200:
                last_error = f"Search HTTP {r.status_code}"
                continue

            data = r.json()
            if isinstance(data, list) and data:
                return {
                    "success": True,
                    "attempts": attempt,
                    "raw": data,
                }
            return {
                "success": False,
                "attempts": attempt,
                "error": "No record found for this EPIC number.",
            }
        except Exception as e:
            log(f"attempt {attempt} exception:", repr(e))
            log(traceback.format_exc())
            last_error = f"Exception: {e}"
            continue

    return {
        "success": False,
        "attempts": MAX_RETRIES,
        "error": last_error,
    }


def parse_voter_record(raw_list):
    if not raw_list or not isinstance(raw_list, list):
        return None
    try:
        content = raw_list[0].get("content", {})
        return {
            "epic": content.get("epicNumber"),
            "name": content.get("fullName"),
            "name_local": content.get("fullNameL1"),
            "relation_type": content.get("relationType"),
            "relation_name": content.get("relationName"),
            "relative_full_name": content.get("relativeFullName"),
            "age": content.get("age"),
            "gender": content.get("gender"),
            "address": content.get("buildingAddress"),
            "assembly": content.get("asmblyName"),
            "assembly_no": content.get("acNumber"),
            "district": content.get("districtValue"),
            "state": content.get("stateName"),
            "part_no": content.get("partNumber"),
            "serial_no": content.get("partSerialNumber"),
            "polling_station": content.get("psbuildingName"),
            "room": content.get("psRoomDetails"),
            "gps": content.get("partLatLong"),
            "status": "Active" if content.get("isActive") else "Inactive",
        }
    except Exception:
        return None


# ─────────────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────────────
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "ok": True,
        "name": "ECI Voter Search API",
        "credit": "alam_web_master",
        "endpoints": {
            "voterinfo": "GET /voterinfo?voterid=XXXXXXXX",
            "health": "GET /health",
            "debug": "GET /debug",
        },
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "service": "voter-info", "time": int(time.time())})


@app.route("/debug", methods=["GET"])
def debug():
    """Runs the captcha pipeline once and returns the trace."""
    trace = {}
    try:
        r = requests.get(
            f"{BASE}/api/v1/captcha-service/getCaptcha/sir",
            headers=HEADERS,
            timeout=10,
        )
        trace["captcha_fetch_status"] = r.status_code
        trace["captcha_fetch_body"] = r.text[:500]
        data_b64 = r.json().get("data") if r.status_code == 200 else ""
    except Exception as e:
        return jsonify({"ok": False, "stage": "fetch", "error": repr(e)}), 502

    if not data_b64:
        return jsonify({"ok": False, "stage": "fetch", "trace": trace}), 502

    pt = decrypt_with_po(data_b64)
    if not pt:
        trace["data_b64_len"] = len(data_b64)
        trace["data_b64_prefix"] = data_b64[:80]
        return jsonify({"ok": False, "stage": "decrypt", "trace": trace}), 502

    try:
        obj = json.loads(pt.decode())
    except Exception as e:
        return jsonify({"ok": False, "stage": "json", "error": repr(e)}), 502

    captcha_id = obj.get("id")
    img_b64 = obj.get("captcha") or ""
    if "," in img_b64:
        img_b64 = img_b64.split(",", 1)[1]
    trace["captcha_id"] = captcha_id
    trace["img_len"] = len(img_b64)

    # Try solver
    try:
        sr = requests.post(
            CAPTCHA_SOLVER_URL,
            json={"image": img_b64, "charset": "alnum", "min_len": 4, "max_len": 8},
            timeout=20,
        )
        trace["solver_status"] = sr.status_code
        trace["solver_body"] = sr.text[:500]
        try:
            sdata = sr.json()
        except Exception:
            sdata = sr.text
        text = _extract_solver_text(sdata)
        trace["solver_text"] = text
    except Exception as e:
        return jsonify({"ok": False, "stage": "solver", "error": repr(e), "trace": trace}), 502

    return jsonify({"ok": bool(text), "stage": "done", "trace": trace})


@app.route("/voterinfo", methods=["GET"])
def voterinfo():
    voterid = (
        request.args.get("voterid")
        or request.args.get("epic")
        or request.args.get("id")
        or ""
    ).upper().strip()

    if not voterid:
        return jsonify({
            "success": False,
            "error": "voterid parameter is required",
            "example": "/voterinfo?voterid=ZJJ2263770",
        }), 400

    if len(voterid) < 6 or len(voterid) > 20:
        return jsonify({
            "success": False,
            "error": "Invalid voterid format",
        }), 400

    t0 = time.time()
    result = search_epic(voterid)
    elapsed_ms = int((time.time() - t0) * 1000)

    if not result["success"]:
        return jsonify({
            "success": False,
            "voterid": voterid,
            "attempts": result.get("attempts"),
            "elapsed_ms": elapsed_ms,
            "error": result.get("error", "Unknown error"),
        }), 502

    parsed = parse_voter_record(result["raw"])

    return jsonify({
        "success": True,
        "voterid": voterid,
        "attempts": result["attempts"],
        "elapsed_ms": elapsed_ms,
        "parsed": parsed,
        "data": result["raw"],
        "credit": "alam_web_master",
    }), 200


# Vercel/WSGI entry (some platforms need it)
application = app

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
