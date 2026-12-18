"""
================================================
  TYNEX | Free Fire Fast OB56 JWT API
  Authentication : UID : PASSWORD
  Developer      : TYNEX
================================================
"""

import os
import re
import time
import json
import base64
import threading
from typing import Any, Dict, Optional, Tuple

import httpx
from flask import Flask, request, jsonify
from flask_cors import CORS
from Crypto.Cipher import AES


# ============================================================
#  PART 1 — SETTINGS & OB56 CONFIGURATION
# ============================================================

DEVELOPER = "TYNEX"
SERVICE_NAME = "TYNEX Fast OB56 JWT API"
API_KEY = os.environ.get("API_KEY", "")  # চাইলে "tynex" দিতে পারেন

# Verified OB56 (1.135.3) AES Key & IV
MAIN_KEY = b"4>!?DMF*4U+:T$.4"
MAIN_IV = b"tru1*eN!tIC.b}j~"

RELEASE_VERSION = "OB56"
APP_VERSION = "1.135.3"
APP_VERSION_CODE = "2019121489"
SIGNATURE_MD5 = "7428b253defc164018c604a1ebbfebdf"
LOGIN_HOST = "https://loginbp.ppmainecoonghj.com"

CLIENT_ID = "100067"
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
OAUTH_URL = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"

USER_AGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
PROFILE_AGENT = "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)"
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")

# সিঙ্গেল হাই-স্পিড HTTP পুল (Keep-Alive + শর্ট টাইমআউট)
_http = httpx.Client(
    limits=httpx.Limits(max_keepalive_connections=40, max_connections=100),
    timeout=httpx.Timeout(6.0, connect=2.5),
    verify=False,
)

# ফাস্ট ইন-মেমোরি টোকেন ক্যাশ
TOKEN_CACHE: Dict[str, Dict[str, Any]] = {}
CACHE_LOCK = threading.Lock()
MAX_CACHE_ITEMS = 1000


# ============================================================
#  PART 2 — FLASK APP
# ============================================================

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json"):
    app.json.sort_keys = False
    app.json.ensure_ascii = False
CORS(app)


# ============================================================
#  PART 3 — CRYPTO & PROTOBUF HELPERS
# ============================================================

def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    pad_len = 16 - (len(plaintext) % 16)
    return AES.new(key, AES.MODE_CBC, iv).encrypt(plaintext + bytes([pad_len] * pad_len))


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(ciphertext) < 16 or len(ciphertext) % 16 != 0:
        return b""
    try:
        dec = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
        pad_len = dec[-1]
        if 1 <= pad_len <= 16 and all(b == pad_len for b in dec[-pad_len:]):
            return dec[:-pad_len]
    except Exception:
        pass
    return b""


def encode_varint(value: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            chunk |= 0x80
        buf.append(chunk)
        if not value:
            break
    return bytes(buf)


def pack_pb(fields: Dict[int, Any]) -> bytes:
    out = bytearray()
    for fid in sorted(fields):
        val = fields[fid]
        if isinstance(val, bool):
            val = int(val)
        if isinstance(val, int):
            out.extend(encode_varint((fid << 3) | 0))
            out.extend(encode_varint(val))
        elif isinstance(val, str):
            raw = val.encode("utf-8")
            out.extend(encode_varint((fid << 3) | 2))
            out.extend(encode_varint(len(raw)))
            out.extend(raw)
        elif isinstance(val, (bytes, bytearray)):
            raw = bytes(val)
            out.extend(encode_varint((fid << 3) | 2))
            out.extend(encode_varint(len(raw)))
            out.extend(raw)
    return bytes(out)


def decode_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    result = shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            return None, pos
    return None, pos


def parse_proto_fields(buf: bytes, strict: bool = False) -> Dict[int, Any]:
    fields: Dict[int, Any] = {}
    pos, limit = 0, len(buf)
    while pos < limit:
        tag, pos = decode_varint(buf, pos)
        if tag is None:
            return {} if strict else fields
        wtype, fn = tag & 0x07, tag >> 3
        if fn == 0:
            return {} if strict else fields
        if wtype == 0:
            val, pos = decode_varint(buf, pos)
            if val is None:
                return {} if strict else fields
            fields[fn] = val
        elif wtype == 1:
            if pos + 8 > limit:
                return {} if strict else fields
            pos += 8
        elif wtype == 2:
            ln, pos = decode_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > limit:
                return {} if strict else fields
            fields[fn] = buf[pos : pos + ln]
            pos += ln
        elif wtype == 5:
            if pos + 4 > limit:
                return {} if strict else fields
            pos += 4
        else:
            return {} if strict else fields
    return fields


def decode_jwt_claims(token: str) -> Dict[str, Any]:
    try:
        p = token.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


def try_parse_login_res(data: bytes) -> Optional[Dict[str, Any]]:
    if not data:
        return None
    f = parse_proto_fields(data, strict=True)
    if not f:
        return None
    tok_b = f.get(8)
    tok = tok_b.decode("utf-8", "ignore") if isinstance(tok_b, bytes) else ""
    if not tok.startswith("eyJ"):
        return None

    def _s(k: int) -> str:
        v = f.get(k)
        return v.decode("utf-8", "ignore") if isinstance(v, bytes) else ""

    acc_id = f.get(1)
    return {
        "accountId": str(acc_id) if isinstance(acc_id, int) else "",
        "lockRegion": _s(2),
        "notiRegion": _s(3),
        "serverUrl": _s(10),
        "token": tok,
    }


def extract_login_res(raw: bytes) -> Dict[str, Any]:
    # সাধারণত ৬৪ বাইটের পর থেকেই LoginRes থাকে—তাই আগে 64 চেক
    for chunk in (raw, aes_cbc_decrypt(MAIN_KEY, MAIN_IV, raw)):
        if not chunk:
            continue
        for start in (64, 0):
            if start < len(chunk):
                parsed = try_parse_login_res(chunk[start:])
                if parsed:
                    return parsed

        m = JWT_RE.search(chunk)
        if m:
            tok_str = m.group(0).decode("utf-8", "ignore")
            claims = decode_jwt_claims(tok_str)
            return {
                "accountId": str(claims.get("account_id", "")),
                "lockRegion": str(claims.get("lock_region", "")),
                "notiRegion": str(claims.get("noti_region", "")),
                "serverUrl": "",
                "token": tok_str,
            }

    raise RuntimeError(f"Could not parse LoginRes (len={len(raw)})")


# ============================================================
#  PART 4 — FAST PROFILE INFO (SINGLE CALL)
# ============================================================

def _get_profile_url(region: str, server_url: str = "") -> str:
    su = (server_url or "").strip().rstrip("/")
    if su and "." in su:
        return (su if su.startswith("http") else f"https://{su}") + "/GetPlayerPersonalShow"
    reg = (region or "").upper()
    if reg == "IND":
        return "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"
    if reg in {"BR", "US", "SAC", "NA"}:
        return "https://client.us.freefiremobile.com/GetPlayerPersonalShow"
    return "https://clientbp.ppmainecoonghj.com/GetPlayerPersonalShow"


def fetch_player_profile(
    real_uid: str, jwt_token: str, region: str, server_url: str = ""
) -> Tuple[str, Optional[int]]:
    if not real_uid or not str(real_uid).isdigit() or not jwt_token:
        return "", None

    try:
        req_proto = b"\x08" + encode_varint(int(real_uid)) + b"\x10\x01"
        encrypted_req = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, req_proto)
        resp = _http.post(
            _get_profile_url(region, server_url),
            data=encrypted_req,
            headers={
                "User-Agent": PROFILE_AGENT,
                "Authorization": f"Bearer {jwt_token}",
                "Content-Type": "application/x-www-form-urlencoded",
                "X-GA": "v1 1",
                "ReleaseVersion": RELEASE_VERSION,
            },
            timeout=httpx.Timeout(2.5, connect=1.5),
        )
        if resp.status_code != 200 or not resp.content:
            return "", None

        acc_raw = parse_proto_fields(resp.content).get(1)
        if not isinstance(acc_raw, bytes):
            return "", None

        basic = parse_proto_fields(acc_raw)
        nick_raw = basic.get(3)
        level_raw = basic.get(6)
        nickname = nick_raw.decode("utf-8", "ignore") if isinstance(nick_raw, bytes) else ""
        level = int(level_raw) if isinstance(level_raw, int) else None
        return nickname, level
    except Exception:
        return "", None


# ============================================================
#  PART 5 — OAUTH + MAJOR LOGIN + CACHE
# ============================================================

def get_access_token(uid: str, password: str) -> Tuple[str, str]:
    payload = (
        f"uid={uid}&password={password}"
        f"&response_type=token&client_type=2"
        f"&client_secret={CLIENT_SECRET}"
        f"&client_id={CLIENT_ID}"
    )
    resp = _http.post(
        OAUTH_URL,
        data=payload,
        headers={
            "User-Agent": USER_AGENT,
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    data = resp.json()
    return str(data.get("access_token", "0")), str(data.get("open_id", "0"))


def generate_jwt_token(
    uid: str,
    password: str,
    region_hint: str = "BD",
    with_info: bool = True,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    cache_key = f"{uid}:{region_hint}"
    now = int(time.time())

    if not force_refresh:
        with CACHE_LOCK:
            cached = TOKEN_CACHE.get(cache_key)
            if cached and cached["exp"] - now > 120:
                if not with_info or cached["data"].get("level") is not None or cached["data"].get("nickname"):
                    out = dict(cached["data"])
                    out["time"] = "⚡ 0.00s (cached)"
                    return out

    start_time = time.time()
    access_token, open_id = get_access_token(uid, password)
    if access_token == "0" or open_id == "0":
        raise ValueError("Invalid UID or Password — access token not received")

    proto_bytes = pack_pb({
        7: APP_VERSION,
        22: open_id,
        23: "4",
        26: (region_hint or "BD").upper(),
        29: access_token,
        30: 1,
        57: SIGNATURE_MD5,
        83: APP_VERSION_CODE,
        93: "android",
        99: "4",
    })
    encrypted_payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)

    resp = _http.post(
        f"{LOGIN_HOST}/MajorLogin",
        data=encrypted_payload,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "X-GA-SV": str(int(time.time())),
            "Authorization": "Bearer",
            "X-GA": "v1 1",
            "ReleaseVersion": RELEASE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": "2018.4.12f1",
            "PlAy_VeR": APP_VERSION,
            "Ob_VeR": RELEASE_VERSION,
        },
    )
    if resp.status_code not in (200, 201) or not resp.content:
        raise RuntimeError(f"MajorLogin HTTP {resp.status_code}")

    msg = extract_login_res(resp.content)
    real_uid = str(msg.get("accountId", ""))
    jwt_token = str(msg.get("token", ""))
    region = str(msg.get("lockRegion") or msg.get("notiRegion") or "")
    server_url = str(msg.get("serverUrl") or "")

    nickname, level = ("", None)
    if with_info:
        nickname, level = fetch_player_profile(real_uid, jwt_token, region, server_url=server_url)

    elapsed = time.time() - start_time
    result = {
        "status": "✅ success",
        "developer": f"👑 {DEVELOPER}",
        "time": f"⚡ {elapsed:.2f}s",
        "region": f"🌍 {region}" if region else "",
        "level": level,
        "nickname": nickname,
        "real_uid": real_uid,
        "open_id": open_id,
        "access_token": access_token,
        "token": jwt_token,
    }

    exp = int(decode_jwt_claims(jwt_token).get("exp", now + 14400))
    with CACHE_LOCK:
        if len(TOKEN_CACHE) >= MAX_CACHE_ITEMS:
            TOKEN_CACHE.pop(next(iter(TOKEN_CACHE)))
        TOKEN_CACHE[cache_key] = {"exp": exp, "data": result}

    return result


# ============================================================
#  PART 6 — ROUTES
# ============================================================

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "status": "🟢 online",
        "service": f"🔥 {SERVICE_NAME}",
        "developer": f"👑 {DEVELOPER}",
        "version": f"🎮 {RELEASE_VERSION} ({APP_VERSION})",
        "endpoint": "/token?uid=UID&password=PASS",
        "fast_mode": "/token?uid=UID&password=PASS&info=0",
    }), 200


@app.route("/token", methods=["GET", "POST"])
def token_route():
    body = request.get_json(silent=True) or {}

    if API_KEY:
        provided_key = request.args.get("key") or request.headers.get("X-API-Key") or body.get("key")
        if provided_key != API_KEY:
            return jsonify({
                "status": "❌ error",
                "developer": f"👑 {DEVELOPER}",
                "error": "🔒 Invalid API Key",
            }), 403

    uid = str(request.args.get("uid") or body.get("uid") or "").strip()
    password = str(request.args.get("password") or body.get("password") or "").strip()
    region = str(request.args.get("region") or body.get("region") or "BD").strip().upper()
    with_info = str(request.args.get("info") or body.get("info") or "1").lower() not in {"0", "false", "no"}
    force_refresh = str(request.args.get("refresh") or body.get("refresh") or "").lower() in {"1", "true", "yes"}

    if not uid or not password:
        return jsonify({
            "status": "❌ error",
            "developer": f"👑 {DEVELOPER}",
            "error": "⚠️ Both uid and password parameters are required",
        }), 400

    try:
        token_data = generate_jwt_token(
            uid, password, region_hint=region, with_info=with_info, force_refresh=force_refresh
        )
        return jsonify(token_data), 200
    except ValueError as exc:
        return jsonify({
            "status": "❌ error",
            "developer": f"👑 {DEVELOPER}",
            "error": str(exc),
        }), 400
    except Exception as exc:
        return jsonify({
            "status": "❌ error",
            "developer": f"👑 {DEVELOPER}",
            "error": f"Failed to generate token: {str(exc)}",
        }), 502


# ============================================================
#  ENTRY POINT
# ============================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5002))
    app.run(host="0.0.0.0", port=port, debug=False)