import re
import uuid
import time
from datetime import datetime

import gevent.monkey
gevent.monkey.patch_all()

from flask import Flask, request, Response
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import requests
import urllib3
from google.protobuf.internal.decoder import _DecodeVarint, _DecodeVarint32

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import jwt as pyjwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

try:
    import orjson
    def _jsonify(data, status=200):
        return Response(orjson.dumps(data), status=status, mimetype='application/json')
except ImportError:
    import json
    def _jsonify(data, status=200):
        return Response(json.dumps(data, separators=(',', ':'), ensure_ascii=False), status=status, mimetype='application/json')

app = Flask(__name__)

# ---------- HTTP Session (No Proxy) ----------
session = requests.Session()
adapter = requests.adapters.HTTPAdapter(
    pool_connections=100, pool_maxsize=100, max_retries=0, pool_block=False
)
session.mount('https://', adapter)
session.mount('http://', adapter)

# ---------- AES Keys ----------
AES_KEY = b'4>!?DMF*4U+:T$.4'
AES_IV  = b'tru1*eN!tIC.b}j~'

# ---------- HARDCODED VERSION (Auto-update removed for Vercel stability) ----------
LOGIN_URL = "https://loginbp.ppmainecoonghj.com"
OB_VERSION = "OB56"
CLIENT_VERSION = "1.135.4"
CLIENT_VERSION_CODE = "2019121489"
UNITY_VERSION = "2018.4.12f1"
UNITY_USER_AGENT = f"UnityPlayer/{UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

_OB56_102 = bytes.fromhex(
    "4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162"
)
_OB56_108 = bytes.fromhex(
    "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363db9e9aacf5e31b69bba429f196af2a8d"
    "07fc613241718f7b614109fa3ad737f74ed07d8102719606abe4a08b9535b4edebc820f32a71b5ec6c13691b95ff26dc"
    "3fc04c7b56961743ba398580cc82fe653005f417a05814f4d9a724a4b0c88954c141c765de7ee4833cf72db56cb65b04"
    "1440fbc85cb901eb6a8c391989645e18233d40eb488411d71cda9af027b9746d05a8d4eafa737db9dd4a876eee8ccb5a"
    "7d76ae9ac3c786a2e601bc0ebd50696a34b3b0e0e6ba74b4608cd73b3a513acda9eddc05d23dad74b4840d99e1c7abb7"
    "d880c1519806124ba63aeda42a5658e45b7311d5a7d0e1d1e17c95bb83c9f23c6d5ffa32ef2aa1314084727fff95704f"
    "5194e2f79cd02c5dd5407a31fade65f53246d7f1f2672ebad8ecbd5cef2f55358f20307b80642f2b694bb34bb51a3eeb"
    "f615f9e0dc8157f15adea4fb1187daeaf11141c5f4299bdfebf5da802ffcaa2d2c1dcda0ecba2af2fb95a03a93a60189"
    "508f1d55a3e8759fc12f1589a40be776f941250127a3a4c50cfb3c5272201181c615a479ff73b269f4d0ad427ec9579fe"
    "c714ce46821db1285f3aa6c4ac08c18d209dd1db665c497f24926fb63ffc299236bc12b8b0a8eec7b02fa1bd2a0d163b"
    "52520706a96aeda5b715144ad6f43760ac1b8e64d5513c4eb0a7beb8f1fc45acc92a8f7cee77fee3e3411a94fb81921a"
    "b347a61284d2031899677a0efe11a4fa40a46e53ff3d9e1e333de215eeaab16d8f16885c45f1a11cf28d4fe3d08f58d3"
    "4a0a326bb9bc4374fc5ebf3f8df781630b04d106791397c26a37f891aeb1722b72c3c21789f0753d63d508b2705d62a4b"
    "5671aefae8e902c041dea04bdbf71523a85bbbb3798e162133017d4751665cd1f6f3959dd5d48d7873541b8c0ade5731"
    "e94b8177f6b089"
)

print(f"[+] login_url={LOGIN_URL}  OB={OB_VERSION}  Client={CLIENT_VERSION}")

# ---------- Protobuf Helpers ----------
def encode_varint(value):
    out = []
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def build_payload_from_dict(fields_dict):
    payload = b''
    for key, value in sorted(fields_dict.items()):
        field_num = int(key)
        if isinstance(value, bool):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
        elif isinstance(value, int):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(value)
        elif isinstance(value, str):
            data = value.encode('utf-8')
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data
        elif isinstance(value, bytes):
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(value)) + value
        elif isinstance(value, dict):
            sub = build_payload_from_dict(value)
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(sub)) + sub
        else:
            raise TypeError(f"Unsupported type for field {field_num}")
    return payload

def decode_protobuf(data):
    pos = 0
    length = len(data)
    fields = {}
    while pos < length:
        key, pos = _DecodeVarint(data, pos)
        field_number = key >> 3
        wire_type = key & 7
        if wire_type == 0:
            value, pos = _DecodeVarint(data, pos)
        elif wire_type == 2:
            size, pos = _DecodeVarint32(data, pos)
            raw = data[pos:pos + size]
            pos += size
            try:
                value = decode_protobuf(raw)
            except Exception:
                value = raw
        elif wire_type == 5:
            value = int.from_bytes(data[pos:pos + 4], 'little')
            pos += 4
        elif wire_type == 1:
            value = int.from_bytes(data[pos:pos + 8], 'little')
            pos += 8
        else:
            raise ValueError(f"Unsupported wire type {wire_type}")
        if field_number in fields:
            if not isinstance(fields[field_number], list):
                fields[field_number] = [fields[field_number]]
            fields[field_number].append(value)
        else:
            fields[field_number] = value
    return fields

def build_major_login_payload(open_id, access_token):
    fields = {
        3: str(datetime.now())[:-7],
        4: "free fire",
        5: 2,
        7: f"{CLIENT_VERSION}",
        8: "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)",
        9: "Handheld",
        10: "airtel",
        11: "CarrierDataNetwork",
        12: 1672,
        13: 750,
        14: "338",
        15: "ARMv7 VFPv3 NEON | 2002 | 8",
        16: 3702,
        17: "Mali-G52",
        18: "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8",
        19: f"Google|{uuid.uuid4()}",
        20: "103.145.112.210",
        21: "en",
        22: str(open_id),
        23: "4",
        24: "Handheld",
        25: "samsung SM-E135F",
        26: "BD",
        29: str(access_token),
        30: 1,
        41: "airtel",
        42: "Cellular",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 52037, 61: 5355, 62: 3723, 63: 3, 64: 5483, 65: 52037,
        66: 5483, 67: 52037, 73: 1,
        74: "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
        76: 1,
        77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk",
        78: 3, 79: 2, 81: "64", 83: CLIENT_VERSION_CODE,
        86: "OpenGLES2", 87: 8191, 88: 4,
        90: "Khulna", 91: "D",
        92: 9000, 93: "android",
        94: "KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG",
        95: 111107,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1, 98: 1, 99: "4", 100: "4",
        102: _OB56_102,
        103: 1,
        104: 53792,
        106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.d730388340c30660",
        108: _OB56_108,
    }
    return build_payload_from_dict(fields)

def encrypt_message(plaintext: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return cipher.encrypt(pad(plaintext, AES.block_size))

def strip_major_login_prefix(body: bytes) -> bytes:
    if len(body) <= 64:
        return body
    try:
        d0 = decode_protobuf(body)
        if 8 in d0: return body
    except Exception: pass
    try:
        d64 = decode_protobuf(body[64:])
        if 8 in d64: return body[64:]
    except Exception: pass
    return body[64:]

# ---------- OAuth ----------
OAUTH_HEADERS = {
    "User-Agent": "GarenaMSDK/5.5.0P1(SM-G998B;Android 13;en-US;USA;)",
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "close"
}
OAUTH_PAYLOAD_TEMPLATE = {
    "response_type": "token",
    "client_type": "2",
    "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
    "client_id": "100067"
}

def oauth_guest(uid: str, password: str):
    payload = OAUTH_PAYLOAD_TEMPLATE.copy()
    payload["uid"] = uid
    payload["password"] = password
    try:
        r = session.post(
            "https://100067.connect.garena.com/oauth/guest/token/grant",
            data=payload, headers=OAUTH_HEADERS, timeout=10
        )
    except requests.RequestException as e:
        return None, f"OAuth request error: {e}"

    if r.status_code != 200:
        return None, f"OAuth HTTP {r.status_code}: {r.text[:200]}"
    try:
        j = r.json()
    except ValueError:
        return None, "OAuth invalid JSON"

    open_id = j.get("open_id")
    access_token = j.get("access_token")
    if not open_id or not access_token:
        return None, f"OAuth missing fields: keys={list(j.keys())}"
    return (open_id, access_token), None

# ---------- MajorLogin (Updated with Retry & OB56 Headers) ----------
MAJORLOGIN_HEADERS = {
    "User-Agent": UNITY_USER_AGENT,
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-Ga-Sv": "1789534056",
    "Authorization": "Bearer",
    "X-Ga": "v1 1",
    "ReleaseVersion": OB_VERSION,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": UNITY_VERSION,
}

def major_login(open_id: str, access_token: str):
    if not access_token or not access_token.strip():
        return None, "Missing access_token for MajorLogin"

    plain = build_major_login_payload(open_id, access_token)
    encrypted = encrypt_message(plain)

    headers = MAJORLOGIN_HEADERS.copy()
    headers["X-Ga-Sv"] = str(int(time.time()))
    headers["ReleaseVersion"] = OB_VERSION

    url = LOGIN_URL.rstrip('/') + "/MajorLogin"
    last_error = ""
    
    # ৩ বার চেষ্টা করবে (Vercel এর সাময়িক ব্লক এড়ানোর জন্য)
    for attempt in range(3):
        try:
            r = session.post(url, data=encrypted, headers=headers, verify=False, timeout=15)
            if r.status_code == 200:
                body = strip_major_login_prefix(r.content)
                decoded = decode_protobuf(body)
                
                token = decoded.get(8)
                if isinstance(token, bytes): token = token.decode('utf-8', errors='replace')
                client_url = decoded.get(10)
                if isinstance(client_url, bytes): client_url = client_url.decode('utf-8', errors='replace')
                if client_url and not client_url.startswith(('http://', 'https://')): client_url = 'https://' + client_url

                if token and client_url:
                    return {"jwt": token, "client_url": client_url}, None
                else:
                    last_error = "Missing JWT or client URL (Field 8/10)"
            else:
                last_error = f"HTTP {r.status_code}: {r.content[:150]!r}"
        except requests.RequestException as e:
            last_error = f"Request error: {e}"

        print(f"[!] MajorLogin Attempt {attempt+1} failed: {last_error}")
        time.sleep(1)

    return None, f"MajorLogin failed after 3 attempts: {last_error}"

# ---------- JWT & Response ----------
def decode_jwt(token: str) -> dict:
    if not token:
        return {}
    if HAS_JWT:
        try:
            return pyjwt.decode(token, options={"verify_signature": False})
        except Exception:
            pass
    try:
        import base64, json as _json
        parts = token.split('.')
        if len(parts) >= 2:
            padded = parts[1] + '=' * (-len(parts[1]) % 4)
            return _json.loads(base64.urlsafe_b64decode(padded).decode('utf-8'))
    except Exception:
        pass
    return {}

def _build_response(open_id, access_token, jwt_token):
    decoded = decode_jwt(jwt_token)
    platform_raw = decoded.get("external_type")
    try: platform = int(platform_raw) if platform_raw is not None else None
    except (TypeError, ValueError): platform = platform_raw

    return {
        "account_id": decoded.get("account_id"),
        "account_name": decoded.get("nickname"),
        "open_id": open_id,
        "access_token": access_token,
        "platform": platform,
        "region": decoded.get("lock_region"),
        "status": "success",
        "token": jwt_token,
    }

def full_login(uid: str, password: str):
    creds, err = oauth_guest(uid, password)
    if err: return None, err
    open_id, access_token = creds
    ml, err = major_login(open_id, access_token)
    if err: return None, err
    return _build_response(open_id, access_token, ml["jwt"]), None

# ---------- Routes ----------
@app.route('/siam-jwt', methods=['GET'])
@app.route('/login', methods=['GET'])
def route_login():
    uid = request.args.get('uid')
    password = request.args.get('password')
    if not uid or not password:
        return _jsonify({"status": "failed", "message": "Missing uid or password"}, 400)
    result, err = full_login(uid, password)
    if err: return _jsonify({"status": "failed", "message": err}, 400)
    return _jsonify(result)

@app.route('/token', methods=['POST'])
def route_token():
    # TYNEX bot (token_farmer.py) POSTs JSON here: {"uid","password","region","info"}.
    # Accept JSON body, form body, or query string so any caller shape works.
    data = request.get_json(silent=True) or {}
    uid = data.get('uid') or request.form.get('uid') or request.args.get('uid')
    password = data.get('password') or request.form.get('password') or request.args.get('password')
    if not uid or not password:
        return _jsonify({"status": "failed", "message": "Missing uid or password", "token": None}, 400)
    result, err = full_login(str(uid), str(password))
    if err:
        return _jsonify({"status": "failed", "message": err, "token": None}, 400)
    return _jsonify(result)   # includes "token": <jwt> — matches what the bot looks for

@app.route('/access-jwt', methods=['GET'])
def route_access_jwt():
    access_token = request.args.get('access_token')
    open_id = request.args.get('open_id')
    if not access_token: return _jsonify({"status": "failed", "message": "Missing access_token"}, 400)
    if not open_id: return _jsonify({"status": "failed", "message": "Missing open_id"}, 400)
    ml, err = major_login(open_id, access_token)
    if err: return _jsonify({"status": "failed", "message": err}, 400)
    return _jsonify(_build_response(open_id, access_token, ml["jwt"]))

@app.route('/version', methods=['GET'])
def route_version():
    return _jsonify({"login_url": LOGIN_URL, "ob_version": OB_VERSION, "client_version": CLIENT_VERSION})

@app.route('/', methods=['GET'])
@app.route('/health', methods=['GET'])
def route_health():
    return _jsonify({"status": "ok", "login_url": LOGIN_URL, "ob_version": OB_VERSION, "client_version": CLIENT_VERSION, "jwt_decode": HAS_JWT})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=1080, debug=False)