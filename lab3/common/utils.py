import base64
import functools
import hashlib
import json
import os
import sys
import threading
from datetime import datetime, timezone

import requests
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from flask import jsonify, request

_LAB2_CANDIDATES = [
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "lab2", "blockcipher")),
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "lab2")),
]
for _p in _LAB2_CANDIDATES:
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from blockcipher import decrypt_bytes, encrypt_bytes  # noqa: E402

HTTP_TIMEOUT = 30
MANDATORY_ALG = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}

KEY_LENGTHS = {
    "AES-128": 16,
    "AES-192": 24,
    "AES-256": 32,
    "DES": 8,
    "3DES": 24,
    "VIGENERE-BIN": 16,
}


class LogBook:
    """Közös naplózó a konzolra és a GET /log végpontra."""

    def __init__(self, actor_id: str):
        self.actor_id = actor_id
        self.lines: list[str] = []
        self.lock = threading.Lock()

    def add(self, event: str, session_id: str = "-"):
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        line = f"{ts}\t{self.actor_id}\t{session_id}\t{event}"
        with self.lock:
            self.lines.append(line)
        print(line, flush=True)

    def text(self) -> str:
        with self.lock:
            return "\n".join(self.lines) + ("\n" if self.lines else "")


def require_token(expected_token: str):
    """X-Control-Token ellenőrző dekorátor a /control/* és /log végpontokhoz."""

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            if request.headers.get("X-Control-Token") != expected_token:
                return jsonify(error="unauthorized"), 401
            return fn(*args, **kwargs)

        return wrapper

    return decorator


# ---------- RSA-2048 & RSA-OAEP-SHA256 ----------

def int_to_b64(val: int) -> str:
    length = (val.bit_length() + 7) // 8
    return base64.b64encode(val.to_bytes(length, "big")).decode("ascii")


def b64_to_int(b64_str: str) -> int:
    return int.from_bytes(base64.b64decode(b64_str), "big")


def generate_keypair(bits: int = 2048):
    return RSA.generate(bits, e=65537)


def export_pubkey(key) -> dict:
    pub = key.publickey()
    return {"n": int_to_b64(pub.n), "e": int_to_b64(pub.e)}


def import_pubkey(pub: dict):
    return RSA.construct((b64_to_int(pub["n"]), b64_to_int(pub["e"])))


def rsa_encrypt(pubkey_obj, data: bytes) -> bytes:
    cipher = PKCS1_OAEP.new(pubkey_obj, hashAlgo=SHA256)
    return cipher.encrypt(data)


def rsa_decrypt(privkey_obj, data: bytes) -> bytes:
    cipher = PKCS1_OAEP.new(privkey_obj, hashAlgo=SHA256)
    return cipher.decrypt(data)


# ---------- Kulcslevezetés és szimmetrikus üzenettitkosítás ----------

def derive_key(key_a: bytes, key_b: bytes, cipher_name: str) -> bytes:
    if cipher_name not in KEY_LENGTHS:
        raise ValueError(f"Ismeretlen algoritmus: {cipher_name}")
    digest = hashlib.sha256(key_a + key_b).digest()
    return digest[: KEY_LENGTHS[cipher_name]]


def _cipher_cfg(key: bytes, algo: dict, iv) -> dict:
    return {
        "blocksize": algo["blocksize"],
        "cipher": algo["cipher"],
        "key": key,
        "mode": algo["mode"],
        "iv": iv,
        "padding": algo["padding"],
    }


def encrypt_message(key: bytes, algo: dict, plaintext: str) -> str:
    data = plaintext.encode("utf-8")
    if algo["mode"] == "ECB":
        blob = encrypt_bytes(data, _cipher_cfg(key, algo, None))
    else:
        iv = os.urandom(algo["blocksize"])
        ct = encrypt_bytes(data, _cipher_cfg(key, algo, iv))
        blob = iv + ct
    return base64.b64encode(blob).decode("ascii")


def decrypt_message(key: bytes, algo: dict, payload_b64: str) -> str:
    blob = base64.b64decode(payload_b64)
    if algo["mode"] == "ECB":
        pt = decrypt_bytes(blob, _cipher_cfg(key, algo, None))
    else:
        bs = algo["blocksize"]
        iv, ct = blob[:bs], blob[bs:]
        pt = decrypt_bytes(ct, _cipher_cfg(key, algo, iv))
    return pt.decode("utf-8")


# ---------- Boríték, algoritmusválasztás és HTTP segédek ----------

def make_envelope(msg_type: str, sender: str, recipient: str, session_id: str, payload: str) -> dict:
    return {
        "type": msg_type,
        "from": sender,
        "to": recipient,
        "session_id": session_id,
        "payload": payload,
    }


def b64_json(obj) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


def parse_b64_json(payload_b64: str):
    return json.loads(base64.b64decode(payload_b64).decode("utf-8"))


def normalize_alg(alg: dict) -> dict:
    return {
        "cipher": alg.get("cipher"),
        "blocksize": alg.get("blocksize"),
        "mode": alg.get("mode"),
        "padding": alg.get("padding"),
    }


def choose_algorithm(initiator_list: list[dict], responder_list: list[dict]) -> dict | None:
    resp_norm = [normalize_alg(b) for b in responder_list if isinstance(b, dict)]
    for a in initiator_list:
        if isinstance(a, dict):
            cand = normalize_alg(a)
            if cand in resp_norm:
                return cand
    return None


def post_json(url: str, data: dict, log: LogBook | None = None, sid: str = "-"):
    try:
        return requests.post(url, json=data, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        if log:
            log.add(f"HTTP POST failed ({url}): {exc}", sid)
        return None


def get_json(url: str, log: LogBook | None = None, sid: str = "-") -> dict | None:
    try:
        r = requests.get(url, timeout=HTTP_TIMEOUT)
        if r.status_code == 200:
            data = r.json()
            if log:
                log.add(f"HTTP GET {url} -> ok", sid)
            return data
        if log:
            log.add(f"HTTP GET {url} -> {r.status_code}", sid)
    except requests.RequestException as exc:
        if log:
            log.add(f"HTTP GET failed ({url}): {exc}", sid)
    return None