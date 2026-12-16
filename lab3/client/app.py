import base64
import json
import os
import re
import sys
import threading

from flask import Flask, Response, jsonify, request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from common import utils as u  # noqa: E402

# kornyezeti valtozok es regularis kifejezesek formatum ellenorzeshez
CLIENT_ID = os.environ.get("CLIENT_ID", "azim0000-1")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://localhost:9001").rstrip("/")
CONTROL_TOKEN = os.environ.get("CONTROL_TOKEN", "titok")
TRANSFER_RE = re.compile(r"^OSSZEG=(\d{9});TOKEN=([0-9a-fA-F]{16});MEGJEGYZES=(.*)$", re.DOTALL)

app = Flask(__name__) # webszerver
log = u.LogBook(CLIENT_ID) # naplozo
lock = threading.Lock() # szallbiztonsag miatt lock 
sessions: dict[str, dict] = {} # futo munkameneteket tarolo session szotar 


def _load_algs(raw=None) -> list[dict]:
    items = json.loads(raw) if isinstance(raw, str) else (raw or [])
    algs = [u.normalize_alg(a) for a in items if isinstance(a, dict)]
    if u.MANDATORY_ALG not in algs:
        algs.append(dict(u.MANDATORY_ALG))
    return algs


state = {
    "keyserver": os.environ.get("KEYSERVER_URL", "http://localhost:8000").rstrip("/"),
    "algorithms": _load_algs(os.environ.get("ALGORITHMS")),
    "rsa": None,
}

# uj 2048 bites RSA kulcspar generalasa - nyilvanos kulcs naplozasa es klens regisztralasa
def register():
    state["rsa"] = u.generate_keypair()
    state["algorithms"] = _load_algs(state["algorithms"])
    pub = u.export_pubkey(state["rsa"])
    log.add(f"KEYGEN RSA-2048 n_prefix={pub['n'][:16]}...")
    u.post_json(f"{state['keyserver']}/register", {"client_id": CLIENT_ID, "url": PUBLIC_URL, "pubkey": pub}, log)
    log.add(f"REGISTER self at {state['keyserver']}")

# szabvanyos JSON boritek - > elkuldi a cimzett indbox vegpontjara es naplozza a kuldest
def send_env(url: str, mtype: str, to_id: str, sid: str, payload: str):
    u.post_json(f"{url.rstrip('/')}/inbox", u.make_envelope(mtype, CLIENT_ID, to_id, sid, payload), log, sid)
    log.add(f"SEND {mtype} -> {to_id}", sid)


@app.post("/control/configure")
@u.require_token(CONTROL_TOKEN)
def control_configure():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="bad json"), 400
    if isinstance(data.get("keyserver"), str):
        state["keyserver"] = data["keyserver"].rstrip("/")
    if isinstance(data.get("algorithms"), list):
        state["algorithms"] = _load_algs(data["algorithms"])
    register()
    return jsonify(status="ok"), 200


@app.post("/control/start")
@u.require_token(CONTROL_TOKEN)
def control_start():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("peer"), str):
        return jsonify(error="bad peer"), 400
    tr = data.get("transfer")
    if tr is not None and not (
        isinstance(tr, dict)
        and len(str(tr.get("amount", ""))) == 9
        and str(tr["amount"]).isdigit()
        and len(str(tr.get("token", ""))) == 16
    ):
        return jsonify(error="bad transfer"), 400
    threading.Thread(target=start_session, args=(data["peer"], tr), daemon=True).start()
    return jsonify(status="started"), 200


@app.get("/log")
@u.require_token(CONTROL_TOKEN)
def get_log():
    return Response(log.text(), mimetype="text/plain")


def start_session(peer_id: str, transfer: dict | None):
    sid = os.urandom(8).hex()
    entry = u.get_json(f"{state['keyserver']}/lookup/{peer_id}", log, sid)
    if not entry:
        return
    with lock:
        sessions[sid] = {
            "role": "initiator",
            "peer_id": peer_id,
            "peer_url": entry["url"].rstrip("/"),
            "peer_pubkey": u.import_pubkey(entry["pubkey"]),
            "transfer": transfer,
            "replies_expected": 0,
            "replies_received": 0,
        }
    log.add(f"START session with {peer_id}", sid)
    send_env(entry["url"], "hello", peer_id, sid, u.b64_json({"algorithms": state["algorithms"]}))


@app.post("/inbox")
def inbox():
    env = request.get_json(silent=True)
    if (
        not isinstance(env, dict)
        or not {"type", "from", "to", "session_id", "payload"}.issubset(env.keys())
        or env.get("to") != CLIENT_ID
    ):
        return jsonify(error="bad envelope"), 400
    threading.Thread(target=handle_envelope, args=(env,), daemon=True).start()
    return jsonify(status="accepted"), 202


def handle_envelope(env: dict):
    mtype, sid, sender = env["type"], env["session_id"], env["from"]
    log.add(f"RECV {mtype} from {sender}", sid)
    try:
        if mtype == "hello":
            entry = u.get_json(f"{state['keyserver']}/lookup/{sender}", log, sid)
            if not entry:
                return
            chosen = u.choose_algorithm(u.parse_b64_json(env["payload"]).get("algorithms", []), state["algorithms"])
            with lock:
                sessions[sid] = {
                    "role": "responder",
                    "peer_id": sender,
                    "peer_url": entry["url"].rstrip("/"),
                    "peer_pubkey": u.import_pubkey(entry["pubkey"]),
                    "algo": chosen,
                }
            log.add(f"CHOSEN algorithm: {json.dumps(chosen)}", sid)
            send_env(entry["url"], "ack", sender, sid, u.b64_json({"algorithms": state["algorithms"], "chosen": chosen}))

        elif mtype == "ack":
            s = sessions.get(sid)
            if not s or s["role"] != "initiator":
                return
            data = u.parse_b64_json(env["payload"])
            chosen = data.get("chosen")
            expected = u.choose_algorithm(state["algorithms"], data.get("algorithms", []))
            if chosen is None or u.normalize_alg(chosen) != expected:
                send_env(s["peer_url"], "bye", sender, sid, "")
                sessions.pop(sid, None)
                return
            s["algo"], s["my_half"] = expected, os.urandom(32)
            log.add(f"AGREED {json.dumps(expected)} | key_A={s['my_half'].hex()}", sid)
            ct = u.rsa_encrypt(s["peer_pubkey"], s["my_half"])
            send_env(s["peer_url"], "halfsecret", sender, sid, base64.b64encode(ct).decode("ascii"))

        elif mtype == "halfsecret":
            s = sessions.get(sid)
            if not s or not s.get("algo"):
                return
            peer_half = u.rsa_decrypt(state["rsa"], base64.b64decode(env["payload"]))
            if s["role"] == "responder":
                s["my_half"] = os.urandom(32)
                s["key"] = u.derive_key(peer_half, s["my_half"], s["algo"]["cipher"])
                log.add(f"key_A={peer_half.hex()} | key_B={s['my_half'].hex()} | K={s['key'].hex()}", sid)
                ct = u.rsa_encrypt(s["peer_pubkey"], s["my_half"])
                send_env(s["peer_url"], "halfsecret", sender, sid, base64.b64encode(ct).decode("ascii"))
            else:
                s["key"] = u.derive_key(s["my_half"], peer_half, s["algo"]["cipher"])
                log.add(f"key_B={peer_half.hex()} | K={s['key'].hex()}", sid)
                msgs = (
                    [f"OSSZEG={s['transfer']['amount']};TOKEN={s['transfer']['token']};MEGJEGYZES=utalas"]
                    if s["transfer"]
                    else []
                ) + [
                    "Elso uzenet: " + "x" * 260,
                    "Masodik uzenet: " + "y" * 260,
                ]
                s["replies_expected"] = len(msgs)
                for text in msgs:
                    ct_b64 = u.encrypt_message(s["key"], s["algo"], text)
                    log.add(f"ENC out: {text[:60]} -> {ct_b64[:40]}...", sid)
                    send_env(s["peer_url"], "msg", sender, sid, ct_b64)

        elif mtype == "msg":
            s = sessions.get(sid)
            if not s or not s.get("key"):
                return
            pt = u.decrypt_message(s["key"], s["algo"], env["payload"])
            log.add(f"DEC in: {pt}", sid)
            if s["role"] == "responder":
                if m := TRANSFER_RE.match(pt):
                    log.add(f"UTALAS osszeg={m.group(1)} token={m.group(2)}", sid)
                reply = f"Valasz ({CLIENT_ID}): " + "z" * 250
                ct_b64 = u.encrypt_message(s["key"], s["algo"], reply)
                log.add(f"ENC out: {reply[:60]} -> {ct_b64[:40]}...", sid)
                send_env(s["peer_url"], "msg", sender, sid, ct_b64)
            else:
                with lock:
                    s["replies_received"] += 1
                    done = s["replies_received"] >= s["replies_expected"]
                if done:
                    send_env(s["peer_url"], "bye", sender, sid, "")
                    sessions.pop(sid, None)

        elif mtype == "bye":
            log.add("SESSION closed by peer", sid)
            sessions.pop(sid, None)
    except Exception as exc:
        log.add(f"ERROR ({mtype}): {exc}", sid)


if os.environ.get("SKIP_STARTUP_REGISTER") != "1":
    try:
        register()
    except Exception as exc:
        log.add(f"startup register failed: {exc}")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 9001)), threaded=True)