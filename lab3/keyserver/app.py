import base64
import os
import re
import sys

from flask import Flask, Response, jsonify, request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from common.utils import LogBook, require_token  # noqa: E402

CLIENT_ID_RE = re.compile(r"^[a-z]{2}(i|a|k)m[0-9]{4}-[0-9]+$")
CONTROL_TOKEN = os.environ.get("CONTROL_TOKEN", "titok")

app = Flask(__name__)
log = LogBook("keyserver")
registry: dict[str, dict] = {}


def valid_pubkey(pk) -> bool:
    if not isinstance(pk, dict) or pk.get("e") != "AQAB" or not isinstance(pk.get("n"), str):
        return False
    try:
        n_bytes = base64.b64decode(pk["n"], validate=True)
    except Exception:
        return False
    return len(n_bytes) == 256 and (n_bytes[0] & 0x80) != 0


@app.post("/register")
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="bad json"), 400

    cid = data.get("client_id")
    url = data.get("url")
    pk = data.get("pubkey")

    if not isinstance(cid, str) or not CLIENT_ID_RE.match(cid):
        return jsonify(error="bad client_id"), 400
    if not isinstance(url, str) or not (url.startswith("http://") or url.startswith("https://")):
        return jsonify(error="bad url"), 400
    if not valid_pubkey(pk):
        return jsonify(error="bad pubkey"), 400

    clean_url = url.rstrip("/")
    registry[cid] = {
        "client_id": cid,
        "url": clean_url,
        "pubkey": {"n": pk["n"], "e": pk["e"]},
    }
    log.add(f"REGISTER {cid} url={clean_url}")
    return jsonify(status="ok"), 200


@app.get("/lookup/<client_id>")
def lookup(client_id):
    entry = registry.get(client_id)
    if entry is None:
        log.add(f"LOOKUP {client_id} -> not found")
        return jsonify(error="not found"), 404
    log.add(f"LOOKUP {client_id} -> {entry['url']}")
    return jsonify(entry), 200


@app.get("/log")
@require_token(CONTROL_TOKEN)
def get_log():
    return Response(log.text(), mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)), threaded=True)