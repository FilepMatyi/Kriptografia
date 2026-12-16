import os
import sys

os.environ["SKIP_STARTUP_REGISTER"] = "1"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from common import utils as u  # noqa: E402
from keyserver import app as ks_mod  # noqa: E402

ALGO = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}


def test_rsa_oaep_roundtrip():
    k = u.generate_keypair()
    pub_dict = u.export_pubkey(k)
    assert pub_dict["e"] == "AQAB"
    pub = u.import_pubkey(pub_dict)
    data = bytes(range(32))
    ct = u.rsa_encrypt(pub, data)
    assert len(ct) == 256
    assert u.rsa_decrypt(k, ct) == data


def test_key_derivation_vector():
    ka, kb = bytes(range(32)), bytes(range(32, 64))
    assert u.derive_key(ka, kb, "AES-256").hex() == (
        "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"
    )
    assert u.derive_key(ka, kb, "AES-128").hex() == "fdeab9acf3710362bd2658cdc9a29e8f"


def test_message_roundtrip():
    k = u.derive_key(bytes(range(32)), bytes(range(32, 64)), "AES-128")
    p = u.encrypt_message(k, ALGO, "Szia B! Árvíztűrő tükörfúrógép.")
    assert u.decrypt_message(k, ALGO, p) == "Szia B! Árvíztűrő tükörfúrógép."


def test_choose_algorithm():
    other = {"cipher": "DES", "blocksize": 8, "mode": "ECB", "padding": "ZERO"}
    assert u.choose_algorithm([other, ALGO], [ALGO]) == ALGO
    assert u.choose_algorithm([ALGO], [other]) is None


def test_keyserver_endpoints():
    client = ks_mod.app.test_client()
    k = u.generate_keypair()
    pub = u.export_pubkey(k)

    # 404 ismeretlenre
    assert client.get("/lookup/azim1234-1").status_code == 404

    # 400 hibás kérésre
    assert client.post("/register", json={"client_id": "rossz"}).status_code == 400

    # 200 regisztráció + lekérdezés + felülírás
    r = client.post("/register", json={"client_id": "azim1234-1", "url": "http://localhost:9001", "pubkey": pub})
    assert r.status_code == 200
    assert client.get("/lookup/azim1234-1").get_json()["url"] == "http://localhost:9001"

    r2 = client.post("/register", json={"client_id": "azim1234-1", "url": "http://localhost:9999", "pubkey": pub})
    assert r2.status_code == 200
    assert client.get("/lookup/azim1234-1").get_json()["url"] == "http://localhost:9999"

    # 401 token nélkül a /log-on
    assert client.get("/log").status_code == 401
    assert client.get("/log", headers={"X-Control-Token": ks_mod.CONTROL_TOKEN}).status_code == 200