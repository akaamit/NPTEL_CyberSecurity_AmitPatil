"""
student_solution.py  -  "Ratchet Car": a one-time-key protocol.

THE ORIGINAL IDEA
  Instead of one fixed key plus a counter, every request gets its OWN key.
  Both sides start from a chain key made from the password. Each press
  "turns the ratchet": chain = HMAC(chain, "next"). A one-way function, so
  you can go forward but never backward.

  * Each request is encrypted and signed with a key used exactly ONCE.
  * Once the server has turned the ratchet past request n, the key for n (and
    everything earlier) no longer exists on the server, so a replayed or
    stale request cannot be verified. Freshness comes from the keys.
  * Requests may arrive with gaps (dropped packets): the server just turns the
    ratchet several steps (up to WINDOW).
  * Junk with a bad signature never changes the server's state, so an attacker
    cannot knock the two sides out of step.
  * Extras: a timestamp (limits delay attacks), an audit log of every
    refusal, and a maintenance door that compares HMACs of the codes.
"""

import hashlib
import hmac
import json
import os
import time

import protocol          # only to read the maintenance code
import wire

# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
SHARED_SECRET = b"toycar-change-this-secret-2026"
SALT = b"s4lt-9f3a1c"
ITERATIONS = 100_000
WINDOW = 1000              # how many dropped requests the ratchet can skip
MAX_AGE_SECONDS = 60       # delayed requests older than this are refused
MAX_WRONG_CODES = 5
AUDIT_LIMIT = 50

PROPERTIES = {
    "Integrity": True,
    "Confidentiality": True,
    "Authentication": True,
    "Authorization": True,
    "Freshness": True,
}

USER_ACTIONS = {"student": {"move"}}

# Server stores only the PBKDF2 result, never the password itself.
PASSWORDS = {
    "student": "1552d809aac6d161b1b6cd35c21c2e41a74bdb96372339f1fc5638f2bacce44c",
}


# --------------------------------------------------------------------------- #
# Ratchet helpers (used by both sides)
# --------------------------------------------------------------------------- #
def derive_master(password):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                               SHARED_SECRET + SALT, ITERATIONS)


def turn(chain):
    """One click of the ratchet. One-way: cannot be undone."""
    return hmac.new(chain, b"next", hashlib.sha256).digest()


def one_time_keys(chain):
    """From this request's chain key, make a signing key and a cipher key."""
    return (hmac.new(chain, b"mac", hashlib.sha256).digest(),
            hmac.new(chain, b"enc", hashlib.sha256).digest())


def keystream(key, length):
    out, block = b"", 0
    while len(out) < length:
        out += hmac.new(key, block.to_bytes(4, "big"), hashlib.sha256).digest()
        block += 1
    return out[:length]


def xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))


def sign(mac_key, user, index, body):
    return hmac.new(mac_key, f"{user}|{index}|{body}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


def audit(server_state, event, detail=""):
    """Keep a short record of everything refused (a tiny intrusion log)."""
    log = server_state.setdefault("audit", [])
    log.append({"t": time.strftime("%H:%M:%S"), "event": event,
                "detail": detail})
    del log[:-AUDIT_LIMIT]


def refuse(server_state, reason):
    audit(server_state, "refused", reason)
    return {"ok": False, "reason": reason}


# --------------------------------------------------------------------------- #
# 1. CLIENT
# --------------------------------------------------------------------------- #
def create_request(command, user, client_state):
    password = client_state.get("password", "")
    if client_state.get("_pw") != password:          # new / changed password
        client_state["_pw"] = password
        client_state["chain"] = derive_master(password)
        client_state["index"] = 0

    client_state["chain"] = turn(client_state["chain"])     # turn the ratchet
    client_state["index"] += 1
    index = client_state["index"]
    mac_key, enc_key = one_time_keys(client_state["chain"])

    secret_part = json.dumps({"command": command,
                              "time": int(time.time())}).encode("utf-8")
    cipher = xor(secret_part, keystream(enc_key, len(secret_part)))
    body = json.dumps({"enc": cipher.hex()})

    headers = {
        "X-User": user,
        "X-Index": str(index),
        "X-Sig": sign(mac_key, user, index, body),
    }
    return wire.new_request(path="/car/command", headers=headers, body=body)


# --------------------------------------------------------------------------- #
# 2. CAR SERVER
# --------------------------------------------------------------------------- #
def verify_request(request, server_state):
    try:
        user = wire.header(request, "X-User")
        sig = wire.header(request, "X-Sig")
        index = int(wire.header(request, "X-Index"))
        body = request.get("body") or ""

        stored = PASSWORDS.get(user)
        if not stored:
            return refuse(server_state, "unknown user")

        ratchets = server_state.setdefault("ratchets", {})
        state = ratchets.setdefault(
            user, {"index": 0, "chain": bytes.fromhex(stored)})

        # old index = key already thrown away -> replay / stale
        if index <= state["index"]:
            return refuse(server_state, "replayed or stale request")
        if index - state["index"] > WINDOW:
            return refuse(server_state, "too many requests skipped")

        # turn a COPY of the ratchet forward; commit only if everything checks
        chain = state["chain"]
        for _ in range(index - state["index"]):
            chain = turn(chain)
        mac_key, enc_key = one_time_keys(chain)

        # integrity + authentication
        wanted = sign(mac_key, user, index, body)
        if not hmac.compare_digest(wanted.encode(), sig.encode()):
            return refuse(server_state, "bad signature")

        # decrypt (safe: body is known to be untouched)
        cipher = bytes.fromhex(str(wire.json_body(request).get("enc", "")))
        plain = xor(cipher, keystream(enc_key, len(cipher)))
        data = json.loads(plain.decode("utf-8"))
        command = str(data["command"]).upper()
        sent_at = int(data["time"])

        # delay protection
        if abs(time.time() - sent_at) > MAX_AGE_SECONDS:
            return refuse(server_state, "request too old")

        ratchets[user] = {"index": index, "chain": chain}    # commit
        return {"ok": True, "user": user, "command": command}
    except Exception:
        return refuse(server_state, "malformed request")


# --------------------------------------------------------------------------- #
# 3. AUTHORIZATION
# --------------------------------------------------------------------------- #
def authorize(user, action, server_state):
    allowed = action in USER_ACTIONS.get(user, set())
    if not allowed:
        audit(server_state, "forbidden", f"{user} tried {action}")
    return allowed


# --------------------------------------------------------------------------- #
# 4. MAINTENANCE DOOR
# --------------------------------------------------------------------------- #
def maintenance_auth(request, server_state):
    if server_state.get("wrong_codes", 0) >= MAX_WRONG_CODES:
        audit(server_state, "door locked")
        return {"ok": False}
    guess = str(wire.json_body(request).get("code", ""))
    # compare HMACs under a fresh random key: no early exit on a wrong digit,
    # and the attacker cannot predict the values being compared
    k = os.urandom(16)
    a = hmac.new(k, protocol.MAINTENANCE_CODE.encode(), hashlib.sha256).digest()
    b = hmac.new(k, guess.encode("utf-8", "ignore"), hashlib.sha256).digest()
    ok = hmac.compare_digest(a, b)
    if not ok:
        server_state["wrong_codes"] = server_state.get("wrong_codes", 0) + 1
        audit(server_state, "wrong maintenance code")
    return {"ok": ok}
