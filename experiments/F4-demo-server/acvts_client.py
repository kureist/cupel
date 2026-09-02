#!/usr/bin/env python3
"""A minimal ACVTS client for the NIST Demo server, stdlib only.

Credential: the certificate, private key and TOTP seed under ~/.acvts, never
copied anywhere else and never printed. Every request and every response body
is written under out/log/ with a UTC timestamp, so the record of what the
server said is complete and the analysis scripts read files, never the network.

    acvts_client.py login                       obtain a token (cached, mode 600)
    acvts_client.py get PATH                    GET an API path, print the body
    acvts_client.py create REG.json             POST a test session registration
    acvts_client.py session ID                  test session status
    acvts_client.py pull ID                     every vector set of a session,
                                                prompt and (sample) expected
Rules (nist-access-granted.txt): one algorithm per session, small sessions,
nothing batched; no tracker issues before 2026-12-03.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = HERE / "out" / "log"
SECRETS = Path.home() / ".acvts"
CERT = SECRETS / "Independent_Yuxiang_Ji_Demo.cer"
KEY = SECRETS / "demo.key"
SEED = SECRETS / "Independent_Yuxiang_Ji_Demo_totp.txt"
TOKEN = SECRETS / "demo.token.json"
BASE = "https://demo.acvts.nist.gov/acvp/v1"
ACV = {"acvVersion": "1.0"}
# TOTP as the ACVTS servers use it (libacvp app/totp/totp.c): HMAC-SHA256 over
# the 30-second counter, 8 digits, seed base64-decoded.
TOTP_HASH, TOTP_STEP, TOTP_DIGITS = hashlib.sha256, 30, 8


def totp(now: float | None = None) -> str:
    seed = base64.b64decode(SEED.read_text().strip())
    counter = int((now or time.time()) // TOTP_STEP)
    mac = hmac.new(seed, struct.pack(">Q", counter), TOTP_HASH).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** TOTP_DIGITS)
    return f"{code:0{TOTP_DIGITS}d}"


SESSIONS = SECRETS / "demo.sessions.json"


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("<redacted>" if k == "accessToken" else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    return obj


def remember_session_tokens(parsed) -> None:
    parts = parsed if isinstance(parsed, list) else [parsed]
    for part in parts:
        if isinstance(part, dict) and "accessToken" in part and str(part.get("url", "")).startswith("/acvp/v1/testSessions/"):
            sid = part["url"].rstrip("/").split("/")[-1]
            store = json.loads(SESSIONS.read_text()) if SESSIONS.exists() else {}
            store[sid] = part["accessToken"]
            SESSIONS.write_text(json.dumps(store))
            SESSIONS.chmod(0o600)


def jwt_exp(tok: str) -> float:
    try:
        payload = tok.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return float(json.loads(base64.urlsafe_b64decode(payload)).get("exp", 0))
    except Exception:  # noqa: BLE001
        return 0.0


def session_token(sid: str, login_token: str) -> str:
    """The session-scoped JWT. It exists only in the create response (the
    session resource does not return it), so a lost one means a new session.
    Near expiry it is renewed through POST /login with the password and the
    old token, as the protocol's renewal form describes."""
    store = json.loads(SESSIONS.read_text()) if SESSIONS.exists() else {}
    if sid not in store:
        sys.exit(f"no session token for {sid}; the token exists only in the create response")
    tok = store[sid]
    if jwt_exp(tok) < time.time() + 180:
        status, body = call("POST", "/login", [ACV, {"password": totp(), "accessToken": tok}], label=f"renew_{sid}")
        if status != 200:
            sys.exit(f"renewal for session {sid} failed: HTTP {status}: {json.dumps(body)[:300]}")
        tok = next(p["accessToken"] for p in body if isinstance(p, dict) and "accessToken" in p)
        store[sid] = tok
        SESSIONS.write_text(json.dumps(store)); SESSIONS.chmod(0o600)
        print(f"session {sid}: token renewed")
    return tok


def token_for(path: str, login_token: str) -> str:
    parts = path.strip("/").split("/")
    if "testSessions" in parts and len(parts) > parts.index("testSessions") + 1:
        return session_token(parts[parts.index("testSessions") + 1], login_token)
    return login_token


def context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.load_cert_chain(certfile=str(CERT), keyfile=str(KEY))
    return ctx


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")


def call(method: str, path: str, body=None, token: str | None = None, label: str = "") -> tuple[int, object]:
    # The server returns absolute API paths ("/acvp/v1/...") for sessions and
    # vector sets; those are not prefixed again.
    if path.startswith("http"):
        url = path
    elif path.startswith("/acvp/v1"):
        url = "https://demo.acvts.nist.gov" + path
    else:
        url = BASE + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    LOG.mkdir(parents=True, exist_ok=True)
    name = f"{stamp()}.{method}.{label or path.strip('/').replace('/', '_')[:60]}"
    try:
        with urllib.request.urlopen(req, context=context(), timeout=120) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = raw.decode(errors="replace")
    # Tokens are credentials; the log keeps the shape of the response and
    # not the secret. Session tokens are remembered under ~/.acvts instead.
    (LOG / f"{name}.{status}.json").write_text(json.dumps(redact(parsed), indent=1))
    remember_session_tokens(parsed)
    # The request body is logged with the password field removed.
    if body is not None:
        safe = json.loads(json.dumps(body))
        for part in safe if isinstance(safe, list) else [safe]:
            if isinstance(part, dict) and "password" in part:
                part["password"] = "<totp>"
        (LOG / f"{name}.request.json").write_text(json.dumps(safe, indent=1))
    return status, parsed


def login(force: bool = False) -> str:
    if TOKEN.exists() and not force:
        tok = json.loads(TOKEN.read_text())
        if tok.get("expires", 0) > time.time() + 120:
            return tok["accessToken"]
    status, body = call("POST", "/login", [ACV, {"password": totp()}], label="login")
    if status != 200:
        sys.exit(f"login failed: HTTP {status}: {json.dumps(body)[:400]}")
    tok = next(p for p in body if isinstance(p, dict) and "accessToken" in p)
    # The JWT carries its own expiry; 25 minutes is the conservative default.
    exp = time.time() + 25 * 60
    try:
        payload = tok["accessToken"].split(".")[1]
        payload += "=" * (-len(payload) % 4)
        exp = json.loads(base64.urlsafe_b64decode(payload)).get("exp", exp)
    except Exception:  # noqa: BLE001, the expiry is a convenience only
        pass
    TOKEN.write_text(json.dumps({"accessToken": tok["accessToken"], "expires": exp}))
    TOKEN.chmod(0o600)
    print(f"login ok; token expires {datetime.fromtimestamp(exp, timezone.utc).isoformat()}; "
          f"largeEndpointRequired={tok.get('largeEndpointRequired')}")
    return tok["accessToken"]


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "login":
        login(force=True)
        return 0
    token = login()
    if cmd == "get":
        status, body = call("GET", args[0], token=token_for(args[0], token))
        print(status)
        print(json.dumps(body, indent=1)[:4000])
        return 0 if status == 200 else 1
    if cmd == "create":
        reg = json.loads(Path(args[0]).read_text())
        status, body = call("POST", "/testSessions", reg, token=token, label="create_" + Path(args[0]).stem)
        print(status)
        print(json.dumps(body, indent=1)[:3000])
        return 0 if status in (200, 201) else 1
    if cmd == "session":
        status, body = call("GET", f"/testSessions/{args[0]}", token=session_token(args[0], token))
        print(status)
        print(json.dumps(body, indent=1)[:3000])
        return 0 if status == 200 else 1
    if cmd == "pull":
        sid = args[0]
        stoken = session_token(sid, token)
        sess = None
        for attempt in range(60):
            status, body = call("GET", f"/testSessions/{sid}", token=stoken)
            if status != 200:
                sys.exit(f"session {sid}: HTTP {status}")
            sess = next((p for p in body if isinstance(p, dict) and "vectorSetUrls" in p), None)
            if sess is not None:
                break
            retry = next((p.get("retry") for p in body if isinstance(p, dict) and "retry" in p), 30)
            print(f"session {sid}: still generating, retry in {retry}s", flush=True)
            time.sleep(min(int(retry), 120))
        if sess is None:
            sys.exit(f"session {sid}: not ready after the wait")
        outdir = HERE / "out" / "sessions" / str(sid)
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "session.json").write_text(json.dumps(redact(body), indent=1))
        for url in sess["vectorSetUrls"]:
            vsid = url.rstrip("/").split("/")[-1]
            for kind, suffix in (("prompt", ""), ("expected", "/expected")):
                for attempt in range(40):
                    st, vb = call("GET", url + suffix, token=stoken, label=f"vs{vsid}_{kind}")
                    retry = next((p.get("retry") for p in (vb if isinstance(vb, list) else [vb])
                                  if isinstance(p, dict) and "retry" in p), None)
                    if st == 200 and retry is None:
                        break
                    wait = int(retry or 30)
                    print(f"vector set {vsid} {kind}: not ready (HTTP {st}, retry {wait}s), waiting")
                    time.sleep(min(wait, 120))
                target = outdir / f"vs{vsid}.{kind}.{st}.json"
                target.write_text(json.dumps(vb, indent=1))
                print(f"vector set {vsid} {kind}: HTTP {st} -> {target.name}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
