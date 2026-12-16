#!/usr/bin/env python3
"""Negative-path checks for the Trust Zone MCP stub (no-fallback-credential test).

Every request below presents a credential that is NOT a valid Entra access token
for the protected API. A correctly configured server must answer 401 to all.

Usage:
  export TENANT_ID=<entra-tenant-guid> API_CLIENT_ID=<api-app-client-id>
  python tests/test_negative.py https://<service>.run.app/mcp [--serverless]

--serverless  Also send a Google ID token in X-Serverless-Authorization so the
              request passes Cloud Run IAM (as Gemini Enterprise does) and the
              Authorization header reaches the app unchanged.
"""
import json
import os
import subprocess
import sys
import time

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

URL = sys.argv[1]
TID = os.environ["TENANT_ID"]
API = os.environ["API_CLIENT_ID"]
GCLOUD_ACCOUNT = os.environ.get("GCLOUD_ACCOUNT")  # optional
SERVERLESS = None
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "negative-test", "version": "1"}}}


def gcloud(*args):
  cmd = ["gcloud", *args] + ([f"--account={GCLOUD_ACCOUNT}"] if GCLOUD_ACCOUNT else [])
  try:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL).stdout.strip()
  except Exception:
    return ""


def forged(**over):
  """RS256 JWT with the right iss/aud/scp but signed by an attacker key."""
  key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  now = int(time.time())
  claims = {"iss": f"https://login.microsoftonline.com/{TID}/v2.0", "aud": API,
            "scp": "mcp.invoke", "sub": "attacker", "oid": "00000000-dead-beef",
            "preferred_username": "attacker@evil.example", "iat": now,
            "nbf": now, "exp": now + 3600, "ver": "2.0", "tid": TID}
  claims.update(over)
  return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "forged-kid"})


cases = [
    ("no Authorization header", None),
    ("empty Bearer", "Bearer "),
    ("literal ANONYMOUS_TOKEN placeholder", "Bearer ANONYMOUS_TOKEN"),
    ("Google user access token", "Bearer " + gcloud("auth", "print-access-token")),
    ("Google-signed ID token", "Bearer " + gcloud("auth", "print-identity-token")),
    ("forged JWT, correct iss/aud/scp, wrong key", "Bearer " + forged()),
    ("forged JWT, wrong audience", "Bearer " + forged(aud="api://someone-else")),
    ("Basic auth instead of Bearer", "Basic dXNlcjpwYXNz"),
]


def curl_post(authz):
  """curl sends malformed headers (e.g. 'Bearer ' with nothing after) verbatim."""
  cmd = ["curl", "-s", "-o", "/dev/null", "-D", "-", "-X", "POST", URL,
         "-H", "Content-Type: application/json",
         "-H", "Accept: application/json, text/event-stream", "-d", json.dumps(INIT)]
  if authz is not None:
    cmd += ["-H", f"Authorization: {authz}"]
  if SERVERLESS:
    cmd += ["-H", f"X-Serverless-Authorization: Bearer {SERVERLESS}"]
  out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
  lines = out.splitlines()
  status = int(lines[0].split()[1]) if lines else 0
  wa = next((l.split(":", 1)[1].strip() for l in lines
             if l.lower().startswith("www-authenticate:")), "")
  return status, wa


if "--serverless" in sys.argv:
  SERVERLESS = gcloud("auth", "print-identity-token")

rows = [(name, *curl_post(authz)) for name, authz in cases]
base = URL.rsplit("/mcp", 1)[0]
with httpx.Client(timeout=30) as c:
  prm = c.get(base + "/.well-known/oauth-protected-resource/mcp",
              headers={"X-Serverless-Authorization": f"Bearer {SERVERLESS}"} if SERVERLESS else {})

w = max(len(r[0]) for r in rows)
print(f"{'case'.ljust(w)}  status  www-authenticate")
for n, s, wa in rows:
  print(f"{n.ljust(w)}  {s:<6}  {wa[:120]}")
print("\nProtected-resource metadata (RFC 9728):", prm.status_code)
try:
  print(json.dumps(prm.json(), indent=2))
except Exception:
  print(prm.text[:300])
ok = all(s == 401 for _, s, _ in rows)
print("\nRESULT:", "PASS - every non-Entra credential was refused with 401" if ok else "FAIL")
sys.exit(0 if ok else 1)
