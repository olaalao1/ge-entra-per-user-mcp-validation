"""trustzone-mcp-stub: an Entra-protected FastMCP server that stands in for a
partner "Trust Zone" MCP endpoint. It is used to validate per-user MCP
authentication requirements on Gemini Enterprise and Gemini Enterprise Agent
Platform (formerly Vertex AI).

- Every MCP request (initialize, tools/list, tools/call) must carry an Entra v2
  access token (JWT) for the "MCP API" app with scope mcp.invoke.
- Tools: whoami (identity evidence), FastMCP docs search proxied from
  gofastmcp.com (the user's token is never forwarded upstream), and Trust Zone
  error simulators (policy denial with receipt ID, approval link).
- MAX_TOKEN_AGE_SECONDS forces 401 invalid_token on older tokens (refresh test).
- SIMULATE_409 returns HTTP 409 AgentNotSetUp / AgentNotUnlocked (error surfacing test).
- A structured log line per request records method, status and decoded token
  claims (never the raw token).
"""

import base64
import json
import logging
import os
import sys
import time
import uuid

from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import RemoteAuthProvider
from fastmcp.server.auth.providers.azure import AzureJWTVerifier
from fastmcp.server.dependencies import get_access_token
from mcp.shared.exceptions import MCPError
from pydantic import AnyHttpUrl

TENANT_ID = os.environ["TENANT_ID"]
API_CLIENT_ID = os.environ["API_CLIENT_ID"]
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080")
MAX_TOKEN_AGE = int(os.environ.get("MAX_TOKEN_AGE_SECONDS", "0"))  # 0 = off
SIMULATE_409 = os.environ.get("SIMULATE_409", "")  # "", AgentNotSetUp, AgentNotUnlocked
UPSTREAM = os.environ.get("UPSTREAM_MCP", "https://gofastmcp.com/mcp")
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(message)s")
log = logging.getLogger("trustzone")


def jlog(**kw):
  """Cloud Run structured log (jsonPayload)."""
  kw.setdefault("severity", "INFO")
  print(json.dumps(kw, default=str), flush=True)


def unverified_claims(token: str) -> dict:
  """Decode JWT claims for logging only (never used for authz)."""
  try:
    p = token.split(".")[1]
    p += "=" * (-len(p) % 4)
    c = json.loads(base64.urlsafe_b64decode(p))
    keep = ("iss", "aud", "sub", "oid", "tid", "preferred_username", "upn",
            "scp", "azp", "appid", "iat", "exp", "ver", "email")
    return {k: c.get(k) for k in keep if k in c}
  except Exception:  # opaque / malformed token
    return {"opaque_or_malformed": True, "length": len(token)}


class TrustZoneVerifier(AzureJWTVerifier):
  """Entra JWT verifier with an optional max token age (G6 refresh test)."""

  async def verify_token(self, token: str):
    at = await super().verify_token(token)
    if at is None:
      jlog(event="token_rejected", reason="signature/iss/aud/scope/exp",
           claims=unverified_claims(token), severity="WARNING")
      return None
    if MAX_TOKEN_AGE:
      age = int(time.time()) - int(at.claims.get("iat", 0))
      if age > MAX_TOKEN_AGE:
        jlog(event="token_rejected", reason=f"token age {age}s > {MAX_TOKEN_AGE}s",
             claims=unverified_claims(token), severity="WARNING")
        return None
    return at


verifier = TrustZoneVerifier(client_id=API_CLIENT_ID, tenant_id=TENANT_ID,
                         required_scopes=["mcp.invoke"])
auth = RemoteAuthProvider(
    token_verifier=verifier,
    authorization_servers=[AnyHttpUrl(ISSUER)],
    base_url=BASE_URL,
)

mcp = FastMCP(
    "trustzone-mcp-stub",
    instructions=("Trust Zone demo endpoint. Use whoami to show the verified "
                  "caller identity; use FastMCP docs tools for FastMCP questions."),
    auth=auth,
)

_upstream = Client(UPSTREAM)  # anonymous upstream; user token is never forwarded


@mcp.tool
def whoami() -> dict:
  """Return the verified identity from the caller's Entra access token (issuer,
  audience, subject, user, scopes, issued-at, expiry). Use to prove which
  employee's token reached the Trust Zone endpoint."""
  t = get_access_token()
  c = t.claims if t else {}
  out = {k: c.get(k) for k in ("iss", "aud", "sub", "oid", "tid",
                               "preferred_username", "scp", "azp", "iat",
                               "exp", "ver")}
  out["token_age_seconds"] = int(time.time()) - int(c.get("iat", 0)) if c else None
  out["verified_by"] = "trustzone-mcp-stub (Entra JWKS signature + iss + aud + scp + exp)"
  jlog(event="whoami", claims=out)
  return out


@mcp.tool
async def search_fastmcp_docs(query: str) -> str:
  """Search the public FastMCP documentation (gofastmcp.com) and return matching
  snippets. Use for any question about FastMCP, MCP servers, or FastMCP auth."""
  async with _upstream:
    r = await _upstream.call_tool("search_fast_mcp", {"query": query})
  return "\n\n".join(getattr(c, "text", "") for c in r.content)[:8000]


@mcp.tool
def trustzone_sensitive_action(action: str) -> str:
  """Attempt a sensitive business action (for example 'export customer list').
  Trust Zone policy evaluates it for the signed-in employee and may deny it with a
  receipt ID."""
  t = get_access_token()
  user = (t.claims.get("preferred_username") if t else None) or "unknown"
  receipt = f"RCPT-{uuid.uuid4().hex[:10].upper()}"
  jlog(event="policy_denied", user=user, action=action, receipt=receipt)
  raise MCPError(
      code=-32005,
      message=(f"Trust Zone policy denied '{action}' for {user}. Receipt ID {receipt}. "
               "Request approval at https://trust.example.com/approve/" + receipt),
      data={"receipt_id": receipt, "policy": "trustzone-default-deny"})


@mcp.tool
def trustzone_request_approval(action: str) -> str:
  """Request manager approval for an action that Trust Zone policy requires approval
  for. Returns an approval link the user must open."""
  t = get_access_token()
  user = (t.claims.get("preferred_username") if t else None) or "unknown"
  ref = f"APR-{uuid.uuid4().hex[:8].upper()}"
  raise ToolError(f"Approval required for '{action}' ({user}). Open "
                  f"https://trust.example.com/approvals/{ref} to request it (ref {ref}).")


class AuditMiddleware:
  """ASGI middleware: per-request audit log (JSON-RPC method, status, claims)
  and optional HTTP 409 simulation for valid tokens (G7)."""

  def __init__(self, app):
    self.app = app

  async def __call__(self, scope, receive, send):
    if scope["type"] != "http":
      return await self.app(scope, receive, send)
    body = b""
    more = True
    while more:
      msg = await receive()
      body += msg.get("body", b"")
      more = msg.get("more_body", False)
    method = None
    try:
      j = json.loads(body) if body else None
      method = (j or {}).get("method") if isinstance(j, dict) else [m.get("method") for m in j]
    except Exception:
      pass
    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    authz = headers.get("authorization", "")
    scheme, _, token = authz.partition(" ")
    rec = {"event": "mcp_request", "path": scope.get("path"),
           "http_method": scope.get("method"), "jsonrpc_method": method,
           "auth_header": ("absent" if not authz else
                           f"{scheme} (empty)" if not token.strip() else scheme),
           "claims": unverified_claims(token) if token.strip() else None,
           "x_serverless_authorization": "x-serverless-authorization" in headers,
           "user_agent": headers.get("user-agent"),
           "x_forwarded_for": headers.get("x-forwarded-for")}

    if (SIMULATE_409 and token.strip() and scope.get("path", "").startswith("/mcp")
        and method not in ("initialize", "notifications/initialized")
        and await verifier.verify_token(token)):
      payload = {"error": SIMULATE_409,
                 "message": ("Your Trust Zone agent is not set up yet. Finish setup at "
                             "https://trust.example.com/setup" if SIMULATE_409 == "AgentNotSetUp"
                             else "Your Trust Zone credential vault is locked. Unlock it in the Trust Zone app, then retry."),
                 "setup_url": "https://trust.example.com/setup"}
      rec["status"] = 409
      jlog(**rec)
      data = json.dumps(payload).encode()
      await send({"type": "http.response.start", "status": 409,
                  "headers": [(b"content-type", b"application/json")]})
      await send({"type": "http.response.body", "body": data})
      return

    status = {}

    async def _send(m):
      if m["type"] == "http.response.start":
        status["code"] = m["status"]
        if m["status"] == 401:
          rec["www_authenticate"] = next(
              (v.decode() for k, v in m.get("headers", []) if k.decode().lower() == "www-authenticate"), None)
      await send(m)

    sent = False

    async def _receive():
      nonlocal sent
      if not sent:
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}
      return await receive()

    try:
      await self.app(scope, _receive, _send)
    finally:
      rec["status"] = status.get("code")
      rec["severity"] = "WARNING" if (rec["status"] or 0) >= 400 else "INFO"
      jlog(**rec)


app = AuditMiddleware(mcp.http_app(path="/mcp", stateless_http=True))

if __name__ == "__main__":
  import uvicorn
  uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
