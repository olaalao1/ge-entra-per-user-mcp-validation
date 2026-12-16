#!/usr/bin/env python3
"""Create and activate a Gemini Enterprise custom MCP connector (imported from
Agent Registry, OAuth 2.0 with Microsoft Entra ID, egress through Agent Gateway).

The OAuth client secret is read from Secret Manager into memory only; it is
never printed or written to disk.

Required env:
  PROJECT_ID        Gemini Enterprise project
  GE_LOCATION       Gemini Enterprise location (global | us | eu)
  ENGINE_ID         Gemini Enterprise app (engine) ID
  TENANT_ID         Entra tenant GUID
  API_CLIENT_ID     Entra "MCP API" app (client) ID - audience of the token
  CLIENT_ID         Entra "GE connector" confidential client ID
  SECRET_NAME       Secret Manager secret holding the connector client secret
  SECRET_PROJECT    Project that holds the secret (default PROJECT_ID)
  MCP_URL           https://<service>.run.app/mcp
Usage:
  python scripts/create_oauth_connector.py projects/<p>/locations/us-central1/mcpServers/<id>
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

E = os.environ
PROJ, LOC, ENGINE = E["PROJECT_ID"], E["GE_LOCATION"], E["ENGINE_ID"]
TID, API_ID, CLIENT_ID = E["TENANT_ID"], E["API_CLIENT_ID"], E["CLIENT_ID"]
MCP_URL = E["MCP_URL"]
SECRET_NAME = E["SECRET_NAME"]
SECRET_PROJECT = E.get("SECRET_PROJECT", PROJ)
REG = sys.argv[1]


def sh(*a):
  return subprocess.run(a, capture_output=True, text=True, timeout=60,
                        stdin=subprocess.DEVNULL, check=True).stdout.strip()


TOKEN = sh("gcloud", "auth", "print-access-token")
SECRET = sh("gcloud", "secrets", "versions", "access", "latest",
            f"--secret={SECRET_NAME}", f"--project={SECRET_PROJECT}")
HOST = "discoveryengine" if LOC == "global" else f"{LOC}-discoveryengine"


def call(method, url, body=None):
  req = urllib.request.Request(
      url, method=method, data=json.dumps(body).encode() if body else None,
      headers={"Authorization": f"Bearer {TOKEN}", "X-Goog-User-Project": PROJ,
               "Content-Type": "application/json"})
  try:
    with urllib.request.urlopen(req, timeout=60) as r:
      return json.loads(r.read() or b"{}")
  except urllib.error.HTTPError as e:
    return {"http_error": e.code, "body": e.read().decode()[:1500]}


action_params = {
    "auth_type": "OAUTH",
    "instance_uri": MCP_URL,
    "auth_uri": f"https://login.microsoftonline.com/{TID}/oauth2/v2.0/authorize",
    "token_uri": f"https://login.microsoftonline.com/{TID}/oauth2/v2.0/token",
    "client_id": CLIENT_ID,
    "client_secret": SECRET,
    "scopes": f"api://{API_ID}/mcp.invoke offline_access openid profile",
    "pkce_support_enabled": True,
    "mcp_server_source": "REGISTRY_MCP",
    "registry_mcp_server_name": REG,
    "mcp_agent_instructions": (
        "TRUST ZONE AGENT: This connector calls the Trust Zone endpoint with the signed-in "
        "employee's own Entra token. Use whoami when the user asks which identity reached the "
        "Trust Zone. Use search_fastmcp_docs for FastMCP questions. Use "
        "trustzone_sensitive_action for export/delete/share requests and "
        "trustzone_request_approval for approval requests. Always show Trust Zone error "
        "messages, receipt IDs, and links to the user verbatim."),
    "use_agent_gateway_egress": True,
    "agent_gateway_engine": f"projects/{PROJ}/locations/{LOC}/collections/default_collection/engines/{ENGINE}",
}
action_config = {"isActionConfigured": True, "createBapConnection": True,
                 "actionParams": action_params}
cid = f"trustzone-collection-{int(time.time())}"
base = f"https://{HOST}.googleapis.com/v1alpha/projects/{PROJ}/locations/{LOC}"

r = call("POST", f"{base}:setUpDataConnector", {
    "collectionId": cid, "collectionDisplayName": "trustzone-collection",
    "dataConnector": {"dataSource": "custom_mcp", "dataSourceVersion": 1,
                      "params": {"oauth_access_token": "unused"},
                      "refreshInterval": "86400s", "entities": [{"entityName": "mcp_data"}],
                      "connectorModes": ["FEDERATED"], "actionConfig": action_config}})
print("setUp:", json.dumps({k: r.get(k) for k in ("name", "done", "http_error", "body")}))
if "http_error" in r:
  sys.exit(1)
time.sleep(5)
r = call("PATCH", f"{base}/collections/{cid}/dataConnector?updateMask=actionConfig",
         {"name": f"projects/{PROJ}/locations/{LOC}/collections/{cid}/dataConnector",
          "actionConfig": action_config})
print("activate:", json.dumps({k: r.get(k) for k in ("state", "actionState", "http_error", "body")}))
time.sleep(10)
d = call("GET", f"{base}/collections/{cid}/dataConnector")
ap = d.get("actionConfig", {}).get("actionParams", {})
print("connector:", json.dumps({
    "collection": cid, "state": d.get("state"), "actionState": d.get("actionState"),
    "auth_type": ap.get("auth_type"), "source": ap.get("mcp_server_source"),
    "scopes": ap.get("scopes"), "pkce": ap.get("pkce_support_enabled"),
    "agent_gateway_egress": ap.get("use_agent_gateway_egress"), "errors": d.get("errors")}))
