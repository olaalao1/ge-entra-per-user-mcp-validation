# Per-user Entra ID tokens to a third-party MCP server from Gemini Enterprise, through Agent Gateway

This repository is an end-to-end, reproducible validation lab. It answers one question that
security-focused ISVs and enterprises keep asking:

> **When an employee uses an AI agent in Gemini Enterprise, can every MCP tool call reach my
> server carrying *that employee's own* token from *our* identity provider (Microsoft Entra ID),
> with no shared, service, or agent credential as a fallback?**

It contains:

- a small **Entra-protected MCP server** (FastMCP on Cloud Run) that plays the role of a partner's
  policy-enforcement endpoint (the "Trust Zone"),
- the **Gemini Enterprise, Agent Registry and Agent Gateway** configuration used to connect to it,
- automated and live **test procedures**, and the **results** of a full run in December 2026.

> [!NOTE]
> Everything here was validated by hand in a demo Google Cloud org. APIs marked Preview or
> `v1alpha` can change. Treat this as a lab guide, not a production reference architecture.

---

## Architecture (end to end)

```mermaid
flowchart LR
    subgraph IDP["Microsoft Entra ID (customer IdP)"]
        API["App registration: MCP API<br/>scope mcp.invoke<br/>v2 access tokens<br/>assignment required (group)"]
        CLI["App registration: GE Connector<br/>confidential client + PKCE<br/>redirect vertexaisearch.cloud.google.com/oauth-redirect"]
    end

    subgraph GCP_GE["Google Cloud project: Gemini Enterprise"]
        U(["Employee<br/>(Entra user via Workforce Identity Federation)"])
        GE["Gemini Enterprise app<br/>(location: us)"]
        CONN["Custom MCP connector<br/>imported from Agent Registry<br/>auth: OAuth 2.0 (Entra)"]
        REG["Agent Registry (us-central1)<br/>• MCP server: Trust Zone stub<br/>• Endpoint: login.microsoftonline.com"]
        AGW["Agent Gateway (us-central1)<br/>Google-managed, egress mode<br/>+ IAP REQUEST_AUTHZ policy"]
    end

    subgraph GCP_RUN["Google Cloud project: MCP server"]
        RUN["Cloud Run: trustzone-mcp-stub<br/>Cloud Run IAM: GE service agent only<br/>FastMCP + Entra JWT verification"]
        LOG["Cloud Logging<br/>per-request audit (claims, method, status)"]
        SM["Secret Manager<br/>connector client secret"]
    end

    DOCS["gofastmcp.com/mcp<br/>(public docs MCP, anonymous)"]

    U -->|"1. sign in (Entra, WIF)"| GE
    GE --> CONN
    CONN -->|"2. Authorize (first use)<br/>auth code + PKCE"| CLI
    CLI -.->|"issues access token for"| API
    CONN -->|"3. token exchange"| AGW
    AGW -->|"to registered endpoint"| IDP
    CONN -->|"4. MCP over Streamable HTTP<br/>Authorization: Bearer &lt;Entra JWT&gt;<br/>X-Serverless-Authorization: &lt;Google ID token&gt;"| AGW
    REG -.->|"allowed destinations"| AGW
    AGW -->|"5."| RUN
    RUN -->|"6. verify signature, iss, aud, scp, exp"| RUN
    RUN -->|"7. anonymous upstream call<br/>(user token NOT forwarded)"| DOCS
    RUN --> LOG
    SM -.->|"read once at connector setup"| CONN
```

### Request sequence

```mermaid
sequenceDiagram
    autonumber
    actor U as Employee (Entra)
    participant GE as Gemini Enterprise
    participant ID as Entra ID
    participant GW as Agent Gateway
    participant S as Cloud Run MCP stub
    U->>GE: "Use the Trust Zone connector to run whoami"
    Note over GE: Connector not authorized yet: no request is sent to S
    GE-->>U: Authorize prompt
    U->>ID: Sign in + consent (auth code + PKCE)
    ID-->>GE: Access token (aud = MCP API) + refresh token
    Note over GE,ID: Token exchange also goes through Agent Gateway
    GE->>GW: initialize / tools/list / tools/call + Bearer JWT
    GW->>S: forward (header unchanged)
    S->>S: verify JWT against Entra JWKS (iss, aud, scp, exp)
    S-->>GE: whoami claims, or 401 / 409 / JSON-RPC error
    GE-->>U: Answer
```

---

## What the Cloud Run service does (and why it exists)

The Cloud Run service (`server/main.py`) is a **stand-in for a partner's policy-enforcement MCP
endpoint**. A real partner endpoint would decide, per employee, whether an AI agent may call a tool,
then fetch that employee's credentials from a vault. To test the Google side honestly, we needed an
endpoint that:

1. **Trusts nothing but a valid employee token.** Every MCP request (`initialize`,
   `notifications/initialized`, `tools/list`, `tools/call`) must carry an **Entra ID v2 access
   token** for the *MCP API* app registration, with scope `mcp.invoke`. The server checks:
   - the **signature** against Entra's published keys (JWKS),
   - the **issuer** (`https://login.microsoftonline.com/<tenant>/v2.0`),
   - the **audience** (the MCP API app's client ID),
   - the **scope** (`mcp.invoke`),
   - **expiry**.

   Anything else gets `401` with an RFC 6750 `WWW-Authenticate` header and a pointer to
   RFC 9728 protected-resource metadata. This uses FastMCP's `AzureJWTVerifier` and
   `RemoteAuthProvider`.

2. **Proves who called.** A `whoami` tool returns the verified claims (`iss`, `aud`, `oid`,
   `preferred_username`, `scp`, `iat`, `exp`). This is the evidence that the token reached the
   server unchanged.

3. **Is useful to talk to.** `search_fastmcp_docs` searches the public FastMCP documentation
   (`gofastmcp.com/mcp`). The upstream call is **anonymous**: the employee's token is **never
   forwarded** to a third party. Forwarding it would be the "token passthrough" anti-pattern that
   the MCP authorization spec forbids.

4. **Speaks the partner's error language.** These simulate what a real policy engine returns:
   - `trustzone_sensitive_action` → JSON-RPC error **`-32005`** with a **receipt ID** and an
     approval link (policy denial),
   - `trustzone_request_approval` → MCP tool error with an **approval link**,
   - `SIMULATE_409=AgentNotSetUp|AgentNotUnlocked` → **HTTP 409** with a setup message and link.

5. **Can force token-refresh scenarios.** `MAX_TOKEN_AGE_SECONDS=N` rejects otherwise-valid tokens
   older than N seconds with `401 error="invalid_token"`. This tests whether the client refreshes
   and retries.

6. **Leaves an audit trail.** An ASGI middleware writes one structured Cloud Logging line per
   request: JSON-RPC method, HTTP status, which auth header was present, the **decoded claims
   (never the raw token)**, and why a token was rejected. `scripts/stub_mode.sh logs` prints it as
   a table.

**Hosting choices:**
- **Cloud Run IAM stays on.** Only the Gemini Enterprise service agent
  (`service-<PROJECT_NUMBER>@gcp-sa-discoveryengine.iam.gserviceaccount.com`) has
  `roles/run.invoker`. Gemini Enterprise sends its own Google ID token in
  `X-Serverless-Authorization` and leaves the employee's `Authorization` header intact. That
  gives two independent layers: Google proves *which platform* is calling, and Entra proves
  *which employee*.
- **Built from a plain `Dockerfile`** (`python:3.12-slim`, non-root user), pinned to `fastmcp==4.2.7`.

| Environment variable | Purpose |
|---|---|
| `TENANT_ID` | Entra tenant GUID (issuer + JWKS) |
| `API_CLIENT_ID` | Audience: client ID of the *MCP API* app registration |
| `BASE_URL` | Public URL of the service (for RFC 9728 metadata) |
| `MAX_TOKEN_AGE_SECONDS` | `0` = off. Otherwise reject tokens older than N seconds (refresh test). |
| `SIMULATE_409` | empty = off, `AgentNotSetUp` or `AgentNotUnlocked` (error-surfacing test) |
| `UPSTREAM_MCP` | Upstream docs MCP (default `https://gofastmcp.com/mcp`) |

---

## Results (live run, December 2026)

| # | Requirement | Result | Evidence |
|---|---|---|---|
| 1 | Admin registers a remote MCP server and attaches it to agents with **no agent code** | ✅ Pass | Agent Registry entry + custom MCP connector created by admin API calls only |
| 2 | **Per-user OAuth** against the customer's IdP (Entra): confidential client, PKCE, `offline_access`, admin consent | ✅ Pass | First use shows Authorize → Entra popup → connected per user |
| 3 | IdP **JWT reaches the server unchanged** on every MCP request, with the configured audience | ✅ Pass | Valid Entra v2 JWT (`aud` = MCP API, `scp` = `mcp.invoke`) on `initialize`, `notifications/initialized`, `tools/list`, `tools/call` |
| 4 | **No fallback credential** (no service account, agent identity, API key, or placeholder) | ✅ Pass | All 8 negative tests refused with 401 (see below). Nothing reached the server before consent. After 401s, Gemini Enterprise retried only with the user's own token. |
| 5 | **Refresh on expiry**: on `401 error="invalid_token"`, refresh and retry once | ❌ Gap | Gemini Enterprise retried 5× in about 10 s with the **same** token. **No call** to the token endpoint. |
| 6 | **Server messages reach the user** | 🟡 Partial | ✅ MCP tool errors (receipt ID, approval link) were shown verbatim (links wrapped in a Google redirect). ❌ HTTP 401/409 response bodies were not shown; the tools just disappeared. |

Negative test suite (`tests/test_negative.py`), all **401**:

- no `Authorization` header
- empty `Bearer`
- literal `ANONYMOUS_TOKEN`
- Google user access token
- Google-signed ID token
- forged JWT with the correct issuer, audience and scope but the wrong signing key
- forged JWT with the wrong audience
- `Basic` auth

Other observations:
- Gemini Enterprise's MCP client identifies itself as `google-adk/…`.
- Gemini Enterprise shows its own confirmation card before calling tools that aren't marked read-only.

---

## Lessons learned (things that cost us time)

1. **A new Agent Gateway denies all egress until you attach a REQUEST_AUTHZ policy.**
   - Symptom: gateway logs show `enforcedGatewaySecurityPolicy … default_denied`, even for
     hosts registered in Agent Registry.
   - Fix: an IAP authz extension (metadata requires `iapPolicyVersion`) plus an authz policy that
     targets the gateway. See `infra/iap-authz-*.yaml`. Creating the policy takes 3–5 minutes.
2. **The connector's OAuth token exchange also goes through the Agent Gateway.**
   - Symptom: Gemini Enterprise shows *"The OAuth token endpoint returned a response that is not
     JSON. HTTP status: 403"*.
   - Fix: register `https://login.microsoftonline.com` in the same Agent Registry and add it to
     `allowedEgressFqdns`.
3. **Two org policies gate custom MCP connectors:**
   - `discoveryengine.managed.disableCustomMcpServerConnector` (override to `enforce: false`),
   - `discoveryengine.managed.allowedEgressFqdns` (list the MCP host and the IdP host).
4. **Location mapping:** a Gemini Enterprise app in `global` or `us` needs the gateway **and**
   registry in `us-central1`; `eu` needs `europe-west1`.
5. **Entra v2 tokens use the client-ID GUID as `aud`, not the `api://` URI.** Set
   `accessTokenAcceptedVersion: 2` on the API app, and request the full-URI scope
   (`api://<id>/mcp.invoke`).
6. **Cloud Run source deploys in a fresh project** can fail silently with buildpacks, and need
   `roles/run.builder` on the default compute service account. A plain Dockerfile is the reliable
   route.
7. **Licensing:** a fresh project may show "free trial ended" if the billing account or org
   already used its Gemini Enterprise trial.

---

## Reproduce it

**Prerequisites**
- A Google Cloud org with Gemini Enterprise licenses in the target location.
- A Workforce Identity Federation pool wired to your Entra tenant, set as the Gemini Enterprise
  identity provider for that location (`aclConfig` = `THIRD_PARTY`).
- An Entra admin role that can create app registrations and grant admin consent.

### 1. Entra ID
1. **MCP API app:**
   - Expose an API with App ID URI `api://<API_CLIENT_ID>` and a delegated scope `mcp.invoke`.
   - In the manifest, set `requestedAccessTokenVersion: 2`.
   - In Enterprise apps, set *Assignment required = Yes* and assign a demo group.
2. **GE Connector app:**
   - Platform **Web** (not SPA), redirect URI `https://vertexaisearch.cloud.google.com/oauth-redirect`.
   - Create a client secret.
   - Add API permissions `api://<API_CLIENT_ID>/mcp.invoke`, `openid`, `profile`, `offline_access`,
     then grant admin consent.
3. Store the client secret in Secret Manager without echoing it, for example by piping
   `az ad app credential reset … --query password -o tsv | gcloud secrets create <name> --data-file=-`.

### 2. Cloud Run MCP stub
```bash
gcloud run deploy trustzone-mcp-stub --source=server --region=us-central1 --project=$MCP_PROJECT \
  --no-allow-unauthenticated --max-instances=2 \
  --set-env-vars=TENANT_ID=$TENANT_ID,API_CLIENT_ID=$API_CLIENT_ID,BASE_URL=https://trustzone-mcp-stub-$MCP_PROJECT_NUMBER.us-central1.run.app
gcloud run services add-iam-policy-binding trustzone-mcp-stub --region=us-central1 --project=$MCP_PROJECT \
  --member=serviceAccount:service-$GE_PROJECT_NUMBER@gcp-sa-discoveryengine.iam.gserviceaccount.com \
  --role=roles/run.invoker
python tests/test_negative.py https://trustzone-mcp-stub-$MCP_PROJECT_NUMBER.us-central1.run.app/mcp --serverless
```

### 3. Gemini Enterprise project
1. Apply the org policy overrides in `infra/org-policies/` (`gcloud org-policies set-policy`).
2. Grant the Agent Platform and Gemini Enterprise service agents `roles/agentregistry.viewer`,
   `roles/apphub.viewer` and `roles/apphubendpoint.viewer`.
3. Create the gateway (`infra/agent-gateway.yaml`), the IAP authz extension and the policy
   (`infra/iap-authz-*.yaml`).
4. Register in Agent Registry (us-central1):
   - the MCP server, with `--mcp-server-spec-type=tool-spec` (content = the server's `tools/list`
     result),
   - `https://login.microsoftonline.com` as an endpoint, with `--endpoint-spec-type=no-spec`.
5. Create the Gemini Enterprise app and set
   `agentGatewaySetting.defaultEgressAgentGateway` to the gateway.
6. Run `scripts/create_oauth_connector.py <registry-mcp-server-name>` (env vars documented in
   the script).
7. Grant your Entra group `roles/discoveryengine.user` and assign Gemini Enterprise licenses.

### 4. Live tests (as an Entra user in the Gemini Enterprise web app)

| Test | Steps |
|---|---|
| Identity | *"Use the Trust Zone connector to run whoami"* → Authorize → check the claims |
| Refresh | `scripts/stub_mode.sh refresh 300`, wait more than 5 min, run `whoami` again, check `stub_mode.sh logs` |
| Tool errors | *"Use the Trust Zone connector to export the customer list"*, then *"…request approval…"* |
| HTTP errors | `scripts/stub_mode.sh 409 AgentNotSetUp`, run `whoami`, then `stub_mode.sh normal` |

---

## Repository layout

```
server/        FastMCP server (Cloud Run): main.py, Dockerfile, requirements.txt
tests/         test_negative.py: 8 non-Entra credential cases, expects 401 for all
scripts/       create_oauth_connector.py (GE custom MCP + Entra OAuth), stub_mode.sh (test modes + audit log)
infra/         Agent Gateway, IAP authz extension/policy, org policy override templates (placeholders)
```

## Security notes
- No secrets, tenant IDs, or project IDs are committed. Everything is passed by environment
  variable or placeholder.
- The IAP extension is in **DRY_RUN** for the lab. For production, enforce IAP / Unified Access
  Policies on the gateway, keep Cloud Run IAM restricted to the Gemini Enterprise service agent,
  and rotate the connector client secret.
- The audit log stores decoded claims (user principal name, object ID). Treat it as personal data.

## Clean up
- Delete the connector collection, Gemini Enterprise app, gateway, authz policy and extension,
  and registry entries.
- Delete the Cloud Run service and the secret.
- Remove the org policy overrides.
- Delete both Entra app registrations and the demo group.
