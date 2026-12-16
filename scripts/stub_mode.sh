#!/bin/bash
# Toggle Trust Zone MCP stub test modes and read its per-request audit log.
#   scripts/stub_mode.sh normal              # all test modes off
#   scripts/stub_mode.sh refresh 300         # 401 invalid_token for tokens older than 300 s
#   scripts/stub_mode.sh 409 AgentNotSetUp   # HTTP 409 AgentNotSetUp for valid tokens
#   scripts/stub_mode.sh 409 AgentNotUnlocked
#   scripts/stub_mode.sh logs [minutes]      # method, status, decoded claims per request
# Required env: PROJECT_ID, REGION (default us-central1), SERVICE (default trustzone-mcp-stub)
set -euo pipefail
: "${PROJECT_ID:?set PROJECT_ID}"
REGION="${REGION:-us-central1}"
SERVICE="${SERVICE:-trustzone-mcp-stub}"
A=(--project="$PROJECT_ID" --region="$REGION" --quiet)
case "${1:-}" in
  normal)  gcloud run services update "$SERVICE" "${A[@]}" --update-env-vars=MAX_TOKEN_AGE_SECONDS=0,SIMULATE_409= ;;
  refresh) gcloud run services update "$SERVICE" "${A[@]}" --update-env-vars=MAX_TOKEN_AGE_SECONDS="${2:-300}",SIMULATE_409= ;;
  409)     gcloud run services update "$SERVICE" "${A[@]}" --update-env-vars=MAX_TOKEN_AGE_SECONDS=0,SIMULATE_409="${2:-AgentNotSetUp}" ;;
  logs)
    gcloud logging read "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"$SERVICE\" AND jsonPayload.event:*" \
      --project="$PROJECT_ID" --freshness="${2:-30}m" --limit=200 --order=asc \
      --format='table(timestamp.date("%H:%M:%S"),jsonPayload.event,jsonPayload.jsonrpc_method,jsonPayload.status,jsonPayload.auth_header,jsonPayload.claims.iss.segment(2),jsonPayload.claims.aud,jsonPayload.claims.preferred_username,jsonPayload.claims.iat,jsonPayload.reason)' ;;
  *) sed -n '2,9p' "$0"; exit 1 ;;
esac
