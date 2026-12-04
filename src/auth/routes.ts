import type { IncomingMessage, ServerResponse } from "node:http";
import type { EntraConfig } from "./types.js";
import { parseRequestTarget } from "../request-target.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const json = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(json),
  });
  res.end(json);
}

/**
 * An OAuth error code as RFC 6749 defines one: a short token such as
 * "invalid_grant". Anything else is replaced, so no free text from the
 * identity provider reaches a log.
 */
export function safeOAuthErrorCode(value: unknown): string {
  return typeof value === "string" && /^[a-z_]{1,40}$/.test(value) ? value : "unrecognised_error";
}

/**
 * Host part of a client redirect URI, for logs. Lets a log reader tell
 * claude.ai from chatgpt.com without logging the full URI. Anything that is
 * not a plain https hostname is reported as "other"; absent is "none".
 */
export function redirectHostLabel(uri: unknown): string {
  if (typeof uri !== "string" || uri === "") return "none";
  try {
    const url = new URL(uri);
    const host = url.hostname.toLowerCase();
    return url.protocol === "https:" && /^[a-z0-9.-]{1,100}$/.test(host) ? host : "other";
  } catch {
    return "other";
  }
}

/** OAuth grant type for logs: the two this server supports, else "other". */
export function grantTypeLabel(value: unknown): string {
  return value === "authorization_code" || value === "refresh_token" ? value : "other";
}

/**
 * One JSON line per auth step. Together these show where a session ends:
 * client_registered and authorize_redirect mark a full (interactive) sign-in,
 * token_issued with grant_type=refresh_token marks a silent refresh, and
 * token_exchange_rejected / bearer_rejected show why one failed. No token,
 * code, URI or Azure response text is ever included.
 */
function logAuthEvent(event: Record<string, string | number | boolean>): void {
  console.error(JSON.stringify(event));
}

const MAX_BODY_BYTES = 65_536; // 64 KB — sufficient for any OAuth request body

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on("data", (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

// ---------------------------------------------------------------------------
// RFC 9728 — OAuth Protected Resource Metadata
// GET /.well-known/oauth-protected-resource
// ---------------------------------------------------------------------------

export function handleProtectedResource(
  res: ServerResponse,
  config: EntraConfig,
): void {
  sendJson(res, 200, {
    resource: `${config.serverUrl}/mcp`,
    authorization_servers: [config.serverUrl],
    bearer_methods_supported: ["header"],
    scopes_supported: [`api://${config.clientId}/access_as_user`],
  });
}

// ---------------------------------------------------------------------------
// RFC 8414 — Authorization Server Metadata
// GET /.well-known/oauth-authorization-server
//
// IMPORTANT: issuer must equal serverUrl (not Azure AD's issuer).
// Claude.ai validates issuer === the URL prefix used to fetch this document.
// ---------------------------------------------------------------------------

export function handleAuthServerMetadata(
  res: ServerResponse,
  config: EntraConfig,
): void {
  sendJson(res, 200, {
    issuer: config.serverUrl,
    authorization_endpoint: `${config.serverUrl}/authorize`,
    token_endpoint: `${config.serverUrl}/token`,
    registration_endpoint: `${config.serverUrl}/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [
      `api://${config.clientId}/access_as_user`,
      "openid",
      "profile",
      "email",
      "offline_access",
    ],
  });
}

// ---------------------------------------------------------------------------
// Dynamic Client Registration (RFC 7591)
// POST /register
//
// Azure AD doesn't support open DCR. We return the pre-registered client_id
// and echo back the client's requested redirect_uris so any MCP client
// (Claude.ai, VS Code / GitHub Copilot, Copilot Studio, Foundry agents, etc.)
// can proceed with the OAuth flow. Azure AD enforces redirect_uri allowlist at
// the /authorize step — these are not validated here.
// ---------------------------------------------------------------------------

export async function handleRegister(
  req: IncomingMessage,
  res: ServerResponse,
  config: EntraConfig,
): Promise<void> {
  const rawBody = await readBody(req);

  let requestedRedirectUris: string[] = [];
  if (rawBody) {
    try {
      const parsed = JSON.parse(rawBody) as { redirect_uris?: unknown };
      if (Array.isArray(parsed.redirect_uris)) {
        requestedRedirectUris = parsed.redirect_uris.filter(
          (u): u is string => typeof u === "string",
        );
      }
    } catch {
      // Non-JSON body — ignore and fall through with empty list
    }
  }

  logAuthEvent({ event: "client_registered", client: redirectHostLabel(requestedRedirectUris[0]) });

  sendJson(res, 201, {
    client_id: config.clientId,
    client_id_issued_at: Math.floor(Date.now() / 1000),
    redirect_uris: requestedRedirectUris,
    grant_types: ["authorization_code", "refresh_token"],
    token_endpoint_auth_method: "none",
  });
}

// ---------------------------------------------------------------------------
// Authorization proxy
// GET /authorize
//
// Rewrites the request for Azure AD:
//   - Replaces client_id with AZURE_CLIENT_ID
//   - Replaces scope with the API scope
//   - Passes PKCE params and redirect_uri through unchanged
// ---------------------------------------------------------------------------

export function handleAuthorize(
  req: IncomingMessage,
  res: ServerResponse,
  config: EntraConfig,
): void {
  // Parsed against a fixed base, never the client-supplied Host header.
  const incomingUrl = parseRequestTarget(req.url);
  if (!incomingUrl) {
    sendJson(res, 400, { error: "invalid_request" });
    return;
  }

  const azureParams = new URLSearchParams();

  // Pass through PKCE and flow params
  for (const key of [
    "response_type",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "response_mode",
    "login_hint",
  ]) {
    const val = incomingUrl.searchParams.get(key);
    if (val !== null) azureParams.set(key, val);
  }

  // Override client_id and scope
  azureParams.set("client_id", config.clientId);
  azureParams.set(
    "scope",
    `api://${config.clientId}/access_as_user openid profile email offline_access`,
  );

  const azureAuthUrl =
    `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize?` +
    azureParams.toString();

  logAuthEvent({
    event: "authorize_redirect",
    client: redirectHostLabel(incomingUrl.searchParams.get("redirect_uri")),
  });

  res.writeHead(302, { Location: azureAuthUrl });
  res.end();
}

// ---------------------------------------------------------------------------
// Token proxy
// POST /token
//
// Proxies the token exchange to Azure AD, replacing client_id.
// ---------------------------------------------------------------------------

export async function handleToken(
  req: IncomingMessage,
  res: ServerResponse,
  config: EntraConfig,
): Promise<void> {
  const body = await readBody(req);
  const params = new URLSearchParams(body);
  const grantType = grantTypeLabel(params.get("grant_type"));

  // Override client_id; drop resource (Azure AD v2 uses scope, not resource —
  // sending both causes AADSTS9010010 when they don't match)
  params.set("client_id", config.clientId);
  params.delete("resource");

  // If scope is present (e.g. sent by Claude.ai), replace it with our API scope
  if (params.has("scope")) {
    params.set(
      "scope",
      `api://${config.clientId}/access_as_user openid profile email offline_access`,
    );
  }

  const azureTokenUrl = `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`;

  try {
    const azureRes = await fetch(azureTokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: params.toString(),
    });

    const azureBody = await azureRes.text();
    if (azureRes.status !== 200) {
      let sanitized: { error: string; error_description?: string };
      try {
        const parsed = JSON.parse(azureBody) as { error?: string; error_description?: string };
        sanitized = {
          error: parsed.error ?? "invalid_request",
          error_description: parsed.error_description,
        };
      } catch {
        sanitized = { error: "invalid_request" };
      }
      // Log the status and the OAuth error code only. The raw Azure body is
      // never logged: it can carry tenant detail, trace ids and token material.
      console.error(
        JSON.stringify({
          event: "token_exchange_rejected",
          grant_type: grantType,
          status: azureRes.status,
          error: safeOAuthErrorCode(sanitized.error),
        }),
      );
      res.writeHead(azureRes.status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(sanitized));
      return;
    }

    // Record whether Entra issued a refresh token and the access token's
    // lifetime. Only the field's presence and the number are logged.
    let expiresIn = -1;
    let refreshIssued = false;
    try {
      const parsed = JSON.parse(azureBody) as { expires_in?: unknown; refresh_token?: unknown };
      const raw = Number(parsed.expires_in);
      if (Number.isFinite(raw)) expiresIn = Math.round(raw);
      refreshIssued = typeof parsed.refresh_token === "string" && parsed.refresh_token !== "";
    } catch {
      // Not JSON: pass it through unchanged, log what we know.
    }
    logAuthEvent({
      event: "token_issued",
      grant_type: grantType,
      expires_in: expiresIn,
      refresh_token_issued: refreshIssued,
    });

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(azureBody);
  } catch (err) {
    // The error can hold request detail in its cause chain. Log its name only.
    console.error(
      JSON.stringify({
        event: "token_proxy_error",
        error: err instanceof Error ? err.name : "unknown",
      }),
    );
    res.writeHead(502, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "token_proxy_error", error_description: "Failed to reach Azure AD" }));
  }
}
