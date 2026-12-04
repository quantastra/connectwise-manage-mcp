/**
 * Auth session telemetry: one JSON line per auth step, so container logs show
 * whether a client is refreshing silently or being sent back to sign in.
 * Every test also checks that no secret value reaches the log.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { IncomingMessage, ServerResponse } from "node:http";
import { EventEmitter } from "node:events";
import { exportJWK, generateKeyPair, SignJWT, createLocalJWKSet } from "jose";
import {
  grantTypeLabel,
  handleAuthorize,
  handleRegister,
  handleToken,
  redirectHostLabel,
} from "../auth/routes.js";
import { validateToken, type createJwksClient } from "../auth/middleware.js";
import type { EntraConfig } from "../auth/types.js";

const config = {
  tenantId: "00000000-0000-0000-0000-000000000000",
  clientId: "11111111-1111-1111-1111-111111111111",
  audience: "api://11111111-1111-1111-1111-111111111111",
  extraAudiences: [],
  requiredRole: "CWM.Access",
  readOnlyRole: "CWM.Read",
  serverUrl: "https://mcp.example.invalid",
} as EntraConfig;

let lines: string[];

beforeEach(() => {
  lines = [];
  vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
    lines.push(args.map(String).join(" "));
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

/** Parsed JSON log events (non-JSON lines skipped). */
function events(): Record<string, unknown>[] {
  return lines.flatMap((line) => {
    try {
      const parsed = JSON.parse(line) as unknown;
      return parsed && typeof parsed === "object" ? [parsed as Record<string, unknown>] : [];
    } catch {
      return [];
    }
  });
}

function bodyRequest(body: string, url = "/"): IncomingMessage {
  const req = new EventEmitter() as unknown as IncomingMessage;
  (req as unknown as { url: string }).url = url;
  queueMicrotask(() => {
    (req as unknown as EventEmitter).emit("data", Buffer.from(body));
    (req as unknown as EventEmitter).emit("end");
  });
  return req;
}

function captureResponse() {
  const captured: { status?: number; headers?: Record<string, string>; body?: string } = {};
  const res = {
    writeHead(status: number, headers?: Record<string, string>) {
      captured.status = status;
      captured.headers = headers;
      return res;
    },
    setHeader() {},
    end(body?: string) {
      captured.body = body;
    },
  } as unknown as ServerResponse;
  return { res, captured };
}

function azure(body: unknown, status = 200) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(
      new Response(typeof body === "string" ? body : JSON.stringify(body), { status }),
    ),
  );
}

describe("labels", () => {
  it.each([
    ["https://claude.ai/api/mcp/auth_callback", "claude.ai"],
    ["https://chatgpt.com/connector/oauth/abc123", "chatgpt.com"],
    ["http://claude.ai/cb", "other"],
    ["not a url", "other"],
    ["", "none"],
    [undefined, "none"],
  ])("redirectHostLabel(%s) = %s", (uri, expected) => {
    expect(redirectHostLabel(uri)).toBe(expected);
  });

  it.each([
    ["authorization_code", "authorization_code"],
    ["refresh_token", "refresh_token"],
    ["password", "other"],
    [null, "other"],
  ])("grantTypeLabel(%s) = %s", (value, expected) => {
    expect(grantTypeLabel(value)).toBe(expected);
  });
});

describe("token_issued", () => {
  it("records a silent refresh, the lifetime and that a new refresh token came back", async () => {
    azure({
      access_token: "SECRET-ACCESS",
      refresh_token: "SECRET-REFRESH-NEW",
      expires_in: 4799,
      token_type: "Bearer",
    });
    const { res, captured } = captureResponse();

    await handleToken(
      bodyRequest("grant_type=refresh_token&refresh_token=SECRET-REFRESH-OLD&client_id=x"),
      res,
      config,
    );

    expect(captured.status).toBe(200);
    expect(events()).toEqual([
      { event: "token_issued", grant_type: "refresh_token", expires_in: 4799, refresh_token_issued: true },
    ]);
    expect(lines.join("\n")).not.toMatch(/SECRET-/);
  });

  it("records when Entra issues no refresh token (offline_access missing)", async () => {
    azure({ access_token: "SECRET-ACCESS", expires_in: "3600" });
    await handleToken(
      bodyRequest("grant_type=authorization_code&code=SECRET-CODE&code_verifier=SECRET-VERIFIER"),
      captureResponse().res,
      config,
    );

    expect(events()).toEqual([
      { event: "token_issued", grant_type: "authorization_code", expires_in: 3600, refresh_token_issued: false },
    ]);
    expect(lines.join("\n")).not.toMatch(/SECRET-/);
  });

  it("passes a non-JSON 200 through unchanged and still logs", async () => {
    azure("not json");
    const { res, captured } = captureResponse();
    await handleToken(bodyRequest("grant_type=refresh_token"), res, config);

    expect(captured.body).toBe("not json");
    expect(events()).toEqual([
      { event: "token_issued", grant_type: "refresh_token", expires_in: -1, refresh_token_issued: false },
    ]);
  });

  it("labels a rejected refresh with its grant type", async () => {
    azure({ error: "invalid_grant", error_description: "AADSTS700082 SECRET-TRACE" }, 400);
    await handleToken(
      bodyRequest("grant_type=refresh_token&refresh_token=SECRET-REFRESH"),
      captureResponse().res,
      config,
    );

    expect(events()).toEqual([
      { event: "token_exchange_rejected", grant_type: "refresh_token", status: 400, error: "invalid_grant" },
    ]);
    expect(lines.join("\n")).not.toMatch(/SECRET-|AADSTS/);
  });
});

describe("interactive sign-in markers", () => {
  it("logs authorize_redirect with the client host only", () => {
    const { res, captured } = captureResponse();
    const url =
      "/authorize?response_type=code&redirect_uri=" +
      encodeURIComponent("https://claude.ai/api/mcp/auth_callback") +
      "&state=SECRET-STATE&code_challenge=SECRET-CHALLENGE&code_challenge_method=S256";

    handleAuthorize({ url } as IncomingMessage, res, config);

    expect(captured.status).toBe(302);
    expect(events()).toEqual([{ event: "authorize_redirect", client: "claude.ai" }]);
    expect(lines.join("\n")).not.toMatch(/SECRET-|auth_callback/);
  });

  it("logs client_registered with the client host only", async () => {
    await handleRegister(
      bodyRequest(
        JSON.stringify({ redirect_uris: ["https://chatgpt.com/connector/oauth/SECRET-CALLBACK"] }),
      ),
      captureResponse().res,
      config,
    );

    expect(events()).toEqual([{ event: "client_registered", client: "chatgpt.com" }]);
    expect(lines.join("\n")).not.toMatch(/SECRET-/);
  });
});

describe("bearer_rejected", () => {
  async function signer() {
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256" };
    const jwks = createLocalJWKSet({ keys: [jwk] }) as unknown as ReturnType<typeof createJwksClient>;
    const sign = (exp: number) =>
      new SignJWT({ roles: ["CWM.Access"], tid: config.tenantId, upn: "SECRET-UPN@example.com" })
        .setProtectedHeader({ alg: "RS256", kid: "k1" })
        .setIssuer(`https://login.microsoftonline.com/${config.tenantId}/v2.0`)
        .setAudience(config.audience)
        .setIssuedAt(exp - 3600)
        .setExpirationTime(exp)
        .sign(privateKey);
    return { jwks, sign };
  }

  it("reports an expired token and how long ago it expired", async () => {
    const { jwks, sign } = await signer();
    const now = Math.floor(Date.now() / 1000);
    await expect(validateToken(await sign(now - 600), config, jwks)).rejects.toThrow();

    const rejected = events().find((e) => e.event === "bearer_rejected");
    expect(rejected?.reason).toBe("expired");
    expect(rejected?.expired_seconds_ago).toBeGreaterThanOrEqual(600);
    expect(rejected?.expired_seconds_ago).toBeLessThan(700);
    expect(lines.join("\n")).not.toContain("SECRET-UPN");
  });

  it("reports a token that is invalid for another reason", async () => {
    const { jwks } = await signer();
    const other = await signer(); // signed with a key this JWKS does not hold
    const now = Math.floor(Date.now() / 1000);
    await expect(validateToken(await other.sign(now + 600), config, jwks)).rejects.toThrow();

    expect(events().find((e) => e.event === "bearer_rejected")).toEqual({
      event: "bearer_rejected",
      reason: "invalid",
    });
  });
});
