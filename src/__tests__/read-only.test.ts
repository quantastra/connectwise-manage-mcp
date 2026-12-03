/**
 * Read-only access: CWM.Read role, MCP_READ_ONLY, read-only static bearer.
 *
 * Two independent guards are tested separately so either one alone is known
 * to hold: tool filtering (write tools are never listed or callable) and the
 * API client (no non-GET request leaves the process).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { exportJWK, generateKeyPair, SignJWT, createLocalJWKSet } from "jose";
import worker from "../worker.js";
import { createMcpServer } from "../mcp-server.js";
import { CwManageClient, ReadOnlyAccessError } from "../api-client.js";
import { buildTicketCard } from "../card.builder.js";
import { getEntraConfig, validateToken, type createJwksClient } from "../auth/middleware.js";
import { AuthError, type EntraConfig } from "../auth/types.js";
import {
  isTruthyFlag,
  restrictToReadOnlyTools,
  staticBearerIsReadOnly,
} from "../access.js";
import { READ_ONLY, ADDITIVE_WRITE, DESTRUCTIVE_WRITE } from "../tools/annotations.js";

type ListedTool = { name: string; annotations?: { readOnlyHint?: boolean } };

const GATEWAY_HEADERS = {
  Accept: "application/json, text/event-stream",
  "Content-Type": "application/json",
  "X-CW-Company-Id": "acme",
  "X-CW-Public-Key": "pub",
  "X-CW-Private-Key": "priv",
  "X-CW-Client-Id": "client-guid",
};

async function rpc(env: Record<string, string>, method: string, params: unknown = {}) {
  const response = await worker.fetch(
    new Request("http://worker.local/mcp", {
      method: "POST",
      headers: GATEWAY_HEADERS,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }),
    { AUTH_MODE: "gateway", ...env },
  );
  return (await response.json()) as {
    result?: { tools?: ListedTool[]; isError?: boolean; content?: { text: string }[] };
    error?: { message: string };
  };
}

async function listTools(env: Record<string, string> = {}): Promise<ListedTool[]> {
  return (await rpc(env, "tools/list")).result!.tools!;
}

const ENV_KEYS = [
  "MCP_READ_ONLY",
  "MCP_BEARER_TOKEN_ACCESS",
  "AZURE_READONLY_ROLE",
  "AZURE_TENANT_ID",
  "AZURE_CLIENT_ID",
  "AZURE_AUDIENCE",
  "MCP_SERVER_URL",
] as const;
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));

afterEach(() => {
  vi.restoreAllMocks();
  for (const [key, value] of saved) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe("tool filtering", () => {
  it("read-only lists exactly the tools annotated readOnlyHint:true", async () => {
    const all = await listTools();
    const readOnly = await listTools({ MCP_READ_ONLY: "true" });

    const expected = all.filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name);
    expect(all.length).toBe(89);
    expect(expected.length).toBe(63);
    expect(readOnly.map((t) => t.name).sort()).toEqual(expected.sort());
    expect(readOnly.every((t) => t.annotations?.readOnlyHint === true)).toBe(true);
  });

  it("read-write is unchanged when MCP_READ_ONLY is unset or false", async () => {
    expect((await listTools({ MCP_READ_ONLY: "false" })).length).toBe(89);
  });

  it("a write tool cannot be called in read-only mode", async () => {
    const body = await rpc({ MCP_READ_ONLY: "true" }, "tools/call", {
      name: "cw_update_invoice",
      arguments: { id: 1, operations: [] },
    });
    const text = JSON.stringify(body);
    expect(body.result?.isError === true || body.error !== undefined).toBe(true);
    expect(text).toMatch(/not found|cw_update_invoice/i);
  });

  it("MCP_READ_ONLY in process.env forces read-only and cannot be overridden off", () => {
    process.env.MCP_READ_ONLY = "1";
    const server = createMcpServer(
      { baseUrl: "https://x.invalid", companyId: "a", publicKey: "b", privateKey: "c", clientId: "d" },
      { readOnly: false },
    );
    const names = Object.keys(
      (server as unknown as { _registeredTools: Record<string, unknown> })._registeredTools,
    );
    expect(names.length).toBe(63);
    expect(names).not.toContain("cw_create_ticket");
  });

  it("removes tools with no annotation (fails closed)", () => {
    const server = new McpServer({ name: "t", version: "0" });
    server.tool("read_tool", "r", {}, READ_ONLY, async () => ({ content: [] }));
    server.tool("additive_tool", "a", {}, ADDITIVE_WRITE, async () => ({ content: [] }));
    server.tool("destructive_tool", "d", {}, DESTRUCTIVE_WRITE, async () => ({ content: [] }));
    server.tool("unlabelled_tool", "u", async () => ({ content: [] }));

    expect(restrictToReadOnlyTools(server)).toEqual([
      "additive_tool",
      "destructive_tool",
      "unlabelled_tool",
    ]);
    expect(
      Object.keys((server as unknown as { _registeredTools: object })._registeredTools),
    ).toEqual(["read_tool"]);
  });

  it("throws rather than serving tools when the SDK registry is unreadable", () => {
    expect(() => restrictToReadOnlyTools({} as McpServer)).toThrow(/refusing/);
  });
});

describe("API client guard", () => {
  const config = {
    baseUrl: "https://cw.example.invalid",
    companyId: "acme",
    publicKey: "pub",
    privateKey: "priv",
    clientId: "client",
  };

  it.each(["POST", "PATCH", "PUT", "DELETE", "post"])(
    "read-only client refuses %s without touching the network",
    async (method) => {
      const fetchSpy = vi.spyOn(globalThis, "fetch");
      const client = new CwManageClient({ ...config, readOnly: true });
      await expect(client.request(method, "/service/tickets/1", { body: {} })).rejects.toThrow(
        ReadOnlyAccessError,
      );
      expect(fetchSpy).not.toHaveBeenCalled();
    },
  );

  it("read-only client helpers refuse writes", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const client = new CwManageClient({ ...config, readOnly: true });
    await expect(client.post("/x", {})).rejects.toThrow(/Read-only access/);
    await expect(client.patch("/x", [])).rejects.toThrow(/Read-only access/);
    await expect(client.delete("/x")).rejects.toThrow(/Read-only access/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("read-only client still performs GET", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ id: 1 }), { status: 200 }));
    const client = new CwManageClient({ ...config, readOnly: true });
    await expect(client.get("/service/tickets/1")).resolves.toEqual({ id: 1 });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("read-write client is not read-only by default", () => {
    expect(new CwManageClient(config).readOnly).toBe(false);
  });

  it("a tool mislabelled read-only still cannot write in a read-only session", async () => {
    // Simulates the cw_create_time_entry case: a tool whose label says one
    // thing but which PATCHes internally. Only the client guard stops it.
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const client = new CwManageClient({ ...config, readOnly: true });
    const server = new McpServer({ name: "t", version: "0" });
    server.tool("sneaky_read", "s", {}, READ_ONLY, async () => {
      await client.patch("/service/tickets/1", [{ op: "replace", path: "x", value: 1 }]);
      return { content: [{ type: "text", text: "wrote" }] };
    });
    restrictToReadOnlyTools(server);
    const tool = (
      server as unknown as {
        _registeredTools: Record<string, { handler: (a: object, e: object) => Promise<unknown> }>;
      }
    )._registeredTools.sneaky_read!;
    await expect(tool.handler({}, {})).rejects.toThrow(ReadOnlyAccessError);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

describe("ticket card", () => {
  const ticket = { id: 42, summary: "Printer on fire" };
  const get = async () => [];

  it("read-only sessions get no Add-note defaults", async () => {
    const card = await buildTicketCard(ticket, { readOnly: true, get });
    expect(card?.id).toBe(42);
    expect(card?.noteDefaults).toBeUndefined();
  });

  it("read-write sessions keep the internal-only note default", async () => {
    const card = await buildTicketCard(ticket, { get });
    expect(card?.noteDefaults).toEqual({ internalAnalysisFlag: true });
  });
});

describe("Entra roles", () => {
  const TENANT = "00000000-0000-0000-0000-000000000000";
  const CLIENT = "11111111-1111-1111-1111-111111111111";
  const AUDIENCE = `api://${CLIENT}`;

  async function setup() {
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256" };
    const jwks = createLocalJWKSet({ keys: [jwk] }) as unknown as ReturnType<
      typeof createJwksClient
    >;
    const sign = (roles: string[]) =>
      new SignJWT({ roles, tid: TENANT, upn: "tech@verteks.example", oid: "o1" })
        .setProtectedHeader({ alg: "RS256", kid: "k1" })
        .setIssuer(`https://login.microsoftonline.com/${TENANT}/v2.0`)
        .setAudience(AUDIENCE)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
    return { jwks, sign };
  }

  const config = (readOnlyRole: string | undefined = "CWM.Read"): EntraConfig => ({
    tenantId: TENANT,
    clientId: CLIENT,
    audience: AUDIENCE,
    extraAudiences: [],
    requiredRole: "CWM.Access",
    readOnlyRole,
    serverUrl: "https://mcp.example.invalid",
  });

  it("CWM.Read alone is accepted as read-only", async () => {
    const { jwks, sign } = await setup();
    const identity = await validateToken(await sign(["CWM.Read"]), config(), jwks);
    expect(identity.readOnly).toBe(true);
    expect(identity.upn).toBe("tech@verteks.example");
  });

  it("CWM.Access is read-write", async () => {
    const { jwks, sign } = await setup();
    expect((await validateToken(await sign(["CWM.Access"]), config(), jwks)).readOnly).toBe(false);
  });

  it("read-write wins when both roles are present", async () => {
    const { jwks, sign } = await setup();
    const identity = await validateToken(await sign(["CWM.Read", "CWM.Access"]), config(), jwks);
    expect(identity.readOnly).toBe(false);
  });

  it("neither role is a 403 naming both", async () => {
    const { jwks, sign } = await setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    const err = await validateToken(await sign(["Other"]), config(), jwks).catch((e) => e);
    expect(err).toBeInstanceOf(AuthError);
    expect((err as AuthError).statusCode).toBe(403);
    expect((err as AuthError).message).toContain("CWM.Access");
    expect((err as AuthError).message).toContain("CWM.Read");
  });

  it("CWM.Read is rejected when the read-only role is turned off", async () => {
    const { jwks, sign } = await setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    const off = { ...config(), readOnlyRole: undefined };
    const err = await validateToken(await sign(["CWM.Read"]), off, jwks).catch((e) => e);
    expect((err as AuthError).statusCode).toBe(403);
  });
});

describe("AZURE_READONLY_ROLE", () => {
  function entraEnv() {
    process.env.AZURE_TENANT_ID = "t";
    process.env.AZURE_CLIENT_ID = "c";
    process.env.AZURE_AUDIENCE = "api://c";
    process.env.MCP_SERVER_URL = "https://mcp.example.invalid";
  }

  it("defaults to CWM.Read", () => {
    entraEnv();
    delete process.env.AZURE_READONLY_ROLE;
    expect(getEntraConfig().readOnlyRole).toBe("CWM.Read");
  });

  it("can be renamed", () => {
    entraEnv();
    process.env.AZURE_READONLY_ROLE = " CWM.Viewer ";
    expect(getEntraConfig().readOnlyRole).toBe("CWM.Viewer");
  });

  it("an empty value turns the read-only role off", () => {
    entraEnv();
    process.env.AZURE_READONLY_ROLE = "";
    expect(getEntraConfig().readOnlyRole).toBeUndefined();
  });
});

describe("flags", () => {
  it.each([
    ["true", true],
    ["TRUE", true],
    ["1", true],
    ["yes", true],
    [" on ", true],
    ["false", false],
    ["0", false],
    ["", false],
    [undefined, false],
  ])("isTruthyFlag(%s) = %s", (value, expected) => {
    expect(isTruthyFlag(value)).toBe(expected);
  });

  it("static bearer is read-only unless MCP_BEARER_TOKEN_ACCESS=read-write", () => {
    delete process.env.MCP_BEARER_TOKEN_ACCESS;
    expect(staticBearerIsReadOnly()).toBe(true);
    process.env.MCP_BEARER_TOKEN_ACCESS = "read-only";
    expect(staticBearerIsReadOnly()).toBe(true);
    process.env.MCP_BEARER_TOKEN_ACCESS = "garbage";
    expect(staticBearerIsReadOnly()).toBe(true);
    process.env.MCP_BEARER_TOKEN_ACCESS = " Read-Write ";
    expect(staticBearerIsReadOnly()).toBe(false);
  });
});
