/**
 * Read-only access mode.
 *
 * A read-only session gets two independent guards:
 *
 * 1. Tool exposure: after every tool is registered, any tool that does not
 *    advertise `readOnlyHint: true` (see tools/annotations.ts) is removed, so
 *    the client never lists it and cannot call it. A tool with no annotation
 *    is treated as a write and removed (fail closed).
 * 2. Transport: the CwManageClient built for the session refuses every
 *    non-GET request before it reaches the network (see api-client.ts), so a
 *    tool that is mislabelled read-only still cannot change Manage data.
 *
 * Read-only comes from MCP_READ_ONLY (whole server), from an Entra token that
 * carries only the read-only app role, or from the static bearer token unless
 * MCP_BEARER_TOKEN_ACCESS=read-write.
 */

import type { McpServer, RegisteredTool } from "@modelcontextprotocol/sdk/server/mcp.js";

const TRUTHY = new Set(["1", "true", "yes", "on"]);

/** True when a flag value means "on" (1, true, yes, on; case-insensitive). */
export function isTruthyFlag(value: string | undefined): boolean {
  return value !== undefined && TRUTHY.has(value.trim().toLowerCase());
}

/** MCP_READ_ONLY forces every session on this server to read-only. */
export function isReadOnlyEnv(): boolean {
  return typeof process !== "undefined" && isTruthyFlag(process.env.MCP_READ_ONLY);
}

/**
 * Access level for the static bearer token (MCP_BEARER_TOKEN). It bypasses
 * Entra sign-in, the app-role check and MFA, so it is read-only unless
 * MCP_BEARER_TOKEN_ACCESS=read-write is set explicitly.
 */
export function staticBearerIsReadOnly(): boolean {
  const value = (process.env.MCP_BEARER_TOKEN_ACCESS ?? "").trim().toLowerCase();
  return value !== "read-write";
}

/**
 * Remove every registered tool that is not explicitly read-only.
 *
 * Reads the SDK's private tool registry. If that shape ever changes this
 * throws instead of silently leaving write tools exposed; the caller must
 * not serve a read-only session on a server it could not restrict.
 *
 * @returns the names of the tools that were removed, sorted.
 */
export function restrictToReadOnlyTools(server: McpServer): string[] {
  const registry = (server as unknown as { _registeredTools?: unknown })._registeredTools;
  if (registry === null || typeof registry !== "object") {
    throw new Error(
      "Read-only mode: cannot read the MCP SDK tool registry, refusing to serve write tools.",
    );
  }

  const removed: string[] = [];
  for (const [name, tool] of Object.entries(registry as Record<string, RegisteredTool>)) {
    if (tool?.annotations?.readOnlyHint === true) continue;
    if (typeof tool?.remove !== "function") {
      throw new Error(`Read-only mode: cannot remove tool '${name}', refusing to serve it.`);
    }
    tool.remove();
    removed.push(name);
  }

  const left = Object.values(registry as Record<string, RegisteredTool>);
  if (left.some((tool) => tool?.annotations?.readOnlyHint !== true)) {
    throw new Error("Read-only mode: a write tool is still registered after filtering.");
  }
  return removed.sort();
}
