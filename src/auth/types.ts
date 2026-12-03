export interface EntraConfig {
  tenantId: string;
  clientId: string;
  audience: string; // api://<clientId>
  extraAudiences: string[]; // additional accepted audiences (e.g. Teams federated connector)
  requiredRole: string; // read-write app role, e.g. "CWM.Access"
  readOnlyRole?: string; // read-only app role, e.g. "CWM.Read"; undefined disables it
  serverUrl: string; // https://mcp.yourdomain.com (no trailing slash)
  bearerToken?: string; // static token for Claude Code CLI fallback
}

export interface EntraIdentity {
  upn: string;
  name?: string;
  roles: string[];
  oid: string;
  /** True when the token carries the read-only role but not the read-write role. */
  readOnly: boolean;
}

export class AuthError extends Error {
  constructor(
    message: string,
    public readonly statusCode: 401 | 403,
  ) {
    super(message);
    this.name = "AuthError";
  }
}
