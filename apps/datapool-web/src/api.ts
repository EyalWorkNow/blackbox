// Thin client for the control API (same origin). Every call carries the
// in-memory access token and, when the user has chosen one, X-BB-Tenant.
import { authHeaders, refresh } from "./auth";

export type DeviceState = "approved" | "suspended" | "revoked";
export type Role = "owner" | "admin" | "member" | "auditor" | "guest";
export type Membership = { tenant_id: string; tenant_slug: string; membership_id: string; role: Role };
export type Me = { memberships: Membership[]; account_code?: string };
export type Workspace = { id: string; name: string; ingestion_mode: "scanned" | "opaque" };
export type Member = { membership_id: string; role: Role; display_name: string; status: "active" | "suspended" | "removed" };
export type Dataset = { id: string; workspace_id: string; name: string; description: string; created_at: string; asset_count: number };
export type Folder = { id: string; dataset_id: string; parent_id: string | null; name: string; asset_count: number };
export type Asset = {
  id: string;
  dataset_id: string;
  folder_id: string | null;
  name: string;
  content_type: string;
  classification: "public" | "internal" | "confidential" | "restricted";
  lifecycle: "active" | "archived" | "tombstoned" | "purging";
  owner_membership_id: string;
  tags: string[];
  provenance: { source: string; note?: string };
  retention_until: string | null;
  legal_hold: boolean;
  purge_after: string | null;
  created_at: string;
  can_open?: boolean;
};
export type Grant = { id: string; asset_id: string; membership_id: string; actions: string[]; expires_at: string | null; revoked_at: string | null };
export type RoomVersion = { id: string; seq: number; published_at: string | null };
export type RoomFolder = { id: string; key: string; name: string; position: number };
export type Room = {
  id: string;
  workspace_id: string;
  name: string;
  state: "draft" | "published" | "closed";
  template: string;
  nda_required: boolean;
  folders: RoomFolder[];
  published_version: RoomVersion | null;
  draft_version?: RoomVersion | null;
};
export type RoomDocument = { asset_id: string; folder_id: string; name: string; content_type: string; classification: string };
export type RoomGuest = { membership_id: string; display_name: string; role: Role; status: string; grant_id: string; expires_at: string | null; expired: boolean };
export type InvitationInfo = { id: string; email: string; expires_at: string; status: "pending" | "redeemed" | "revoked" | "expired" };
export type Invitation = { id: string; room_id: string; email: string; expires_at: string; token: string };
export type AuditEvent = {
  event_id: string;
  occurred_at: string;
  action: string;
  decision: "allow" | "deny" | "n/a";
  reason_code?: string;
  actor: { type: string; id: string };
  target: { type: string; id: string };
  correlation_id: string;
};
export type Question = { id: string; room_id: string; asset_id: string | null; body: string; mine: boolean; created_at: string; answers: Answer[] };
export type Answer = { id: string; question_id: string; body: string; approved: boolean; created_at: string };

// Fixed, user-facing messages per API error code (the API's own messages are
// fixed too and never carry internal reasons).
const messages: Record<string, string> = {
  AUTH_REQUIRED: "Your session has ended. Please sign in again.",
  STEP_UP: "This action needs a fresh sign-in with your authenticator app.",
  ACCESS_DENIED: "You do not have permission to do this.",
  NOT_FOUND: "Not found, or you do not have access to it.",
  CONFLICT: "This cannot be done in the current state.",
  INVALID_REQUEST: "Some of the information is not valid. Please check it and try again.",
  DEPENDENCY_UNAVAILABLE: "The service is temporarily unavailable (authorization state is being reconciled). Please retry shortly.",
  RATE_LIMITED: "Too many attempts. Please wait a moment and try again.",
  NETWORK: "The server could not be reached. Check your connection and retry.",
  INTERNAL: "Something went wrong on the server. Please retry; if it persists, contact support with the reference below.",
};

export class ApiError extends Error {
  constructor(
    public code: string,
    public status: number,
    public correlationId = "",
  ) {
    super(messages[code] ?? messages.INTERNAL);
  }
}

let tenant: string | null = null;
export function setTenant(t: string | null) {
  tenant = t;
}
export function currentTenant() {
  return tenant;
}

type Opts = { method?: string; body?: unknown; raw?: boolean; blob?: boolean; signal?: AbortSignal };

export async function call<T>(path: string, opts: Opts = {}, retried = false): Promise<T> {
  const method = opts.method ?? (opts.body !== undefined ? "POST" : "GET");
  const headers: Record<string, string> = await authHeaders(method, path);
  if (tenant) headers["X-BB-Tenant"] = tenant;
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  let r: Response;
  try {
    r = await fetch(path, {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      credentials: "omit",
      cache: "no-store",
      signal: opts.signal,
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError("NETWORK", 0);
  }
  if (r.status === 401 && !retried && !(r.headers.get("WWW-Authenticate") ?? "").includes("insufficient_user_authentication") && (await refresh())) {
    return call<T>(path, opts, true);
  }
  if (!r.ok) {
    if (r.status === 429) throw new ApiError("RATE_LIMITED", 429, r.headers.get("X-Correlation-ID") ?? "");
    if (r.status === 401 && (r.headers.get("WWW-Authenticate") ?? "").includes("insufficient_user_authentication")) {
      throw new ApiError("STEP_UP", 401, r.headers.get("X-Correlation-ID") ?? "");
    }
    let code = "INTERNAL";
    let corr = r.headers.get("X-Correlation-ID") ?? "";
    try {
      const b = (await r.json()) as { code?: string; correlation_id?: string };
      code = b.code ?? code;
      corr = b.correlation_id ?? corr;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(code, r.status, corr);
  }
  if (opts.blob) return (await r.blob()) as T;
  if (opts.raw) return (await r.text()) as T;
  return (await r.json()) as T;
}

const q = (params: Record<string, string | undefined>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : "";
};

export type Device = { id: string; membership_id: string; key_thumbprint: string; state: string };
export type SecurityOverview = {
  tenant: { id: string; slug: string; state: string; tombstone_retention_seconds: number };
  authz_ready: boolean;
  counts: Record<string, number>;
  supervisor: { kill_switch: boolean; audit_chain: boolean };
  checked_at: string;
  rollback_anchor: string;
};
export type AgentAudit = { configured: boolean; entries: number; verified: boolean; head: { seq: number; hash: string } | null; error: string | null; recent: { seq: number; kind: string; subject: string; at: string }[] };

export type AssetVersion = { seq: number; size_bytes: number; sha256: string; state: "awaiting_upload" | "available" | "rejected"; uploaded_at: string | null };

export type AssetVersion = { seq: number; size_bytes: number; sha256: string; state: "awaiting_upload" | "available" | "rejected"; uploaded_at: string | null };

export const api = {
  me: () => call<Me>("/v1/me"),
  workspaces: () => call<{ items: Workspace[] }>("/v1/workspaces"),
  setIngestionMode: (id: string, mode: Workspace["ingestion_mode"]) =>
    call<{ id: string; ingestion_mode: string; previous: string }>(`/v1/workspaces/${id}/ingestion-mode`, { method: "PUT", body: { mode } }),
  members: () => call<{ items: Member[] }>("/v1/members"),
  addMember: (account_code: string, role: string, display_name: string) => call<Member>("/v1/members", { body: { account_code, role, display_name } }),
  removeMember: (id: string) => call<Member>(`/v1/members/${id}/remove`, { method: "POST" }),
  datasets: () => call<{ items: Dataset[] }>("/v1/datasets"),
  createDataset: (workspace_id: string, name: string, description: string) => call<Dataset>("/v1/datasets", { body: { workspace_id, name, description } }),
  folders: (ds: string) => call<{ items: Folder[] }>(`/v1/datasets/${ds}/folders`),
  createFolder: (ds: string, name: string) => call<Folder>(`/v1/datasets/${ds}/folders`, { body: { name } }),
  assets: (p: { dataset_id?: string; folder_id?: string; tag?: string; q?: string; cursor?: string }) =>
    call<{ items: Asset[]; total: number; next_cursor?: string }>(`/v1/assets${q({ ...p, limit: "50" })}`),
  asset: (id: string) => call<Asset>(`/v1/assets/${id}`),
  createAsset: (body: Record<string, unknown>) => call<Asset>("/v1/assets", { body }),
  tombstone: (id: string) => call<Asset>(`/v1/assets/${id}/tombstone`, { method: "POST" }),
  restore: (id: string) => call<Asset>(`/v1/assets/${id}/restore`, { method: "POST" }),
  hold: (id: string) => call<Asset>(`/v1/assets/${id}/legal-hold`, { method: "POST" }),
  retention: (id: string, retention_until: string) => call<Asset>(`/v1/assets/${id}/retention`, { body: { retention_until } }),
  purge: (id: string) => call<{ id: string; lifecycle: string }>(`/v1/assets/${id}/purge`, { method: "POST" }),
  grants: (id: string) => call<{ items: Grant[] }>(`/v1/assets/${id}/grants`),
  grant: (id: string, membership_id: string, actions: string[], expires_at: string | null) =>
    call<Grant>(`/v1/assets/${id}/grants`, { body: { membership_id, actions, expires_at } }),
  revokeGrant: (id: string) => call<Grant>(`/v1/grants/${id}/revoke`, { method: "POST" }),
  rooms: () => call<{ items: Room[] }>("/v1/rooms"),
  room: (id: string) => call<Room>(`/v1/rooms/${id}`),
  createRoom: (workspace_id: string, name: string, template: string, nda_required: boolean) =>
    call<Room>("/v1/rooms", { body: { workspace_id, name, template, nda_required } }),
  roomDocuments: (id: string, version: "published" | "draft") => call<{ version: RoomVersion; items: RoomDocument[] }>(`/v1/rooms/${id}/documents?version=${version}`),
  addRoomDocument: (id: string, asset_id: string, folder_id: string) => call<RoomDocument>(`/v1/rooms/${id}/documents`, { body: { asset_id, folder_id } }),
  removeRoomDocument: (id: string, asset: string) => call<RoomDocument>(`/v1/rooms/${id}/documents/${asset}/remove`, { method: "POST" }),
  publish: (id: string) => call<RoomVersion>(`/v1/rooms/${id}/publish`, { method: "POST" }),
  invite: (id: string, email: string, expires_in_hours: number) => call<Invitation>(`/v1/rooms/${id}/invitations`, { body: { email, expires_in_hours } }),
  invitations: (id: string) => call<{ items: InvitationInfo[] }>(`/v1/rooms/${id}/invitations`),
  revokeInvitation: (id: string) => call<{ id: string }>(`/v1/invitations/${id}/revoke`, { method: "POST" }),
  guests: (id: string) => call<{ items: RoomGuest[] }>(`/v1/rooms/${id}/guests`),
  revokeGuest: (room: string, m: string) => call<unknown>(`/v1/rooms/${room}/guests/${m}/revoke`, { method: "POST" }),
  expireGuest: (room: string, m: string, expires_at: string) => call<{ expires_at: string }>(`/v1/rooms/${room}/guests/${m}/expiry`, { body: { expires_at } }),
  redeem: (token: string, accept_nda: boolean) =>
    call<{ status: "redeemed" | "nda_required"; tenant_id?: string; room_id?: string }>("/v1/invitations/redeem", { body: { token, accept_nda } }),
  questions: (room: string) => call<{ items: Question[] }>(`/v1/rooms/${room}/questions`),
  ask: (room: string, body: string, asset_id: string | null) => call<Question>(`/v1/rooms/${room}/questions`, { body: { body, asset_id } }),
  answer: (question: string, body: string) => call<Answer>(`/v1/questions/${question}/answers`, { body: { body } }),
  approve: (answer: string) => call<Answer>(`/v1/answers/${answer}/approve`, { method: "POST" }),
  health: () => call<{ status: string }>("/v1/healthz"),
  overview: () => call<SecurityOverview>("/v1/security/overview"),
  devices: (after?: string) => call<{ items: Device[]; next_after?: string; admin_htu: string | null }>(`/v1/devices${after ? `?after=${after}` : ""}`),
  setDeviceState: (id: string, state: DeviceState, gatewayProof: string) =>
    call<{ device_id: string; state: DeviceState; result: string }>(`/v1/devices/${id}/state/${state}`, { body: { gateway_proof: gatewayProof } }),
  policies: () => call<{ items: { id: string; name: string; version: number }[] }>("/v1/policies"),
  kill: (subject: string) => call<{ killed: boolean }>("/v1/security/kill", { body: subject ? { subject } : {} }),
  agentAudit: () => call<AgentAudit>("/v1/security/agent-audit"),
  versions: (id: string) => call<{ items: AssetVersion[] }>(`/v1/assets/${id}/versions`),
  protectedFile: (id: string) => call<Blob>(`/v1/assets/${id}/versions/latest/content`, { blob: true }),
  audit: (limit = 200) => call<{ items: AuditEvent[] }>(`/v1/audit/events?limit=${limit}`),
  auditExport: (format: "csv" | "json") => call<string>(`/v1/audit/events?format=${format}&limit=5000`, { raw: true }),
};
