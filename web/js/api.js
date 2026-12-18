// API client: one fetch wrapper with timeout + error normalization.
// Every view talks to the backend through here so failure handling
// (timeout, structured {"error": …} bodies, network down) is uniform.

export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const DEFAULT_TIMEOUT_MS = 10000;

async function request(path, { method = "GET", body = undefined, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetch(path, {
      method,
      signal: controller.signal,
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    if (error && error.name === "AbortError") {
      throw new ApiError(`Request timed out after ${Math.round(timeoutMs / 1000)}s. Is the local server running?`);
    }
    throw new ApiError("Cannot reach the local PromptFirewall API. Check that the server is running, then retry.");
  } finally {
    clearTimeout(timer);
  }

  let data = null;
  const text = await response.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    const detail = data && typeof data.error === "string" ? data.error : `Request failed (${response.status}).`;
    throw new ApiError(detail, response.status);
  }
  return data;
}

function queryString(params) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") query.set(key, String(value));
  }
  const serialized = query.toString();
  return serialized ? `?${serialized}` : "";
}

export const api = {
  health: () => request("/api/health", { timeoutMs: 4000 }),
  status: () => request("/api/status", { timeoutMs: 6000 }),
  policies: () => request("/api/policies"),
  analytics: (range = "24h") => request(`/api/analytics?range=${encodeURIComponent(range)}`),
  rules: () => request("/api/rules"),
  samples: () => request("/api/samples"),
  evaluate: () => request("/api/evaluate", { timeoutMs: 30000 }),
  logs: (params = {}) => request(`/api/logs${queryString(params)}`),
  event: (id) => request(`/api/events/${encodeURIComponent(id)}`),
  scan: (text, mode = "input") => {
    if (mode === "output") return request("/api/scan/output", { method: "POST", body: { text } });
    if (mode === "demo") return request("/api/demo", { method: "POST", body: { text } });
    return request("/api/scan", { method: "POST", body: { text } });
  },
  simulate: () => request("/api/demo/simulate", { method: "POST", body: {}, timeoutMs: 30000 }),
  seed: () => request("/api/demo/seed", { method: "POST", body: {}, timeoutMs: 30000 }),
  reset: () => request("/api/demo/reset", { method: "POST", body: { confirm: true } }),
};

// v4.0.0 platform API (session-cookie authenticated).
const P = "/api/platform";
export const platformApi = {
  session: () => request(`${P}/auth/session`),
  register: (body) => request(`${P}/auth/register`, { method: "POST", body }),
  login: (body) => request(`${P}/auth/login`, { method: "POST", body }),
  logout: () => request(`${P}/auth/logout`, { method: "POST", body: {} }),
  me: () => request(`${P}/auth/me`),
  forgotPassword: (email) => request(`${P}/auth/forgot-password`, { method: "POST", body: { email } }),
  resetPassword: (body) => request(`${P}/auth/reset-password`, { method: "POST", body }),
  changePassword: (body) => request(`${P}/auth/change-password`, { method: "POST", body }),
  updateProfile: (body) => request(`${P}/auth/profile`, { method: "PATCH", body }),

  organizations: () => request(`${P}/organizations`),
  createOrganization: (name) => request(`${P}/organizations`, { method: "POST", body: { name } }),
  organization: (orgId) => request(`${P}/organizations/${orgId}`),
  updateOrganization: (orgId, body) => request(`${P}/organizations/${orgId}`, { method: "PATCH", body }),
  overview: (orgId) => request(`${P}/organizations/${orgId}/overview`),

  members: (orgId) => request(`${P}/organizations/${orgId}/members`),
  invite: (orgId, body) => request(`${P}/organizations/${orgId}/invitations`, { method: "POST", body }),
  acceptInvite: (token) => request(`${P}/invitations/accept`, { method: "POST", body: { token } }),
  updateMember: (orgId, memberId, body) =>
    request(`${P}/organizations/${orgId}/members/${memberId}`, { method: "PATCH", body }),
  removeMember: (orgId, memberId) =>
    request(`${P}/organizations/${orgId}/members/${memberId}`, { method: "DELETE" }),

  applications: (orgId) => request(`${P}/organizations/${orgId}/applications`),
  createApplication: (orgId, body) =>
    request(`${P}/organizations/${orgId}/applications`, { method: "POST", body }),
  application: (orgId, appId) => request(`${P}/organizations/${orgId}/applications/${appId}`),
  updateApplication: (orgId, appId, body) =>
    request(`${P}/organizations/${orgId}/applications/${appId}`, { method: "PATCH", body }),

  apiKeys: (orgId) => request(`${P}/organizations/${orgId}/api-keys`),
  createApiKey: (orgId, appId, body) =>
    request(`${P}/organizations/${orgId}/applications/${appId}/api-keys`, { method: "POST", body }),
  revokeApiKey: (orgId, keyId) =>
    request(`${P}/organizations/${orgId}/api-keys/${keyId}/revoke`, { method: "POST", body: {} }),
  rotateApiKey: (orgId, keyId) =>
    request(`${P}/organizations/${orgId}/api-keys/${keyId}/rotate`, { method: "POST", body: {} }),

  policies: (orgId) => request(`${P}/organizations/${orgId}/policies`),
  createPolicy: (orgId, body) => request(`${P}/organizations/${orgId}/policies`, { method: "POST", body }),
  publishPolicy: (orgId, policyId, body) =>
    request(`${P}/organizations/${orgId}/policies/${policyId}/publish`, { method: "POST", body }),
  policyVersions: (orgId, policyId) => request(`${P}/organizations/${orgId}/policies/${policyId}/versions`),
  rollbackPolicy: (orgId, policyId, toVersion) =>
    request(`${P}/organizations/${orgId}/policies/${policyId}/rollback`, {
      method: "POST", body: { to_version: toVersion },
    }),
  testPolicy: (orgId, body) => request(`${P}/organizations/${orgId}/policies/test`, { method: "POST", body }),

  events: (orgId, params = {}) => request(`${P}/organizations/${orgId}/events${queryString(params)}`),
  analytics: (orgId, days = 7) => request(`${P}/organizations/${orgId}/analytics?days=${days}`),
  usage: (orgId) => request(`${P}/organizations/${orgId}/usage`),
  plans: () => request(`${P}/plans`),
  publicPlans: () => request(`${P}/public/plans`),
  exportEvents: async (orgId) => {
    const response = await fetch(`${P}/organizations/${orgId}/events/export`, {
      credentials: "same-origin",
    });
    if (!response.ok) throw new Error("Export failed.");
    return response.blob();
  },

  // Aliases used by the v4 views.
  orgOverview: (orgId) => request(`${P}/organizations/${orgId}/overview`),
  orgAnalytics: (orgId, days = 30) => request(`${P}/organizations/${orgId}/analytics?days=${days}`),
  orgUsage: (orgId) => request(`${P}/organizations/${orgId}/usage`),
  inviteMember: (orgId, body) => request(`${P}/organizations/${orgId}/invitations`, { method: "POST", body }),

  adminOverview: () => request(`${P}/admin/overview`),
  adminOrganizations: () => request(`${P}/admin/organizations`),
  adminSetOrgStatus: (orgId, status) =>
    request(`${P}/admin/organizations/${orgId}/status`, { method: "POST", body: { status } }),
  adminSetOrgPlan: (orgId, planCode) =>
    request(`${P}/admin/organizations/${orgId}/plan`, { method: "POST", body: { plan_code: planCode } }),
  adminUsers: () => request(`${P}/admin/users`),
  adminAuditLogs: () => request(`${P}/admin/audit-logs`),
  adminFlags: () => request(`${P}/admin/feature-flags`),
  adminSetFlag: (key, enabled) =>
    request(`${P}/admin/feature-flags/${encodeURIComponent(key)}`, { method: "POST", body: { enabled } }),
  adminPlans: () => request(`${P}/admin/plans`),
  adminMonitoring: () => request(`${P}/admin/api-monitoring`),
};
