// The Portal's API client: every call the UI makes, against the real
// guarded routes of the standalone stack, same-origin through the API
// gateway. This module is DOM-free so the node:test suite can drive it with
// a mocked fetch — app.js wires it to the page.
//
// Hard rules (ADR-0032 §1, §5):
// - the bearer token comes from the caller (the tab's sessionStorage via
//   app.js) and rides the Authorization header only — never a cookie,
//   never the URL, never a log;
// - the Portal makes no authorization decision: a 400/403 from a service
//   is surfaced as-is, never worked around;
// - repository registration is by connector catalog key only — this module
//   never sends a URL.

/** One failed API call: the HTTP status plus the service's error message. */
export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** The minimal delegation the factory path needs (the live smoke's own
 * shape): one scope, one hour. */
export const DELEGATION_SCOPES = ["events.agent"];
export const DELEGATION_TTL_SECONDS = 3600;

/** A unique, human-traceable agent name for one assignment. */
export function uniqueAgentName(username) {
  const base = String(username || "user")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32) || "user";
  const suffix = crypto.randomUUID().slice(0, 8);
  return `portal-${base}-${suffix}`;
}

/** The actions the UI offers for one item, mirroring the status machines
 * (workitems status.rs) as ergonomics ONLY — the guard and the ops layer
 * stay the authority and may still refuse with a 400/403 the UI surfaces.
 * Actions: "assign", "approve", "reject", "markDone", "markReady", "cancel". */
export function availableActions(item) {
  const status = item.status;
  if (status === "done" || status === "cancelled") return [];
  if (item.type_name === "epic") {
    if (status === "backlog") return ["markReady", "cancel"];
    if (status === "ready") return ["markDone", "cancel"];
    return ["cancel"];
  }
  // stories
  switch (status) {
    case "ready":
      return ["assign", "cancel"];
    case "in_progress":
    case "implementing":
      return ["cancel"];
    case "in_review":
      return ["approve", "reject", "markDone", "cancel"];
    case "pr_review":
      return ["approve", "reject", "cancel"];
    default:
      return ["cancel"];
  }
}

/** Whether a rejection of this item requires a non-empty comment (the
 * contract: a rejection at `pr_review` is the feedback the new attempt
 * starts from). */
export function decideCommentRequired(item) {
  return item.status === "pr_review";
}

/** Parses the run-output framing: one JSON run event per blank-line
 * separated chunk (`text/event-stream`, non-standard — no `data:` prefix).
 * A trailing truncated frame (byte-capped read) is skipped. */
export function parseRunEvents(text) {
  const events = [];
  for (const frame of String(text).split("\n\n")) {
    const trimmed = frame.trim();
    if (!trimmed) continue;
    try {
      events.push(JSON.parse(trimmed));
    } catch {
      // a partial trailing frame from a bounded read — ignored
    }
  }
  return events;
}

/** Returns the value as a clickable URL ONLY when it parses as a valid
 * https URL (scheme `https:` alone); anything else (`javascript:`, `http:`,
 * `data:`, protocol-relative, garbage, non-strings) returns null so the UI
 * renders it as inert text. PR links come from service data and are never
 * trusted blindly. */
export function safeHttpsUrl(value) {
  if (typeof value !== "string" || !value) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

/** The display shape of an item's optional external reference (ADR-0035
 * §7): the provider tag, the external number, a SAFE https URL for it
 * (`safeHttpsUrl` — null when the stored value is not one, so the UI
 * renders inert text and never trusts service data blindly), and the
 * labels as data. Returns null for a platform-native item or garbage —
 * the UI then renders nothing. */
export function externalRefView(externalRef) {
  if (!externalRef || typeof externalRef !== "object") return null;
  const provider =
    typeof externalRef.provider === "string" && externalRef.provider ? externalRef.provider : "external";
  const number =
    externalRef.external_number === undefined || externalRef.external_number === null
      ? ""
      : String(externalRef.external_number);
  const labels = Array.isArray(externalRef.labels)
    ? externalRef.labels.filter((label) => typeof label === "string")
    : [];
  return {
    provider,
    number,
    text: number ? `${provider} #${number}` : provider,
    href: safeHttpsUrl(externalRef.url),
    labels,
  };
}

/** The execution view out of a `GET /v0/executions/{id}` response: the
 * route answers the view DIRECTLY (`{execution_id, name, version, status,
 * created_at, …}` — the `/steps` route is the one wrapping it in
 * `{children, steps, view}`). Tolerates both shapes; anything else reads
 * as an empty view. */
export function executionViewOf(detail) {
  if (!detail || typeof detail !== "object") return {};
  if (detail.view && typeof detail.view === "object") return detail.view;
  return detail;
}

/** Builds the client over a fetch implementation. `getToken` returns the
 * current bearer (or null); `onUnauthorized` fires once per 401 so the UI
 * can drop the session and return to the sign-in view. */
export function createClient({ fetchImpl, baseUrl = "", getToken = () => null, onUnauthorized = () => {} }) {
  const doFetch = fetchImpl || ((...args) => fetch(...args));

  async function request(method, path, body) {
    const headers = { Accept: "application/json" };
    const token = getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
    const init = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const response = await doFetch(`${baseUrl}${path}`, init);
    if (response.status === 401) {
      onUnauthorized();
      throw new ApiError(401, "the session is missing or expired — sign in again");
    }
    const text = await response.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!response.ok) {
      const message =
        data && typeof data.error === "string" ? data.error : `the service answered HTTP ${response.status}`;
      throw new ApiError(response.status, message);
    }
    return data;
  }

  return {
    /** POST /v0/tokens/exchange — the only public door. */
    exchange(username, password) {
      return request("POST", "/v0/tokens/exchange", { username, password });
    },

    /** GET /v0/projects — the caller's visible projects. */
    listProjects() {
      return request("GET", "/v0/projects");
    },

    /** POST /v0/projects. */
    createProject(name, description) {
      const body = { name };
      if (description && description.trim()) body.description = description.trim();
      return request("POST", "/v0/projects", body);
    },

    /** GET /v0/projects/{id} — {project, members, repositories}. */
    readProject(id) {
      return request("GET", `/v0/projects/${encodeURIComponent(id)}`);
    },

    /** GET /v0/projects/{id}/items — the project's tickets, oldest first. */
    listProjectItems(id) {
      return request("GET", `/v0/projects/${encodeURIComponent(id)}/items`);
    },

    /** POST /v0/projects/{id}/repositories — by catalog key, never a URL. */
    registerRepository(projectId, key) {
      return request("POST", `/v0/projects/${encodeURIComponent(projectId)}/repositories`, {
        key,
        provider: "github",
      });
    },

    /** POST /v0/items — an Epic or a Story (the caller shapes the body:
     * type_name, title, project_id, and for a story parent_id,
     * target_repo, acceptance_criteria). */
    createItem(item) {
      return request("POST", "/v0/items", item);
    },

    /** GET /v0/items/{id} — {item, proposals, activity, attempts}. */
    readItem(id) {
      return request("GET", `/v0/items/${encodeURIComponent(id)}`);
    },

    /** POST /v0/delegations — mint the agent with a strict-subset scope. */
    createDelegation(agentName, scopes = DELEGATION_SCOPES, ttlSeconds = DELEGATION_TTL_SECONDS) {
      return request("POST", "/v0/delegations", {
        agent_name: agentName,
        scopes,
        ttl_seconds: ttlSeconds,
      });
    },

    /** POST /v0/items/{id}/assign — after the delegation exists. */
    assignItem(id, assigneeId, delegationId) {
      return request("POST", `/v0/items/${encodeURIComponent(id)}/assign`, {
        assignee_id: assigneeId,
        delegation_id: delegationId,
      });
    },

    /** POST /v0/items/{id}/decide — approve, or reject with the review
     * comment the contract requires at `pr_review`. */
    decideItem(item, approved, comment) {
      const trimmed = (comment || "").trim();
      if (!approved && decideCommentRequired(item) && !trimmed) {
        throw new ApiError(400, "a rejection at `pr_review` requires the review comment");
      }
      const body = { approved };
      if (trimmed) body.comment = trimmed;
      return request("POST", `/v0/items/${encodeURIComponent(item.id)}/decide`, body);
    },

    /** POST /v0/items/{id}/transition — a manual status move (cancel,
     * mark done, mark ready), first-writer-wins in the service. */
    transitionItem(id, to) {
      return request("POST", `/v0/items/${encodeURIComponent(id)}/transition`, { to });
    },

    /** GET /v0/agents/{runId} — the run record with its artifacts. */
    readRun(runId) {
      return request("GET", `/v0/agents/${encodeURIComponent(runId)}`);
    },

    /** GET /v0/executions/{id} — the execution view with its steps. */
    readExecution(executionId) {
      return request("GET", `/v0/executions/${encodeURIComponent(executionId)}`);
    },

    /** GET /v0/agents/{runId}/artifacts/{artifactId} — the bytes, with the
     * caller's bearer (never a presigned URL). Returns a Blob. */
    async fetchArtifact(runId, artifactId) {
      const headers = {};
      const token = getToken();
      if (token) headers.Authorization = `Bearer ${token}`;
      const response = await doFetch(
        `${baseUrl}/v0/agents/${encodeURIComponent(runId)}/artifacts/${encodeURIComponent(artifactId)}`,
        { headers },
      );
      if (response.status === 401) {
        onUnauthorized();
        throw new ApiError(401, "the session is missing or expired — sign in again");
      }
      if (!response.ok) {
        let message = `the service answered HTTP ${response.status}`;
        try {
          const data = JSON.parse(await response.text());
          if (data && typeof data.error === "string") message = data.error;
        } catch {
          // keep the generic message
        }
        throw new ApiError(response.status, message);
      }
      return response.blob();
    },

    /** GET /v0/agents/{runId}/output — a bounded read of the run's output
     * stream (the JSON-per-blank-line framing), parsed by parseRunEvents.
     * The read stops at `maxBytes` or `budgetMs`, whichever comes first;
     * the stream is then cancelled — polling is the accepted posture, the
     * SSE framing is not "fixed" here. */
    async fetchOutput(runId, { maxBytes = 65536, budgetMs = 8000 } = {}) {
      const headers = {};
      const token = getToken();
      if (token) headers.Authorization = `Bearer ${token}`;
      const response = await doFetch(`${baseUrl}/v0/agents/${encodeURIComponent(runId)}/output`, { headers });
      if (response.status === 401) {
        onUnauthorized();
        throw new ApiError(401, "the session is missing or expired — sign in again");
      }
      if (!response.ok) {
        throw new ApiError(response.status, `the output stream answered HTTP ${response.status}`);
      }
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      const deadline = Date.now() + budgetMs;
      let text = "";
      try {
        while (text.length < maxBytes && Date.now() < deadline) {
          const remaining = deadline - Date.now();
          const chunk = await Promise.race([
            reader.read(),
            new Promise((resolve) => setTimeout(() => resolve({ timeout: true }), remaining)),
          ]);
          if (chunk.timeout) break;
          if (chunk.done) break;
          text += decoder.decode(chunk.value, { stream: true });
        }
      } finally {
        try {
          await reader.cancel();
        } catch {
          // the stream may already be closed
        }
      }
      return text;
    },
  };
}
