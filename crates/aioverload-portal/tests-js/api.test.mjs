// The Portal's client-side unit tests — node:test only, no dependency, no
// DOM: the api module is driven with a mocked fetch and the pure helpers
// (status-machine mirror, output framing, payloads) are asserted directly.
// Run: node --test crates/aioverload-portal/tests-js/

import test from "node:test";
import assert from "node:assert/strict";

import {
  ApiError,
  DELEGATION_SCOPES,
  DELEGATION_TTL_SECONDS,
  availableActions,
  createClient,
  decideCommentRequired,
  executionViewOf,
  externalRefView,
  parseRunEvents,
  safeHttpsUrl,
  uniqueAgentName,
} from "../assets/api.js";

/** A mock fetch recording every call and answering queued responses. */
function mockFetch(responses) {
  const calls = [];
  const queue = [...responses];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, init });
    const next = queue.length > 1 ? queue.shift() : queue[0];
    const { status = 200, body = {} } = next;
    return new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  };
  return { calls, fetchImpl };
}

function jsonOf(call) {
  return JSON.parse(call.init.body);
}

// ---------------------------------------------------------------------------
// Auth: the exchange, the token header, the 401/403 handling
// ---------------------------------------------------------------------------

test("the exchange posts username/password to /v0/tokens/exchange and returns the token", async () => {
  const { calls, fetchImpl } = mockFetch([
    { status: 200, body: { token: "v4.public.x", principal_id: "p", kind: "human", scopes: [], expires_at: "2026-12-09T13:00:00Z" } },
  ]);
  const client = createClient({ fetchImpl });
  const response = await client.exchange("alice", "s3cret");
  assert.equal(response.token, "v4.public.x");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/v0/tokens/exchange");
  assert.equal(calls[0].init.method, "POST");
  assert.deepEqual(jsonOf(calls[0]), { username: "alice", password: "s3cret" });
  // the exchange itself carries no Authorization header
  assert.equal(calls[0].init.headers.Authorization, undefined);
});

test("the bearer rides the Authorization header, never the URL", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 200, body: [] }]);
  const client = createClient({ fetchImpl, getToken: () => "tok-123" });
  await client.listProjects();
  assert.equal(calls[0].init.headers.Authorization, "Bearer tok-123");
  assert.ok(!calls[0].url.includes("tok-123"));
});

test("a 401 fires onUnauthorized and throws a 401 ApiError", async () => {
  const { fetchImpl } = mockFetch([{ status: 401, body: { error: "the token is expired" } }]);
  let fired = 0;
  const client = createClient({ fetchImpl, getToken: () => "tok", onUnauthorized: () => (fired += 1) });
  await assert.rejects(client.listProjects(), (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.status, 401);
    return true;
  });
  assert.equal(fired, 1);
});

test("a 403 surfaces the service's error message — never a workaround", async () => {
  const { fetchImpl } = mockFetch([{ status: 403, body: { error: "the guard denied workitems.items.create" } }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  await assert.rejects(client.createProject("nope"), (error) => {
    assert.equal(error.status, 403);
    assert.equal(error.message, "the guard denied workitems.items.create");
    return true;
  });
});

// ---------------------------------------------------------------------------
// Projects, repositories, items: the exact payloads of the real routes
// ---------------------------------------------------------------------------

test("createProject sends name plus an optional trimmed description", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 201, body: { id: "p1" } }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  await client.createProject("Factory", "  the smoke project  ");
  assert.deepEqual(jsonOf(calls[0]), { name: "Factory", description: "the smoke project" });
  await client.createProject("Bare", "   ");
  assert.deepEqual(jsonOf(calls[1]), { name: "Bare" });
});

test("registerRepository sends the catalog key and provider github — never a URL", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 200, body: {} }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  await client.registerRepository("p1", "smoke");
  assert.equal(calls[0].url, "/v0/projects/p1/repositories");
  assert.deepEqual(jsonOf(calls[0]), { key: "smoke", provider: "github" });
  assert.ok(!("url" in jsonOf(calls[0])), "no arbitrary URL ever rides the registration");
});

test("createItem posts the story shape to /v0/items", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 201, body: { id: "s1" } }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  await client.createItem({
    type_name: "story",
    title: "Write SMOKE.md",
    description: "one line",
    acceptance_criteria: "the file exists",
    parent_id: "e1",
    target_repo: "smoke",
    project_id: "p1",
  });
  assert.equal(calls[0].url, "/v0/items");
  assert.deepEqual(jsonOf(calls[0]), {
    type_name: "story",
    title: "Write SMOKE.md",
    description: "one line",
    acceptance_criteria: "the file exists",
    parent_id: "e1",
    target_repo: "smoke",
    project_id: "p1",
  });
});

// ---------------------------------------------------------------------------
// The delegation → assign couple and the decide/transition contracts
// ---------------------------------------------------------------------------

test("createDelegation sends the minimal scopes and TTL, then assign carries both ids", async () => {
  const { calls, fetchImpl } = mockFetch([
    { status: 200, body: { agent_id: "agent-1", delegation_id: "del-1" } },
    { status: 200, body: {} },
  ]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  const delegation = await client.createDelegation("portal-alice-abcd1234");
  assert.equal(calls[0].url, "/v0/delegations");
  assert.deepEqual(jsonOf(calls[0]), {
    agent_name: "portal-alice-abcd1234",
    scopes: ["events.agent"],
    ttl_seconds: 3600,
  });
  assert.deepEqual(DELEGATION_SCOPES, ["events.agent"]);
  assert.equal(DELEGATION_TTL_SECONDS, 3600);
  await client.assignItem("s1", delegation.agent_id, delegation.delegation_id);
  assert.equal(calls[1].url, "/v0/items/s1/assign");
  assert.deepEqual(jsonOf(calls[1]), { assignee_id: "agent-1", delegation_id: "del-1" });
});

test("a rejection at pr_review without a comment is refused before any call", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 200, body: {} }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  const item = { id: "s1", status: "pr_review" };
  assert.ok(decideCommentRequired(item));
  await assert.rejects(async () => client.decideItem(item, false, "   "), (error) => {
    assert.equal(error.status, 400);
    return true;
  });
  assert.equal(calls.length, 0, "no request was made without the required comment");
});

test("the decide and transition payloads match the contract", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 200, body: {} }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  await client.decideItem({ id: "s1", status: "in_review" }, true);
  assert.deepEqual(jsonOf(calls[0]), { approved: true }, "an approve carries no empty comment");
  await client.decideItem({ id: "s1", status: "pr_review" }, false, "please fix the diff");
  assert.deepEqual(jsonOf(calls[1]), { approved: false, comment: "please fix the diff" });
  await client.transitionItem("s1", "cancelled");
  assert.equal(calls[2].url, "/v0/items/s1/transition");
  assert.deepEqual(jsonOf(calls[2]), { to: "cancelled" });
});

// ---------------------------------------------------------------------------
// The status-machine mirror (ergonomics only) and the agent naming
// ---------------------------------------------------------------------------

test("availableActions mirrors the status machines", () => {
  const story = (status) => ({ type_name: "story", status });
  const epic = (status) => ({ type_name: "epic", status });
  assert.deepEqual(availableActions(story("ready")), ["assign", "cancel"]);
  assert.deepEqual(availableActions(story("in_progress")), ["cancel"]);
  assert.deepEqual(availableActions(story("in_review")), ["approve", "reject", "markDone", "cancel"]);
  assert.deepEqual(availableActions(story("implementing")), ["cancel"]);
  assert.deepEqual(availableActions(story("pr_review")), ["approve", "reject", "cancel"]);
  assert.deepEqual(availableActions(story("done")), []);
  assert.deepEqual(availableActions(story("cancelled")), []);
  assert.deepEqual(availableActions(epic("backlog")), ["markReady", "cancel"]);
  assert.deepEqual(availableActions(epic("ready")), ["markDone", "cancel"]);
  assert.deepEqual(availableActions(epic("done")), []);
  assert.ok(!decideCommentRequired(story("in_review")));
  assert.ok(decideCommentRequired(story("pr_review")));
});

test("uniqueAgentName is unique, prefixed and sanitized", () => {
  const a = uniqueAgentName("Alice Example");
  const b = uniqueAgentName("Alice Example");
  assert.notEqual(a, b);
  assert.match(a, /^portal-alice-example-[0-9a-f]{8}$/);
  assert.match(uniqueAgentName("???"), /^portal-user-[0-9a-f]{8}$/);
});

// ---------------------------------------------------------------------------
// The PR-link scheme guard: only https:// is ever clickable — a refused
// value returns null (the UI renders inert text) with NO fetch and NO
// navigation involved (the guard is pure)
// ---------------------------------------------------------------------------

test("safeHttpsUrl accepts valid https URLs and refuses everything else", () => {
  // accepted: real https URLs, returned normalized
  assert.equal(safeHttpsUrl("https://github.com/o/r/pull/1"), "https://github.com/o/r/pull/1");
  assert.equal(safeHttpsUrl("https://github.com"), "https://github.com/");
  // refused: every other scheme, protocol-relative, garbage and non-strings
  for (const bad of [
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    "  javascript:alert(1)",
    "http://github.com/o/r/pull/1",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "ftp://example.com/x",
    "blob:https://example.com/uuid",
    "//github.com/o/r/pull/1",
    "not a url",
    "https://",
    "",
    null,
    undefined,
    42,
    {},
  ]) {
    assert.equal(safeHttpsUrl(bad), null, `${String(bad)} is refused`);
  }
});

// ---------------------------------------------------------------------------
// The external issue reference view (ADR-0035 §7): the display shape of an
// imported ticket's external_ref — provider, number, a SAFE https href
// (never trusted blindly), labels as data; null for a native item
// ---------------------------------------------------------------------------

test("externalRefView renders provider, number, safe href and labels", () => {
  const view = externalRefView({
    provider: "github",
    repository_key: "smoke",
    external_id: "2345678901",
    external_number: "42",
    url: "https://github.com/AIOverload-io/factory-smoke/issues/42",
    labels: ["bug", "imported"],
    external_updated_at: "2026-12-10T10:00:00Z",
  });
  assert.equal(view.provider, "github");
  assert.equal(view.number, "42");
  assert.equal(view.text, "github #42");
  assert.equal(view.href, "https://github.com/AIOverload-io/factory-smoke/issues/42");
  assert.deepEqual(view.labels, ["bug", "imported"]);
});

test("externalRefView is null for a platform-native item or garbage", () => {
  assert.equal(externalRefView(null), null);
  assert.equal(externalRefView(undefined), null);
  assert.equal(externalRefView("github"), null);
  assert.equal(externalRefView(42), null);
});

test("externalRefView never trusts the URL: a non-https value is inert", () => {
  for (const bad of ["javascript:alert(1)", "http://github.com/o/r/issues/1", "data:text/html,x", "//github.com/o/r/issues/1", "not a url", "", null, 42]) {
    const view = externalRefView({ provider: "github", external_number: "7", url: bad, labels: [] });
    assert.equal(view.href, null, `${String(bad)} never becomes an href`);
    assert.equal(view.text, "github #7", "the text still renders, inert");
  }
});

test("externalRefView tolerates missing fields without inventing data", () => {
  const bare = externalRefView({ provider: "gitlab" });
  assert.equal(bare.text, "gitlab");
  assert.equal(bare.href, null);
  assert.deepEqual(bare.labels, []);
  // a non-string label entry is dropped, never rendered
  const dirty = externalRefView({ provider: "github", external_number: 9, labels: ["bug", 42, null] });
  assert.equal(dirty.text, "github #9", "a numeric provider number still stringifies");
  assert.deepEqual(dirty.labels, ["bug"]);
  // no provider at all falls back to the neutral tag
  assert.equal(externalRefView({ external_number: "3" }).text, "external #3");
});

// ---------------------------------------------------------------------------
// The output framing and the artifact read
// ---------------------------------------------------------------------------

test("parseRunEvents splits the blank-line framing and skips a truncated tail", () => {
  const text = '{"seq":1,"kind":"started","data":{}}\n\n{"seq":2,"kind":"message","data":{"text":"hi"}}\n\n{"seq":3,"kind":"tra';
  const events = parseRunEvents(text);
  assert.equal(events.length, 2);
  assert.equal(events[0].seq, 1);
  assert.equal(events[1].kind, "message");
  assert.deepEqual(parseRunEvents(""), []);
});

test("fetchOutput polls the stream with the bearer and returns the frames", async () => {
  const frames = '{"seq":1,"kind":"started","data":{}}\n\n{"seq":2,"kind":"exit","data":{"code":0}}\n\n';
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, init });
    return new Response(frames, { status: 200 });
  };
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  const text = await client.fetchOutput("r1", { budgetMs: 2000 });
  assert.equal(calls[0].url, "/v0/agents/r1/output");
  assert.equal(calls[0].init.headers.Authorization, "Bearer tok");
  const events = parseRunEvents(text);
  assert.equal(events.length, 2);
  assert.equal(events[1].kind, "exit");
});

test("fetchArtifact carries the bearer and surfaces a 403", async () => {
  const calls = [];
  const ok = async (url, init = {}) => {
    calls.push({ url, init });
    return new Response("artifact-bytes", { status: 200 });
  };
  const client = createClient({ fetchImpl: ok, getToken: () => "tok" });
  const blob = await client.fetchArtifact("r1", "a1");
  assert.equal(calls[0].url, "/v0/agents/r1/artifacts/a1");
  assert.equal(calls[0].init.headers.Authorization, "Bearer tok");
  assert.equal(await blob.text(), "artifact-bytes");

  const denied = async () => new Response(JSON.stringify({ error: "denied" }), { status: 403 });
  const client403 = createClient({ fetchImpl: denied, getToken: () => "tok" });
  await assert.rejects(client403.fetchArtifact("r1", "a1"), (error) => {
    assert.equal(error.status, 403);
    assert.equal(error.message, "denied");
    return true;
  });
});

// ---------------------------------------------------------------------------
// Run and execution reads
// ---------------------------------------------------------------------------

test("readRun and readExecution address the real routes", async () => {
  const { calls, fetchImpl } = mockFetch([{ status: 200, body: {} }]);
  const client = createClient({ fetchImpl, getToken: () => "tok" });
  await client.readRun("r-1");
  await client.readExecution("e-1");
  assert.equal(calls[0].url, "/v0/agents/r-1");
  assert.equal(calls[1].url, "/v0/executions/e-1");
});

// ---------------------------------------------------------------------------
// The execution view extraction: GET /v0/executions/{id} answers the view
// DIRECTLY (the /steps route is the enveloped one) — the shape the browser
// recipe proved live (`analysis: ? v? unknown` before this fix)
// ---------------------------------------------------------------------------

test("executionViewOf reads the direct execution shape name/version/status", () => {
  // the real route shape: flat ExecutionView, no `view` envelope
  const direct = {
    execution_id: "ef469081-8679-5c8e-b6de-5b268cf2ce50",
    name: "story-refinement",
    version: 1,
    status: "completed",
    engine_status: "SUCCESS",
    created_at: "2026-12-10T10:00:00Z",
  };
  const view = executionViewOf(direct);
  assert.equal(view.name, "story-refinement");
  assert.equal(view.version, 1);
  assert.equal(view.status, "completed");
  assert.equal(view.created_at, "2026-12-10T10:00:00Z");
  // the enveloped /steps shape stays tolerated
  assert.equal(executionViewOf({ view: direct, steps: [], children: [] }).name, "story-refinement");
  // garbage reads as an empty view, never a throw
  assert.deepEqual(executionViewOf(null), {});
  assert.deepEqual(executionViewOf(undefined), {});
  assert.deepEqual(executionViewOf("x"), {});
});
