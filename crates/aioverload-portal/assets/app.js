// The Portal's UI wiring: vanilla JS, no framework, no state store — the
// browser and the services are the only source of truth. Every dynamic
// value is rendered with textContent — no DOM-injection sink is ever used —
// and the session token lives in this tab's sessionStorage only (never the
// persistent web storage, never a cookie, never a log, and the password is
// never stored at all).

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
} from "./api.js";

const SESSION_KEY = "portal.session.v1";

// ---------------------------------------------------------------------------
// The session (this tab only) and the API client
// ---------------------------------------------------------------------------

function loadSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const session = JSON.parse(raw);
    if (!session || typeof session.token !== "string" || !session.token) return null;
    if (session.expiresAt && Date.parse(session.expiresAt) <= Date.now()) return null;
    return session;
  } catch {
    return null;
  }
}

let session = loadSession();

function saveSession(next) {
  session = next;
  if (next) sessionStorage.setItem(SESSION_KEY, JSON.stringify(next));
  else sessionStorage.removeItem(SESSION_KEY);
}

const client = createClient({
  getToken: () => (session ? session.token : null),
  onUnauthorized: () => {
    const hadSession = session !== null;
    saveSession(null);
    renderIdentity();
    showView("login");
    if (hadSession) showBanner("Your session expired or was refused — sign in again.");
  },
});

// ---------------------------------------------------------------------------
// Small DOM helpers — textContent only
// ---------------------------------------------------------------------------

const byId = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function showBanner(message) {
  const banner = byId("banner");
  banner.textContent = message;
  banner.hidden = !message;
}

function showError(error) {
  if (error instanceof ApiError) showBanner(`${error.status}: ${error.message}`);
  else showBanner(error && error.message ? error.message : String(error));
}

function fmtTime(value) {
  if (!value) return "";
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? String(value) : new Date(parsed).toLocaleString();
}

function shortId(value) {
  return value ? String(value).slice(0, 8) : "";
}

function badge(text, status) {
  return el("span", `badge status-${status || text}`, text);
}

/** A PR link when the value is a valid https URL (the only scheme a PR
 * link may carry), inert text otherwise — the value comes from service
 * data and is never trusted blindly: no refused value ever reaches an
 * href. */
function prLink(value) {
  const href = safeHttpsUrl(value);
  if (!href) return el("span", "muted", String(value));
  const link = el("a", null, String(value));
  link.href = href;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  return link;
}

/** The external issue reference of an imported ticket (ADR-0035 §7):
 * `provider #number` as a safe https link when the stored URL is one,
 * inert text otherwise — presentation only, never a route, a credential
 * or an authorization input. Returns null for a platform-native item. */
function externalRefLink(externalRef) {
  const view = externalRefView(externalRef);
  if (!view) return null;
  const node = view.href ? el("a", null, view.text) : el("span", "muted", view.text);
  if (view.href) {
    node.href = view.href;
    node.target = "_blank";
    node.rel = "noopener noreferrer";
  }
  if (view.labels.length) node.append(el("span", "muted", ` — labels: ${view.labels.join(", ")}`));
  return node;
}

function renderIdentity() {
  const label = byId("identity-label");
  const logout = byId("logout-button");
  if (session) {
    label.textContent = `${session.username} (${session.kind}) — token expires ${fmtTime(session.expiresAt)}`;
    label.hidden = false;
    logout.hidden = false;
  } else {
    label.textContent = "";
    label.hidden = true;
    logout.hidden = true;
  }
}

const VIEWS = ["login", "projects", "project", "item"];

function showView(name) {
  for (const view of VIEWS) byId(`view-${view}`).hidden = view !== name;
  if (name !== "login") showBanner("");
}

// ---------------------------------------------------------------------------
// The tiny hash navigation: #/projects, #/projects/{id}, #/items/{id}
// ---------------------------------------------------------------------------

function route() {
  if (!session) {
    showView("login");
    return;
  }
  const hash = location.hash || "#/projects";
  const itemMatch = hash.match(/^#\/items\/([0-9a-fA-F-]{36})$/);
  const projectMatch = hash.match(/^#\/projects\/([0-9a-fA-F-]{36})$/);
  if (itemMatch) void renderItem(itemMatch[1]);
  else if (projectMatch) void renderProject(projectMatch[1]);
  else void renderProjects();
}

// ---------------------------------------------------------------------------
// Projects
// ---------------------------------------------------------------------------

async function renderProjects() {
  showView("projects");
  const list = byId("projects-list");
  const loading = byId("projects-loading");
  clear(list);
  loading.hidden = false;
  try {
    const projects = await client.listProjects();
    loading.hidden = true;
    if (!projects.length) list.append(el("li", null, "No project yet — create the first one below."));
    for (const project of projects) {
      const li = el("li");
      const link = el("a", null, project.name);
      link.href = `#/projects/${project.id}`;
      li.append(link, " ", badge(project.status), el("div", "muted", `created ${fmtTime(project.created_at)}`));
      list.append(li);
    }
  } catch (error) {
    loading.hidden = true;
    showError(error);
  }
}

async function submitProjectCreate(event) {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await client.createProject(byId("project-name").value, byId("project-description").value);
    form.reset();
    await renderProjects();
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// One project: detail, repositories, tickets
// ---------------------------------------------------------------------------

let currentProject = null;

async function renderProject(id) {
  showView("project");
  clear(byId("repo-list"));
  clear(byId("items-list"));
  byId("items-loading").hidden = false;
  try {
    const detail = await client.readProject(id);
    currentProject = detail;
    const project = detail.project;
    byId("project-title").textContent = project.name;
    byId("project-meta").textContent =
      `${project.status} — owner ${shortId(project.owner_id)} — created ${fmtTime(project.created_at)}` +
      (project.description ? ` — ${project.description}` : "");

    const repos = byId("repo-list");
    if (!detail.repositories.length) repos.append(el("li", null, "No repository registered yet."));
    for (const repo of detail.repositories) {
      const li = el("li");
      li.append(el("strong", null, repo.key), ` (${repo.provider})`);
      if (repo.url) li.append(el("div", "muted", repo.url));
      repos.append(li);
    }

    const epicSelect = byId("story-epic");
    const repoSelect = byId("story-repo");
    clear(epicSelect);
    clear(repoSelect);
    for (const repo of detail.repositories) {
      const option = el("option", null, repo.key);
      option.value = repo.key;
      repoSelect.append(option);
    }

    const items = await client.listProjectItems(id);
    byId("items-loading").hidden = true;
    const itemsList = byId("items-list");
    if (!items.length) itemsList.append(el("li", null, "No ticket yet — create an Epic, then a Story."));
    for (const item of items) {
      if (item.type_name === "epic") {
        const option = el("option", null, item.title);
        option.value = item.id;
        epicSelect.append(option);
      }
      const li = el("li");
      const link = el("a", null, item.title);
      link.href = `#/items/${item.id}`;
      li.append(
        badge(item.type_name),
        " ",
        link,
        " ",
        badge(item.status),
        el("div", "muted", `updated ${fmtTime(item.updated_at)}`),
      );
      const external = externalRefLink(item.external_ref);
      if (external) {
        const row = el("div", null, "external issue: ");
        row.append(external);
        li.append(row);
      }
      itemsList.append(li);
    }
  } catch (error) {
    byId("items-loading").hidden = true;
    showError(error);
  }
}

async function submitRepoAdd(event) {
  event.preventDefault();
  if (!currentProject) return;
  const form = event.target;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await client.registerRepository(currentProject.project.id, byId("repo-key").value.trim());
    form.reset();
    await renderProject(currentProject.project.id);
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
}

async function submitEpicCreate(event) {
  event.preventDefault();
  if (!currentProject) return;
  const form = event.target;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await client.createItem({
      type_name: "epic",
      title: byId("epic-title").value,
      description: byId("epic-description").value,
      project_id: currentProject.project.id,
    });
    form.reset();
    await renderProject(currentProject.project.id);
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
}

async function submitStoryCreate(event) {
  event.preventDefault();
  if (!currentProject) return;
  const form = event.target;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await client.createItem({
      type_name: "story",
      title: byId("story-title").value,
      description: byId("story-description").value,
      acceptance_criteria: byId("story-acceptance").value,
      parent_id: byId("story-epic").value,
      target_repo: byId("story-repo").value,
      project_id: currentProject.project.id,
    });
    form.reset();
    await renderProject(currentProject.project.id);
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
}

// ---------------------------------------------------------------------------
// One ticket: fields, actions, proposals, attempts, runs, executions, activity
// ---------------------------------------------------------------------------

const ACTION_LABELS = {
  approve: "Approve",
  reject: "Reject",
  markDone: "Mark done",
  markReady: "Mark ready",
  cancel: "Cancel ticket",
};

function actionLabel(action, item) {
  if (action === "approve" && item.status === "in_review") return "Approve & start implementation";
  if (action === "approve" && item.status === "pr_review") return "Approve & mark done";
  if (action === "reject" && item.status === "in_review") return "Reject proposal";
  if (action === "reject" && item.status === "pr_review") return "Request changes";
  if (action === "markDone" && item.status === "in_review") return "Mark done (no PR)";
  return ACTION_LABELS[action];
}

let currentItem = null;

async function renderItem(id) {
  showView("item");
  byId("runs-loading").hidden = false;
  clear(byId("run-list"));
  clear(byId("execution-list"));
  try {
    const detail = await client.readItem(id);
    currentItem = detail;
    const item = detail.item;
    byId("item-back").href = item.project_id ? `#/projects/${item.project_id}` : "#/projects";
    byId("item-title").textContent = item.title;
    byId("item-meta").textContent =
      `${item.type_name} ${item.id} — created ${fmtTime(item.created_at)} — updated ${fmtTime(item.updated_at)}`;
    const statusBadge = byId("item-status");
    statusBadge.textContent = item.status;
    statusBadge.className = `badge status-${item.status}`;

    const fields = byId("item-fields");
    clear(fields);
    const rows = [
      ["Description", item.description],
      ["Acceptance criteria", item.acceptance_criteria],
      ["Target repository", item.target_repo],
      ["Reporter", item.reporter_id],
      ["Assignee", item.assignee_id],
    ];
    if (item.current_pr && item.current_pr.url) {
      rows.push(["Pull request", null]); // rendered as a link below
    }
    for (const [name, value] of rows) {
      fields.append(el("dt", null, name));
      if (name === "Pull request") {
        const dd = el("dd");
        dd.append(
          prLink(item.current_pr.url),
          " (review and merge on the provider — the Portal never merges)",
        );
        fields.append(dd);
      } else {
        fields.append(el("dd", null, value || "—"));
      }
    }
    const external = externalRefLink(item.external_ref);
    if (external) {
      fields.append(el("dt", null, "External issue"));
      const dd = el("dd");
      dd.append(external);
      fields.append(dd);
    }

    renderItemActions(item);
    renderAssign(item);
    renderProposals(detail.proposals);
    renderAttempts(detail.attempts);
    renderActivity(detail.activity);
    await renderRuns(detail);
    renderExecutions(item);
  } catch (error) {
    byId("runs-loading").hidden = true;
    showError(error);
  }
}

function renderItemActions(item) {
  const section = byId("item-actions-section");
  const box = byId("item-actions");
  const commentBox = byId("decide-comment-box");
  clear(box);
  commentBox.hidden = true;
  byId("decide-comment").value = "";
  const actions = availableActions(item);
  section.hidden = actions.length === 0;
  for (const action of actions) {
    const button = el("button", action === "cancel" ? "danger" : null, actionLabel(action, item));
    button.type = "button";
    button.addEventListener("click", () => void runItemAction(action, item));
    box.append(button);
  }
}

async function runItemAction(action, item) {
  const commentBox = byId("decide-comment-box");
  if (action === "reject") {
    // the comment rides the decide; required at pr_review, optional at in_review
    commentBox.hidden = false;
    byId("decide-comment-hint").textContent = decideCommentRequired(item)
      ? "Required — this comment is the feedback the new implementation attempt starts from."
      : "Optional at this status.";
    byId("decide-comment").focus();
    return;
  }
  const confirms = {
    approve:
      item.status === "pr_review"
        ? "Approve this pull request review and mark the story done? (The merge itself stays on the provider.)"
        : "Approve the proposal and start the implementation run?",
    markDone: "Mark this ticket done?",
    markReady: "Mark this epic ready?",
    cancel: "Cancel this ticket? This cannot be undone.",
  };
  if (confirms[action] && !window.confirm(confirms[action])) return;
  try {
    if (action === "approve") await client.decideItem(item, true);
    else if (action === "markDone") await client.transitionItem(item.id, "done");
    else if (action === "markReady") await client.transitionItem(item.id, "ready");
    else if (action === "cancel") await client.transitionItem(item.id, "cancelled");
    await renderItem(item.id);
  } catch (error) {
    showError(error);
  }
}

async function submitDecideReject(event) {
  event.preventDefault();
  if (!currentItem) return;
  const item = currentItem.item;
  const comment = byId("decide-comment").value;
  try {
    await client.decideItem(item, false, comment);
    byId("decide-comment-box").hidden = true;
    await renderItem(item.id);
  } catch (error) {
    showError(error);
  }
}

function renderAssign(item) {
  const section = byId("item-assign-section");
  const show = availableActions(item).includes("assign");
  section.hidden = !show;
  if (show) byId("assign-agent-name").value = uniqueAgentName(session ? session.username : "user");
}

async function submitAssign(event) {
  event.preventDefault();
  if (!currentItem) return;
  const item = currentItem.item;
  const form = event.target;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    // the real couple: the delegation first, then the assignment
    const delegation = await client.createDelegation(
      byId("assign-agent-name").value.trim(),
      DELEGATION_SCOPES,
      DELEGATION_TTL_SECONDS,
    );
    await client.assignItem(item.id, delegation.agent_id, delegation.delegation_id);
    await renderItem(item.id);
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
}

function renderProposals(proposals) {
  const list = byId("proposal-list");
  clear(list);
  if (!proposals.length) {
    list.append(el("li", null, "No proposal yet."));
    return;
  }
  for (const proposal of proposals) {
    const li = el("li");
    li.append(
      el("strong", null, proposal.summary || "Proposal"),
      el("div", null, proposal.body),
      el("div", "muted", `recorded ${fmtTime(proposal.created_at)}${proposal.run_id ? ` — run ${shortId(proposal.run_id)}` : ""}`),
    );
    list.append(li);
  }
}

function renderAttempts(attempts) {
  const list = byId("attempt-list");
  clear(list);
  if (!attempts.length) {
    list.append(el("li", null, "No implementation attempt yet."));
    return;
  }
  for (const attempt of attempts) {
    const li = el("li");
    li.append(
      el("strong", null, `attempt ${shortId(attempt.id)}`),
      el("div", "muted", `branch ${attempt.branch || "—"} — base ${shortId(attempt.base_sha)} — run ${shortId(attempt.run_id)}`),
    );
    if (attempt.pr_url) {
      li.append(prLink(attempt.pr_url));
    }
    list.append(li);
  }
}

function renderActivity(activity) {
  const list = byId("activity-list");
  clear(list);
  if (!activity.length) {
    list.append(el("li", null, "No activity yet."));
    return;
  }
  for (const entry of activity) {
    const detail = entry.detail ? ` — ${JSON.stringify(entry.detail)}` : "";
    list.append(el("li", null, `${fmtTime(entry.created_at)} — ${entry.kind}${detail}`));
  }
}

function collectRunIds(detail) {
  const ids = new Set();
  for (const proposal of detail.proposals) if (proposal.run_id) ids.add(proposal.run_id);
  for (const attempt of detail.attempts) if (attempt.run_id) ids.add(attempt.run_id);
  return [...ids];
}

async function renderRuns(detail) {
  byId("runs-loading").hidden = false;
  const box = byId("run-list");
  clear(box);
  const runIds = collectRunIds(detail);
  if (!runIds.length) {
    byId("runs-loading").hidden = true;
    box.append(el("p", "muted", "No run yet."));
    return;
  }
  for (const runId of runIds) {
    const card = el("div", "run");
    card.append(el("p", "muted", `run ${runId} — loading…`));
    box.append(card);
    try {
      const run = await client.readRun(runId);
      renderRunCard(card, runId, run);
    } catch (error) {
      clear(card);
      card.append(el("p", "error", `run ${runId}: ${error.message}`));
    }
  }
  byId("runs-loading").hidden = true;
}

function renderRunCard(card, runId, run) {
  clear(card);
  const head = el("p");
  head.append(el("strong", null, `run ${shortId(runId)}`), " ", badge(run.status));
  card.append(head);
  const lines = [
    `harness: ${run.harness} (${run.harness_kind})`,
    run.exit_code !== null && run.exit_code !== undefined ? `exit code: ${run.exit_code}` : null,
    run.error ? `error: ${run.error}` : null,
    `created ${fmtTime(run.created_at)}${run.finished_at ? ` — finished ${fmtTime(run.finished_at)}` : ""}`,
  ].filter(Boolean);
  for (const line of lines) card.append(el("div", "muted", line));

  if (run.artifacts && run.artifacts.length) {
    card.append(el("h3", null, "Artifacts"));
    for (const artifact of run.artifacts) {
      const row = el("div", "artifact-row");
      row.append(el("code", null, artifact.kind), el("span", "muted", `${artifact.size_bytes ?? "?"} bytes`));
      const download = el("button", "secondary", "Download");
      download.type = "button";
      download.addEventListener("click", () => void downloadArtifact(runId, artifact, download));
      row.append(download);
      card.append(row);
    }
  }

  const outputButton = el("button", "secondary", "Load output (bounded poll)");
  outputButton.type = "button";
  const outputBox = el("pre");
  outputBox.hidden = true;
  outputButton.addEventListener("click", async () => {
    outputButton.disabled = true;
    try {
      const text = await client.fetchOutput(runId);
      const events = parseRunEvents(text);
      outputBox.textContent = events.length
        ? events.map((event) => JSON.stringify(event)).join("\n")
        : "(no output event captured)";
      outputBox.hidden = false;
    } catch (error) {
      showError(error);
    } finally {
      outputButton.disabled = false;
    }
  });
  card.append(el("h3", null, "Output"), outputButton, outputBox);
}

async function downloadArtifact(runId, artifact, button) {
  button.disabled = true;
  try {
    const blob = await client.fetchArtifact(runId, artifact.id);
    const url = URL.createObjectURL(blob);
    const link = el("a");
    link.href = url;
    link.download = `${artifact.kind}-${artifact.id}`;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (error) {
    showError(error);
  } finally {
    button.disabled = false;
  }
}

async function renderExecutions(item) {
  const box = byId("execution-list");
  clear(box);
  const ids = [
    ["analysis", item.analysis_execution_id],
    ["implementation", item.implementation_execution_id],
  ].filter(([, id]) => id);
  if (!ids.length) {
    box.append(el("p", "muted", "No execution yet."));
    return;
  }
  for (const [label, id] of ids) {
    const card = el("div", "run");
    card.append(el("p", "muted", `${label} execution ${id} — loading…`));
    box.append(card);
    try {
      const detail = await client.readExecution(id);
      const view = executionViewOf(detail);
      clear(card);
      const head = el("p");
      head.append(el("strong", null, `${label}: ${view.name || "?"} v${view.version ?? "?"}`), " ", badge(view.status || "unknown"));
      card.append(head);
      card.append(el("div", "muted", `execution ${id} — started ${fmtTime(view.created_at)}`));
    } catch (error) {
      clear(card);
      card.append(el("p", "error", `${label} execution ${id}: ${error.message}`));
    }
  }
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

async function submitLogin(event) {
  event.preventDefault();
  const errorBox = byId("login-error");
  errorBox.hidden = true;
  const button = event.target.querySelector("button[type=submit]");
  button.disabled = true;
  const username = byId("login-username").value;
  try {
    const response = await client.exchange(username, byId("login-password").value);
    saveSession({
      token: response.token,
      username,
      principalId: response.principal_id,
      kind: response.kind,
      scopes: response.scopes,
      expiresAt: response.expires_at,
    });
    event.target.reset();
    renderIdentity();
    location.hash = "#/projects";
    route();
  } catch (error) {
    errorBox.textContent =
      error instanceof ApiError && error.status === 401
        ? "Unknown principal or wrong password."
        : error.message;
    errorBox.hidden = false;
  } finally {
    button.disabled = false;
  }
}

function init() {
  byId("login-form").addEventListener("submit", (event) => void submitLogin(event));
  byId("logout-button").addEventListener("click", () => {
    saveSession(null);
    renderIdentity();
    location.hash = "";
    showView("login");
  });
  byId("projects-reload").addEventListener("click", () => void renderProjects());
  byId("project-create-form").addEventListener("submit", (event) => void submitProjectCreate(event));
  byId("project-reload").addEventListener("click", () => {
    if (currentProject) void renderProject(currentProject.project.id);
  });
  byId("repo-add-form").addEventListener("submit", (event) => void submitRepoAdd(event));
  byId("epic-create-form").addEventListener("submit", (event) => void submitEpicCreate(event));
  byId("story-create-form").addEventListener("submit", (event) => void submitStoryCreate(event));
  byId("item-reload").addEventListener("click", () => {
    if (currentItem) void renderItem(currentItem.item.id);
  });
  byId("assign-form").addEventListener("submit", (event) => void submitAssign(event));
  byId("decide-comment-box").addEventListener("submit", (event) => void submitDecideReject(event));
  window.addEventListener("hashchange", route);
  renderIdentity();
  route();
}

document.addEventListener("DOMContentLoaded", init);
