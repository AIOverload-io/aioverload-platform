# aioverload-portal

The presentation-only Portal library hosted by `aioverload-app` (ADR-0032
§1, M2; ADR-0038). Its router serves its own static assets — one HTML page,
one stylesheet and two vanilla JavaScript modules compiled into the library
with `include_str!` — on the app's HTTP face behind the API gateway. No
framework, no npm, no `node_modules`, no build step, no standalone process:
the router holds bytes and answers `GET`s.

## What it is NOT

The ADR-0028/ADR-0031 Portal rules, carried by ADR-0032 and ADR-0038, are
structural here:

- **no authoritative store, no database, no NATS, no object store** — the
  router holds no state beyond the compiled-in assets;
- **no token, no authorization logic** — the browser calls the guarded
  routes same-origin through the gateway with the caller's bearer; every
  route keeps its IAM guard, which stays the only authorization layer and
  audits every decision;
- **no proxy, no BFF, no secret** — the Portal router never sees a
  credential. The session token lives in the tab's `sessionStorage` and
  rides the browser's `Authorization` header straight to the gateway.

Every answer (assets and 404 fallback) carries the same strict security
headers: a self-only Content-Security-Policy (no inline script or style, no
external origin, never framed), `nosniff`, no referrer. The client renders
every dynamic value with `textContent` — the committed assets are
test-guarded against DOM-injection sinks, persistent web storage, cookies
and external references.

## Routes

| Route | What it answers |
|---|---|
| `GET /` | the portal page |
| `GET /assets/styles.css`, `/assets/api.js`, `/assets/app.js` | the static assets (exact routes, no wildcard) |
| everything else | `404` — including `/healthz` and every `/v0` path: the composite health probe belongs to `aioverload-app` and the portal never proxies the API |

## What the UI does (against the real guarded routes)

- sign in via `POST /v0/tokens/exchange` (username/password), sign out,
  401/403 surfaced as-is — the token never leaves `sessionStorage`, the
  password is never stored, the displayed identity is informational only;
- list/create projects (`/v0/projects`), register a github repository by
  connector **catalog key** (never an arbitrary URL), create Epics and
  Stories with acceptance criteria, list and read tickets;
- assign an agent through the real couple `POST /v0/delegations` (unique
  agent name, the minimal `events.agent` scope within the caller's own
  scopes, 1h TTL) then `POST /v0/items/{id}/assign` — the Portal never
  creates a privileged identity;
- approve, reject (the review comment enforced client-side when the
  contract requires it, at `pr_review`), cancel and mark done — action
  visibility mirrors the status machines as ergonomics only, the guard
  stays the authority; confirmations guard cancel/done; the PR link opens
  on the provider — the Portal never merges;
- ticket activity, attempts, executions, run records, artifact downloads
  (`fetch` with the bearer, never a presigned URL) and a bounded poll of
  the run output;
- imported tickets show their external issue reference (ADR-0035 §7) on
  the project ticket list and the ticket detail: the provider tag, the
  external number as a safe https link (inert text when the stored URL is
  not one — `safeHttpsUrl`, never trusted blindly) and the labels as
  data — presentation only, no import logic, no provider call.

## Honest limits (local stack, M2)

- **The token rides `sessionStorage`**: it survives a reload of the tab and
  dies with it — the right posture for the local loopback stack, NOT a
  production session story (no refresh, no cross-tab, XSS would read it —
  the strict CSP and the textContent discipline are the mitigation).
- **The run output framing is non-standard**: the launcher's
  `GET /v0/agents/{id}/output` answers `text/event-stream` with one raw
  JSON run event per blank-line-separated chunk (no `data:` prefix). The
  UI polls it with a bounded read (`maxBytes`/`budgetMs`) and parses the
  frames as-is — the framing is deliberately NOT "fixed" in this round.
- **No production claim**: plain HTTP on the loopback behind the local
  gateway, no TLS of its own, no rate limit, no observability beyond the
  shared tracing init.

## Develop

```sh
cargo test -p aioverload-portal            # the HTTP/asset/security tests
node --test crates/aioverload-portal/tests-js/   # the client-side unit tests (node:test, no dependency)
```

The stack wiring (`app-api` serving the Portal router, the Traefik routes,
the smoke proofs) lives in `stack/` — see `stack/README.md`.
