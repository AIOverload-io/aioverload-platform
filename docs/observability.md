# Observability — log levels and boundary lines

What a line means, so the stack's logs answer "what is happening" instead of
"what did the process print". Two rules carry most of the value: log the
lifecycle of a *unit of work*, and never log without a joinable identifier.

## Levels

| Level | Means | Typical lines |
|---|---|---|
| `error` | a unit of work failed, or a contract/invariant is violated | 5xx response, failed run, failed execution, an audit write that could not be done |
| `warn` | degraded but handled | 4xx response, denied request or command, retry, transient source failure, a fallback taken |
| `info` | lifecycle of a unit of work, a state transition, boot, shutdown | request completed with 2xx only at `debug` (see below), command executed/replayed, run created/finished, execution started/completed, environment created/destroyed, session started |
| `debug` | per-message, per-request, per-step detail and internal decisions | successful request completion, event published/delivered, turn and tool call, guard decision detail |

`trace` is not used.

A timed-out or cancelled execution is a designed outcome, not a defect: it is
`warn`, while `error` is for a failure nobody planned.

A unit of work is a *request*, a *command*, an *event delivery*, a *run*, a
*workflow execution*, an *agent session* or a *sandbox environment*. Each gets a
line when it starts (or is created) and a line when it ends, with its outcome.

## Identifiers

Every line of a unit of work carries the identifier that lets a reader join
the lines together. The field keeps the name the emitting code already gives
that id — the identifier rides the local field name, so nothing is renamed to
fit this document:

- request: `request_id` (the `x-request-id` value, also `correlation_id` in
  `production-json`)
- command: `command_id`, `subject`, `action`
- event: `event_id`, `subject`
- run: `run` (the run's `Uuid`)
- execution: `execution_id`
- session: `session` (the session's `Uuid`)
- environment: `env_id` (the environment's `Uuid`)

A line that cannot be joined to anything is noise: do not add it.

## Boundaries

- **HTTP** — `aioverload-shared`'s `http::instrument_requests` layer — which every served router in this workspace applies — emits one completion line
  per request inside the `http.request` span: `method`, `route`, `status`,
  `duration_ms`, plus `request_id` on the line itself — a filter above `info`
  drops the span, so the id cannot ride the span alone. Health probes
  (`/healthz`, `/readyz`) are excluded. `duration_ms` is the time to the
  response headers, so a streaming response (`text/event-stream`) is measured
  at its first byte, not at its end.
- **Commands** — the command guard emits one line per command: executed and
  replayed at `info`, denied and transient at `warn`.
- **Events** — publishing and delivery are `debug` (volume, no meaning on
  their own); parse failures stay `warn`.
- **Authorization** — a denial is `warn`, never `debug`: it is a fact of
  security, not detail. The line carries `status`, `reason`, `method`, `path`
  and `request_id`, so it joins the request it refused. The durable record is
  the audit event on the bus; the log line is what an operator sees.
- **Startup and shutdown** — boot lines are `info`, and a drain says so:
  `the server is draining`, `the server stopped`, `the drain was force-stopped`.

## What this does not cover

`correlation_id` stops at a service boundary: no client propagates
`x-request-id` yet, so a request can be followed inside one service but not
across the stack. Trace ids (`trace_id`/`span_id` in `production-json`) need an
OTLP endpoint and a collector; the standalone stack runs neither, so they stay
absent until one is added.
