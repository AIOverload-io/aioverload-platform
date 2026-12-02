# R1 spike — publisher identity and resource-scoped subjects

Status: spike evidence and recommendation, feeding the ADR-0013 command-guard
round (events lib, first in dependency order) and its ADR. Prototype:
`tests/publisher_identity.rs` — real NATS (testcontainers), real iam
`TokenAuthority`/`TokenVerifier`, no production API added.

## The problem

A consumer of a NATS message cannot know which principal published it:

- Core NATS and JetStream attach **no publisher identity** to a message. The
  consumer sees a subject and bytes — nothing else.
- IAM-scoped credentials (`nats_creds::mint`) confine what a principal may
  publish and subscribe, enforced by the server — but that knowledge stays at
  the server. It never reaches the consumer.
- A free-form `principal_id` (or `source`) field in the payload is a claim,
  not a proof. `free_identity_payload_is_forgeable` shows principal A
  publishing a command that names principal B, over a real bus, with nothing
  on the transport contradicting the lie.

The command guard (ADR-0013) needs a publisher identity it can *verify* before
it can run a Cedar decision and write an honest audit row.

## Options compared

### (a) Identity in the subject + NATS permissions

Resource-scoped subjects (`sandbox.v0.env.<env_id>.cmd.exec`) with credentials
whose allow-list covers exactly one resource subtree.

- **Proven** (`scoped_credentials_confine_publish_and_subscribe`): the server
  refuses an out-of-scope publish (never acknowledged, never delivered, never
  stored) and an over-broad subscription (silently empty), while in-scope
  traffic flows. Fail-closed at the transport, zero consumer code.
- **Limit**: the consumer learns "someone allowed on this subject", never
  *which* principal. Attribution would need an out-of-band subject→principal
  mapping, shared subjects are ambiguous, and a relay can republish.

### (b) PASETO publisher proof bound to subject and payload

The publisher attaches a short-lived iam token — in a NATS header
(`x-aioverload-publisher-proof`), so the payload bytes stay hashable as-is and
the envelope schema is untouched — bound to the exact subject (audience) and
to the sha256 of the exact payload bytes. The consumer verifies with the
public key alone (`TokenVerifier`): no secret, no callback to iam, and the
proof survives JetStream storage and redelivery.

- **Proven** (`publisher_proof_roundtrip_over_the_wire`): the honest publisher
  verifies; the recovered principal is the real one.
- **Proven refusals**: malformed token and foreign signing key
  (`..._rejects_invalid_tokens`), proof replayed on another subject — other
  env or other verb (`..._rejects_a_wrong_audience`), payload modified after
  signing, e.g. to swap the claimed principal
  (`..._rejects_a_modified_payload`), expired proof
  (`..._rejects_an_expired_proof`).
- **Limit**: per-message signature verification (Ed25519 — cheap), and the
  token TTL bounds but does not by itself eliminate replay (see below).

### (c) NATS accounts / message signatures

NATS has **no per-message signature** — not in core, not in JetStream. Account
JWTs authenticate the *connection*; the server never stamps account identity
onto messages, in any mode (standalone, operator/resolver). Operator mode
changes how credentials are *issued*, not what consumers can *verify*.

- **Verdict**: necessary plumbing for (a) at scale — the mint already
  anticipates operator signing (`nats_creds.rs` docs) — never sufficient for
  consumer-side attribution.

## Recommendation: (a) + (b), each doing what it is good at

1. **Transport wall — (a).** Resource ids in subjects wherever access is
   resource-scoped (ADR-0015 §4 already mandates this), per-principal /
   per-deployment scoped credentials (ADR-0015 §5), deny by default at the
   server. This confines honest mistakes and stolen credentials to their
   subtree.
2. **Portable proof — (b).** Every command carries the publisher proof header;
   the consumer-side command guard (the ADR-0013 events round) verifies token
   + audience + payload hash, then runs the Cedar decision over the command
   contract and audits with the *verified* principal. Deny by default.
3. The spike encodes the binding in the token's signed **scopes**
   (`nats:pub:<subject>`, `sha256:<hex>`) through iam's current public API.
   The real round should add dedicated `aud` and `payload_hash` claims to
   `TokenRequest`/`TokenClaims` — a small additive iam change — and the events
   lib should own `publish_command` / the verifying command guard as
   production API. Neither exists today; the spike is test-only by design.

## Recommended subject scheme

Version segment stays in position two (the `Subject` type enforces
`<domain>.v<version>.<event>`); resource ids ride the event part.

- **Commands** (guarded, JetStream durable): `<domain>.v0.<kind>.<id>.cmd.<verb>`
  - `sandbox.v0.env.<env_id>.cmd.exec` / `.destroy`
  - `harness.v0.session.<session_id>.cmd.message` / `.stop`
  - `launcher.v0.run.<run_id>.cmd.stop`
  - The `.cmd.` segment separates the guarded command namespace from facts, so
    credentials can allow `…​.cmd.>` without touching event subjects, and
    command streams can select `sandbox.v0.env.*.cmd.>` per resource kind.
- **Facts/events**: keep `<domain>.v0.<kind>.<verb>` for platform-broadcast
  lifecycle (`sandbox.v0.env.created`); use the resource-scoped variant
  `<domain>.v0.<kind>.<id>.<verb>` when the audience itself is per-resource
  (bridge sidecar traffic, ADR-0015).
- **Correlated responses to commands**:
  - *Synchronous semantics* (the documented exception): core NATS
    request-reply — the response travels on the request's `_INBOX.…` reply
    subject (scoped credentials already allow `_INBOX.>` subscribe), the
    tagged `{"Ok"/"Err"}` wire format of `rpc.rs` applies, and the response
    envelope's `correlation_id` is the command envelope id.
  - *Durable commands*: the outcome is the ordinary lifecycle event
    (`sandbox.v0.env.destroyed`) with `correlation_id` = command envelope id
    and `causation_id` set — the envelope already carries both.
- **Streams**: one events stream per domain (Limits retention, replayable) and
  one command stream per domain (`SANDBOX_CMD` capturing
  `sandbox.v0.env.*.cmd.>`, WorkQueue retention) so command consumption never
  competes with event replay.

## Idempotency and expiry requirements

- **Publisher**: fresh UUIDv7 envelope id per command; publish with
  `Nats-Msg-Id` = envelope id (`publish_with_id`) so the stream deduplicates
  transport retries. Raise the command stream's `duplicate_window` (default
  2 min) above the worst publisher-retry horizon — e.g. 15 min.
- **Handler**: JetStream is at-least-once. Handlers MUST be idempotent by
  command envelope id: record the id with its outcome in the service store; a
  redelivery returns the recorded outcome without re-executing (the
  double-delivered env-create must not create two envs — ADR-0013). Server
  dedup is a bounded-window shortcut, never the mechanism.
- **One consumer group per command subject**: every instance of the owning
  service joins the SAME group on a command subject (a core queue group, or
  the same JetStream durable name), so each command is processed by exactly
  one instance; a second, distinct group on the subject would process every
  command twice.
- **Proof token**: TTL ≤ 60 s, so the replay window is bounded; audience =
  exact subject kills cross-subject replay; payload hash kills payload
  substitution; an expired proof is a denial (library-enforced, proven).
- **The proof is a credential**: the header value is a bearer token — never
  logged, never placed in spans or traces, redacted like any secret. It
  authenticates the publishing *service* principal, never the end user.
  End-user attribution travels in the envelope's correlation/causation ids;
  for agents, the acting chain is the ADR-0012 delegation chain (evaluated on
  behalf of the delegator, roles stripped, audit naming agent + delegator +
  delegation). The transport proof must never be read as the end user's
  identity.
- **Replay cache**: within its TTL a captured proof still verifies
  cryptographically (proven) — the consumer-side guard keeps a `jti` cache for
  core-NATS command paths (proven in `replay_and_duplicate_delivery_are_caught`);
  JetStream paths are covered by dedup + handler idempotency.
- **Clock**: verification rides the consumer's wall clock; host clock skew
  must stay negligible against the proof TTL (NTP, skew ≪ 60 s).
- **`_INBOX.>` subscribe**: scoped credentials must allow `_INBOX.>`
  subscribe — request-reply responses and JetStream publish acks both return
  on inbox subjects, and the wall tests above rely on exactly that scope.

## Evidence

`cargo test --test publisher_identity` — 9 tests, real NATS 2.10.14 in
testcontainers (one with a scoped-user ACL config), real iam tokens:

| Test | Proves |
|---|---|
| `free_identity_payload_is_forgeable` | a free `principal_id` is a lie the transport cannot catch |
| `scoped_credentials_confine_publish_and_subscribe` | server-enforced pub/sub walls per resource subtree |
| `publisher_proof_roundtrip_over_the_wire` | token + audience + payload hash accept the honest publisher |
| `publisher_proof_rejects_invalid_tokens` | garbage and foreign-key tokens deny |
| `publisher_proof_rejects_a_wrong_audience` | a proof does not transfer across envs or verbs |
| `publisher_proof_rejects_a_modified_payload` | payload substitution breaks the hash binding |
| `publisher_proof_rejects_an_expired_proof` | TTL is enforced against the wall clock |
| `replay_and_duplicate_delivery_are_caught` | jti replay cache + JetStream `Nats-Msg-Id` dedup |
| `publisher_proof_survives_jetstream_storage` | the proof header survives publish, storage and consumption |

## Follow-ups for the command-guard round (not this spike)

- iam: dedicated `aud` + `payload_hash` claims (replaces the scopes encoding).
- events: production `publish_command` + consumer-side command guard (Cedar
  decision over command contracts, audit, jti replay cache) — ADR-0013 step 1.
- iam mint: operator-signed account JWTs when the platform NATS runs
  operator/resolver mode (already anticipated in `nats_creds.rs`).
- The spike's ACL container uses user/password entries to exercise the same
  server-side allow-list semantics; production wiring is the minted nkey
  account JWT path.
