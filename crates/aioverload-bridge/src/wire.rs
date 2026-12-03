//! The one agent-facing wire protocol (ADR-0019 §2): versioned JSON-lines
//! frames over the agent-dialed connection.
//!
//! One deployment speaks one protocol — no ACP/A2A/AG-UI alongside it; future
//! adapters translate into these frames instead of adding parallel protocols.
//! The framing is one JSON object per line (`\n`-terminated), so a frame never
//! carries a raw newline and a reader can cap a line before parsing it.
//!
//! The frame kinds, in the order a turn uses them:
//!
//! - `hello` — the agent's first frame: the protocol version, the deployment
//!   id and the agent alias it was composed with. Anything else first, a
//!   version mismatch or a wrong deployment closes the connection.
//! - `message` — bridge → agent: one user message, keyed by the command id
//!   the platform caller published.
//! - `output` — agent → bridge: one chunk of the turn's output, keyed by the
//!   command id; the bridge republishes it as
//!   `bridge.v0.deployment.<id>.evt.output`, causally chained to the command.
//! - `done` — agent → bridge: the turn for `command_id` completed; the
//!   bridge answers the caller's command on
//!   `bridge.v0.deployment.<id>.evt.reply`.
//! - `error` — either direction: a turn failure (with the command id) or a
//!   protocol failure (without one, the connection closes).
//! - `stop` / `stopped` — bridge → agent and back: the graceful stop of one
//!   command's turn, with a bounded wait; forced cleanup never depends on it
//!   (ADR-0015 §3).
//!
//! The committed schema of every frame lives at `contracts/wire.json`,
//! regenerated with `UPDATE_CONTRACTS=1 cargo test` — the drift test fails
//! when the code and the committed schema disagree.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The wire protocol version this build speaks. The `hello` frame carries
/// it; a mismatch is a protocol error, never a negotiation.
pub const PROTOCOL_VERSION: u32 = 1;

/// The cap on one frame line, bytes. A peer sending a longer line is a
/// protocol error — the reader never buffers unbounded input.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Where the committed wire schema lives, relative to the crate root.
pub const WIRE_CONTRACT_PATH: &str = "contracts/wire.json";

/// One wire frame; see the [module documentation](self) for the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum Frame {
    /// The agent's first frame: protocol version, deployment id, agent alias.
    Hello {
        /// The wire protocol version the agent speaks.
        protocol: u32,
        /// The deployment the agent was composed into.
        deployment_id: Uuid,
        /// The agent alias from the deployment composition.
        agent: String,
    },
    /// Bridge → agent: one user message, keyed by the command id.
    Message {
        /// The platform command this message belongs to.
        command_id: Uuid,
        /// The message text.
        content: String,
    },
    /// Agent → bridge: one chunk of the turn's output.
    Output {
        /// The platform command this output belongs to.
        command_id: Uuid,
        /// The output chunk.
        chunk: String,
    },
    /// Agent → bridge: the turn for `command_id` completed.
    Done {
        /// The platform command that completed.
        command_id: Uuid,
    },
    /// Either direction: a turn failure (with the command id) or a protocol
    /// failure (without one — the connection closes).
    Error {
        /// The platform command that failed, when the error belongs to one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_id: Option<Uuid>,
        /// Why it failed.
        reason: String,
    },
    /// Bridge → agent: gracefully stop the turn for `command_id`.
    Stop {
        /// The platform command to stop.
        command_id: Uuid,
    },
    /// Agent → bridge: the turn for `command_id` stopped.
    Stopped {
        /// The platform command that stopped.
        command_id: Uuid,
    },
}

impl Frame {
    /// Encodes one frame as a single JSON line, `\n`-terminated.
    ///
    /// # Errors
    ///
    /// Returns an error when the frame does not serialize — a bug the codec
    /// tests catch, never a runtime condition.
    pub fn encode(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    /// Decodes one line (with or without the trailing `\n`) into a frame.
    ///
    /// # Errors
    ///
    /// Returns an error when the line is not exactly one known frame —
    /// malformed JSON, an unknown `frame` tag, a missing field or trailing
    /// data. The error never contains the line's contents beyond what serde
    /// reports.
    pub fn decode(line: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(line.trim_end_matches(['\r', '\n']))
    }
}

/// The committed wire contract document: the protocol version, the framing
/// and the JSON Schema of every frame — the agent-facing twin of
/// `contracts/commands.json`.
#[must_use]
pub fn wire_document() -> serde_json::Value {
    serde_json::json!({
        "service": "bridge",
        "protocol": "aioverload-wire",
        "protocol_version": PROTOCOL_VERSION,
        "framing": "json-lines",
        "description": "The one agent-facing wire protocol (ADR-0019 §2): versioned JSON-lines frames over the agent-dialed connection. The agent dials the bridge and opens with `hello`; `message`/`stop` flow bridge → agent, `output`/`done`/`error`/`stopped` flow back. One frame per line; a line over the byte cap, an unknown frame or a version mismatch is a protocol error.",
        "frame_schema": schemars::schema_for!(Frame),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every frame kind round-trips through the codec unchanged.
    #[test]
    fn every_frame_round_trips() {
        let id = Uuid::now_v7();
        let frames = vec![
            Frame::Hello {
                protocol: PROTOCOL_VERSION,
                deployment_id: id,
                agent: "agent".to_string(),
            },
            Frame::Message {
                command_id: id,
                content: "hello agent".to_string(),
            },
            Frame::Output {
                command_id: id,
                chunk: "partial".to_string(),
            },
            Frame::Done { command_id: id },
            Frame::Error {
                command_id: Some(id),
                reason: "the turn failed".to_string(),
            },
            Frame::Error {
                command_id: None,
                reason: "protocol error".to_string(),
            },
            Frame::Stop { command_id: id },
            Frame::Stopped { command_id: id },
        ];
        for frame in frames {
            let line = frame.encode().expect("a frame encodes");
            assert!(line.ends_with('\n'), "the line is newline-terminated");
            assert!(
                !line[..line.len() - 1].contains('\n'),
                "one frame, one line: {line:?}"
            );
            let decoded = Frame::decode(&line).expect("a frame decodes");
            assert_eq!(decoded, frame);
        }
    }

    /// The wire shape is the committed one: a `frame` tag and snake_case
    /// kinds, no envelope around it.
    #[test]
    fn the_wire_shape_is_tagged_and_snake_case() {
        let id = Uuid::now_v7();
        let line = Frame::Message {
            command_id: id,
            content: "hi".to_string(),
        }
        .encode()
        .expect("encodes");
        assert_eq!(
            line,
            format!("{{\"frame\":\"message\",\"command_id\":\"{id}\",\"content\":\"hi\"}}\n")
        );
        let line = Frame::Hello {
            protocol: 1,
            deployment_id: id,
            agent: "agent".to_string(),
        }
        .encode()
        .expect("encodes");
        assert_eq!(
            line,
            format!(
                "{{\"frame\":\"hello\",\"protocol\":1,\"deployment_id\":\"{id}\",\"agent\":\"agent\"}}\n"
            )
        );
    }

    /// Malformed input is rejected: garbage, an unknown kind, a missing
    /// field, a second object on the line, an empty line.
    #[test]
    fn malformed_lines_are_rejected() {
        let id = Uuid::now_v7();
        for line in [
            "not json".to_string(),
            "{\"frame\":\"steal\",\"command_id\":\"".to_string() + &id.to_string() + "\"}",
            "{\"frame\":\"message\",\"content\":\"hi\"}".to_string(),
            "{\"frame\":\"done\",\"command_id\":\"".to_string()
                + &id.to_string()
                + "\"}{\"frame\":\"done\"}",
            String::new(),
            "\n".to_string(),
        ] {
            assert!(
                Frame::decode(&line).is_err(),
                "the line must be rejected: {line:?}"
            );
        }
    }

    /// An absent optional command id round-trips as an absent field.
    #[test]
    fn an_error_without_command_id_omits_the_field() {
        let line = Frame::Error {
            command_id: None,
            reason: "bad hello".to_string(),
        }
        .encode()
        .expect("encodes");
        assert_eq!(
            line,
            "{\"frame\":\"error\",\"reason\":\"bad hello\"}\n".to_string()
        );
    }

    /// The committed wire schema lives at `contracts/wire.json`; regenerate
    /// with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_wire_contract_matches_the_code() {
        let document =
            serde_json::to_string_pretty(&wire_document()).expect("the document serializes") + "\n";
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(WIRE_CONTRACT_PATH);
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            std::fs::write(&path, &document)
                .unwrap_or_else(|e| panic!("writing {} failed: {e}", path.display()));
            return;
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "{} is missing ({e}); regenerate with UPDATE_CONTRACTS=1 cargo test",
                path.display()
            )
        });
        assert_eq!(
            committed, document,
            "the committed wire contract drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
    }
}
