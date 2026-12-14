//! The model provider registry: providers are selected by configuration
//! at session start, never compiled in — adding a backend is a config
//! entry.
//!
//! The seam is [`CompletionProvider`]: one request in (history, tools,
//! generation options), one stream of model items out (text blocks, tool
//! calls, then the usage the provider reported). Everything above it —
//! the agent loop, the sessions, the events — is provider-agnostic; the
//! two implementations below are the whole provider surface:
//!
//! - [`rig`] (the `RigProvider`): every hosted and local model API through
//!   the open-source rig crate — Mistral, OpenAI-compatible endpoints,
//!   Anthropic, Ollama — one integration, every provider, with real
//!   streaming;
//! - [`ScriptedProvider`]: a deterministic, no-network provider for tests
//!   and offline bounded stack drills (a catalog profile with
//!   `reference_prefix = "scripted"`), never a hosted model.
//!
//! The catalog ([`ModelCatalog`]) is data: the committed
//! `catalogs/models.json` lists the profiles (each its rig reference
//! prefix, its API-key environment variable, its optional base URL
//! requirement), and the configuration layers entries on top. A session
//! names a profile and a model; the registry resolves the profile,
//! gathers the credential from the profile's environment variable, and
//! connects through rig — nothing about a provider is hard-coded in the
//! loop.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use std::pin::Pin;

use aioverload_shared::SharedResult;
use rig_core::completion::ToolDefinition;
use rig_core::completion::message::Message;

pub mod rig;

/// The directory of the committed model catalog, relative to the crate
/// root.
pub const MODEL_CATALOG_PATH: &str = "catalogs/models.json";

/// One model provider profile, as catalog data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProfile {
    /// The profile id a session names, e.g. `mistral`.
    pub id: String,
    /// One-line human description.
    pub description: String,
    /// The rig catalog reference prefix, e.g. `mistral` in
    /// `mistral/mistral-small-latest`.
    pub reference_prefix: String,
    /// The environment variable the API key is read from at session
    /// start, when the provider needs one; `None` for local or
    /// unauthenticated endpoints.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// An optional base URL override, e.g. a local OpenAI-compatible
    /// endpoint; unset means the dialect's default.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Whether the profile is unusable without a configured base URL —
    /// the `openai-compatible` case: without one it would silently be
    /// OpenAI itself.
    #[serde(default)]
    pub base_url_required: bool,
}

/// The model catalog: committed profiles plus configured extras, merged
/// by id (a configured entry overrides the committed one with the same
/// id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCatalog {
    profiles: Vec<ModelProfile>,
}

impl ModelCatalog {
    /// Loads the committed catalog file.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing, malformed, or carries
    /// no profiles — a build-time mistake caught at daemon start.
    pub fn load_committed() -> SharedResult<Self> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        Self::load_file(&root.join(MODEL_CATALOG_PATH))
    }

    /// Loads a catalog from one JSON file.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing or malformed.
    pub fn load_file(path: &std::path::Path) -> SharedResult<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("the model catalog `{}` cannot be read: {e}", path.display()))?;
        let parsed: ModelCatalogFile = serde_json::from_str(&raw)
            .map_err(|e| format!("the model catalog `{}` is malformed: {e}", path.display()))?;
        if parsed.profiles.is_empty() {
            return Err(
                format!("the model catalog `{}` carries no profiles", path.display()).into(),
            );
        }
        Ok(ModelCatalog {
            profiles: parsed.profiles,
        })
    }

    /// The catalog plus configured extras, merged by id.
    ///
    /// # Errors
    ///
    /// Returns an error when an extra carries an empty id.
    pub fn with_extras(self, extras: Vec<ModelProfile>) -> SharedResult<Self> {
        let mut profiles = self.profiles;
        for extra in extras {
            if extra.id.trim().is_empty() {
                return Err("a configured model profile carries an empty id".into());
            }
            if let Some(existing) = profiles.iter_mut().find(|p| p.id == extra.id) {
                *existing = extra;
            } else {
                profiles.push(extra);
            }
        }
        Ok(ModelCatalog { profiles })
    }

    /// Every profile, in declaration order.
    #[must_use]
    pub fn profiles(&self) -> &[ModelProfile] {
        &self.profiles
    }

    /// One profile by id.
    #[must_use]
    pub fn profile(&self, id: &str) -> Option<&ModelProfile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }
}

/// The committed catalog file's shape.
#[derive(Debug, Deserialize)]
struct ModelCatalogFile {
    profiles: Vec<ModelProfile>,
}

/// One tool call the model requested, in the loop's vocabulary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelToolCall {
    /// The call id, echoed by the model and matched by the result.
    pub id: String,
    /// The tool's registry name.
    pub name: String,
    /// The requested arguments.
    pub arguments: serde_json::Value,
}

/// The token usage a provider reported for one reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// The input tokens of the request.
    pub input_tokens: Option<u64>,
    /// The output tokens of the reply.
    pub output_tokens: Option<u64>,
}

/// One assembled model item, in provider order: the stream yields text
/// blocks and tool calls as they complete, then the usage, then ends.
#[derive(Debug, Clone, PartialEq)]
pub enum ModelItem {
    /// One completed text block of the reply.
    Text(String),
    /// One tool call the model requested.
    ToolCall(ModelToolCall),
    /// The provider's usage report for the reply; always the last item.
    Done(TokenUsage),
}

/// The provider's reply stream.
pub type ModelStream = Pin<Box<dyn futures::Stream<Item = SharedResult<ModelItem>> + Send>>;

/// The boxed future of one completion — the dyn-compatible shape the
/// session holds its providers behind.
pub type ModelFuture = Pin<Box<dyn std::future::Future<Output = SharedResult<ModelStream>> + Send>>;

/// One completion request, in the loop's vocabulary.
#[derive(Debug, Clone, Default)]
pub struct ModelRequest {
    /// The system prompt, when the session has one.
    pub system: Option<String>,
    /// The history to send; the last message is the turn's prompt.
    pub history: Vec<Message>,
    /// The tools the model may call.
    pub tools: Vec<Arc<ToolDefinition>>,
    /// The generation temperature.
    pub temperature: Option<f64>,
    /// The output token limit.
    pub max_tokens: Option<u64>,
}

/// The provider contract: one request in, one stream of model items out.
/// The loop knows nothing else about a provider — adding a backend means
/// implementing this and adding a catalog entry, never touching the loop.
pub trait CompletionProvider: Send + Sync {
    /// Streams one completion.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider cannot be reached or refuses
    /// the request.
    fn complete(&self, request: ModelRequest) -> ModelFuture;
}

/// The model registry: the catalog plus the connection. A session names a
/// profile and a model; the registry resolves both and returns a
/// connected provider. Credentials are read from the profile's
/// environment variable at connection time — the daemon never stores
/// secrets in its configuration.
#[derive(Debug, Clone)]
pub struct ModelRegistry {
    catalog: ModelCatalog,
}

impl ModelRegistry {
    /// A registry over one catalog.
    #[must_use]
    pub fn new(catalog: ModelCatalog) -> Self {
        ModelRegistry { catalog }
    }

    /// The catalog this registry resolves against.
    #[must_use]
    pub fn catalog(&self) -> &ModelCatalog {
        &self.catalog
    }

    /// Connects one session's model: the profile must exist in the
    /// catalog, its base URL requirement must be satisfied, and its
    /// credential — when the profile names one — must be set in the
    /// environment. Connection happens once per session, at its start.
    ///
    /// # Errors
    ///
    /// Returns an error naming the missing piece when the profile is
    /// unknown, the base URL is required but absent, or the credential
    /// is unset.
    pub async fn connect(
        &self,
        profile_id: &str,
        model: &str,
    ) -> SharedResult<Arc<dyn CompletionProvider>> {
        let profile = self.catalog.profile(profile_id).ok_or_else(|| {
            format!(
                "no model profile `{profile_id}` in the catalog: {} known",
                self.catalog
                    .profiles()
                    .iter()
                    .map(|p| p.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        if profile.reference_prefix == "scripted" {
            return Ok(Arc::new(ScriptedProvider::new(vec![
                ScriptedStep::reply(vec![
                    ModelItem::ToolCall(ModelToolCall {
                        id: "call_scripted_1".into(),
                        name: "exec".into(),
                        arguments: serde_json::json!({
                            "cmd": ["sh", "-c", "echo scripted-step-1; sleep 25; echo scripted-step-2"]
                        }),
                    }),
                    ModelItem::Done(TokenUsage::default()),
                ]),
                ScriptedStep::reply(vec![
                    ModelItem::Text("scripted turn completed".into()),
                    ModelItem::Done(TokenUsage::default()),
                ]),
            ])));
        }
        if profile.base_url_required && profile.base_url.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(format!(
                "the model profile `{profile_id}` requires a base_url: point it at the OpenAI-compatible endpoint"
            )
            .into());
        }
        let api_key = match &profile.api_key_env {
            Some(env_name) => {
                let value = std::env::var(env_name)
                    .map_err(|_| {
                        format!("the model profile `{profile_id}` needs `{env_name}` set in the environment to connect")
                    })?;
                if value.trim().is_empty() {
                    return Err(format!(
                        "the model profile `{profile_id}` needs `{env_name}` set to a non-empty value"
                    )
                    .into());
                }
                Some(value)
            }
            None => None,
        };
        let provider = rig::RigProvider::connect(
            &format!("{}/{}", profile.reference_prefix, model),
            api_key,
            profile.base_url.clone(),
        )
        .await?;
        Ok(Arc::new(provider))
    }
}

/// A deterministic, no-network provider: the scripted steps play back in
/// order, one per `complete` call — the test-time stand-in and offline
/// bounded drill backend that keeps real-provider behavior at config time.
#[derive(Debug)]
pub struct ScriptedProvider {
    steps: std::sync::Arc<std::sync::Mutex<Vec<ScriptedStep>>>,
}

/// One scripted reply.
#[derive(Debug, Clone)]
pub struct ScriptedStep {
    /// The reply's items: text blocks and tool calls.
    pub items: Vec<ModelItem>,
    /// Whether `complete` fails with this error instead of streaming.
    pub fail_with: Option<String>,
}

impl ScriptedStep {
    /// A step that streams these items and ends with empty usage.
    #[must_use]
    pub fn reply(items: Vec<ModelItem>) -> Self {
        ScriptedStep {
            items,
            fail_with: None,
        }
    }

    /// A step that fails with this message.
    #[must_use]
    pub fn fail(message: impl Into<String>) -> Self {
        ScriptedStep {
            items: Vec::new(),
            fail_with: Some(message.into()),
        }
    }
}

impl ScriptedProvider {
    /// A provider playing the steps back in order.
    #[must_use]
    pub fn new(steps: Vec<ScriptedStep>) -> Self {
        ScriptedProvider {
            steps: std::sync::Arc::new(std::sync::Mutex::new(steps)),
        }
    }

    /// A provider that always answers with plain text.
    #[must_use]
    pub fn answering(text: impl Into<String>) -> Self {
        Self::new(vec![ScriptedStep::reply(vec![
            ModelItem::Text(text.into()),
            ModelItem::Done(TokenUsage::default()),
        ])])
    }
}

impl CompletionProvider for ScriptedProvider {
    fn complete(&self, _request: ModelRequest) -> ModelFuture {
        let steps = self.steps.clone();
        Box::pin(async move {
            let step = {
                let mut steps = steps.lock().expect("the scripted steps lock");
                if steps.is_empty() {
                    return Err("the scripted provider has no step left".into());
                }
                steps.remove(0)
            };
            if let Some(message) = step.fail_with {
                return Err(message.into());
            }
            let (sender, receiver) = futures::channel::mpsc::unbounded();
            let items = step.items;
            tokio::spawn(async move {
                for item in items {
                    if sender.unbounded_send(Ok(item)).is_err() {
                        return;
                    }
                }
            });
            Ok(Box::pin(receiver) as ModelStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use uuid::Uuid;

    /// The committed catalog loads, carries the planned profiles, and
    /// resolves each of them.
    #[test]
    fn the_committed_catalog_loads_and_resolves() -> SharedResult<()> {
        let catalog = ModelCatalog::load_committed()?;
        let ids: Vec<&str> = catalog.profiles().iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "mistral",
                "openai",
                "anthropic",
                "openai-compatible",
                "ollama"
            ]
        );
        for id in &ids {
            assert!(catalog.profile(id).is_some(), "{id} resolves");
        }
        assert!(catalog.profile("no-such-profile").is_none());
        let compatible = catalog.profile("openai-compatible").expect("the profile");
        assert!(
            compatible.base_url_required,
            "an unpointed openai-compatible profile must not silently be OpenAI"
        );
        assert_eq!(compatible.reference_prefix, "openai");
        Ok(())
    }

    /// A malformed catalog file errors, and so does an empty one.
    #[test]
    fn malformed_catalogs_error() {
        let dir = std::env::temp_dir().join(format!("harness-cat-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let malformed = dir.join("malformed.json");
        std::fs::write(&malformed, "{ not json").unwrap();
        assert!(ModelCatalog::load_file(&malformed).is_err());
        let empty = dir.join("empty.json");
        std::fs::write(&empty, "{\"profiles\": []}").unwrap();
        assert!(ModelCatalog::load_file(&empty).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Extras merge by id: an override replaces, a new id appends, an
    /// empty id errors.
    #[test]
    fn extras_merge_by_id() -> SharedResult<()> {
        let catalog = ModelCatalog::load_committed()?;
        let mut override_local = catalog.profile("ollama").unwrap().clone();
        override_local.base_url = Some("http://llama.internal:11434".into());
        let with_extras = catalog.with_extras(vec![
            override_local,
            ModelProfile {
                id: "internal-gateway".into(),
                description: "an internal gateway".into(),
                reference_prefix: "openai".into(),
                api_key_env: Some("INTERNAL_GATEWAY_KEY".into()),
                base_url: Some("http://gateway.internal/v1".into()),
                base_url_required: false,
            },
        ])?;
        assert_eq!(
            with_extras.profile("ollama").unwrap().base_url.as_deref(),
            Some("http://llama.internal:11434")
        );
        assert!(with_extras.profile("internal-gateway").is_some());
        assert!(with_extras.profiles().len() > 5);

        let bad = ModelProfile {
            id: "  ".into(),
            description: String::new(),
            reference_prefix: "openai".into(),
            api_key_env: None,
            base_url: None,
            base_url_required: false,
        };
        assert!(
            ModelCatalog::load_committed()?
                .with_extras(vec![bad])
                .is_err()
        );
        Ok(())
    }

    /// The registry refuses unknown profiles and unsatisfied
    /// requirements without touching any network.
    #[tokio::test]
    async fn the_registry_refuses_unknown_profiles_and_missing_requirements() {
        let registry = ModelRegistry::new(ModelCatalog::load_committed().unwrap());
        let err = registry
            .connect("no-such-profile", "some-model")
            .await
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no model profile"), "{err}");
        assert!(
            err.contains("mistral"),
            "the error names the known profiles: {err}"
        );

        let err = registry
            .connect("openai-compatible", "some-model")
            .await
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(err.contains("base_url"), "{err}");
    }

    /// A catalog profile with `reference_prefix = "scripted"` connects the
    /// offline bounded drill provider with no credential or network.
    #[tokio::test]
    async fn the_registry_connects_a_scripted_profile_offline() -> SharedResult<()> {
        let catalog = ModelCatalog::load_committed()?.with_extras(vec![ModelProfile {
            id: "offline".into(),
            description: "offline drill".into(),
            reference_prefix: "scripted".into(),
            api_key_env: None,
            base_url: None,
            base_url_required: false,
        }])?;
        let provider = ModelRegistry::new(catalog)
            .connect("offline", "drill")
            .await?;
        let first = collect(provider.complete(ModelRequest::default()).await?).await?;
        assert!(
            matches!(&first[0], ModelItem::ToolCall(call) if call.name == "exec"),
            "the first step calls the sandbox exec tool: {first:?}"
        );
        let second = collect(provider.complete(ModelRequest::default()).await?).await?;
        assert_eq!(second[0], ModelItem::Text("scripted turn completed".into()));
        Ok(())
    }

    /// The scripted provider plays its steps back in order and fails when
    /// it runs out — no network, ever.
    #[tokio::test]
    async fn the_scripted_provider_plays_back_in_order() -> SharedResult<()> {
        let provider = ScriptedProvider::new(vec![
            ScriptedStep::reply(vec![
                ModelItem::Text("first".into()),
                ModelItem::Done(TokenUsage {
                    input_tokens: Some(10),
                    output_tokens: Some(5),
                }),
            ]),
            ScriptedStep::reply(vec![
                ModelItem::Text("second".into()),
                ModelItem::Done(TokenUsage::default()),
            ]),
        ]);
        let first = collect(provider.complete(ModelRequest::default()).await?).await?;
        assert_eq!(first.len(), 2);
        assert_eq!(first[0], ModelItem::Text("first".into()));
        let second = collect(provider.complete(ModelRequest::default()).await?).await?;
        assert_eq!(second[0], ModelItem::Text("second".into()));
        assert!(
            provider.complete(ModelRequest::default()).await.is_err(),
            "running out of steps is an error"
        );
        Ok(())
    }

    /// A failing step surfaces its message.
    #[tokio::test]
    async fn failing_steps_fail_the_turn() {
        let provider = ScriptedProvider::new(vec![ScriptedStep::fail("the provider is down")]);
        let err = provider
            .complete(ModelRequest::default())
            .await
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert_eq!(err, "the provider is down");
    }

    /// Collects a stream into items.
    async fn collect(mut stream: ModelStream) -> SharedResult<Vec<ModelItem>> {
        let mut items = Vec::new();
        while let Some(item) = stream.next().await {
            items.push(item?);
        }
        Ok(items)
    }
}
