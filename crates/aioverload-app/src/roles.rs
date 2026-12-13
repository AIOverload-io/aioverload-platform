//! Role and worker lifecycle (ADR-0039 §4).
//!
//! One artifact runs `api`, `worker`, or both locally:
//!
//! - `api` serves guarded `/v0` HTTP routes, Portal assets, public composite
//!   probes/docs, reads and synchronous local invariant writes. It never
//!   starts DBOS recovery/executors, NATS consumers, reconcilers or
//!   GC/retention loops.
//! - `worker` runs the DBOS application process and the Flow interpreter
//!   executor (with recovery), shared NATS durable consumers, boot/periodic
//!   reconcilers, retention/GC sweeps and the runtime controller.
//!
//! `passive` (the default per-module mode) is strictly the one-time M1–M2
//! store data-protection gate: a passive module starts zero workers and
//! mounts only explicitly read-only HTTP routes. M3 adds per-run owner
//! leases/fencing (`0011`), same-transaction domain outboxes relayed to
//! JetStream at-least-once, and single-executor-per-tick SQL leases for
//! periodic jobs; the full 2+2 `app-api`/`app-worker` Compose crash/failover
//! gate remains a separate M3b round.

pub use crate::config::{ModuleMode, ModulesConfig, RolesConfig};

use aioverload_connectors::bootstrap::GithubConnectorWorkers;
use aioverload_iam_server::bootstrap::IamWorkers;
use aioverload_launcher::bootstrap::LauncherWorkers;
use aioverload_sandbox::bootstrap::SandboxWorkers;
use aioverload_workitems::bootstrap::WorkitemsWorkers;
use tokio::task::JoinHandle;

/// Every background worker started in this process, tracked so shutdown
/// drains cleanly and tests can prove `api`-only and `passive` boots start
/// nothing.
#[derive(Default)]
pub struct AppWorkers {
    pub(crate) iam: Option<IamWorkers>,
    pub(crate) sandbox: Option<SandboxWorkers>,
    pub(crate) launcher: Option<LauncherWorkers>,
    pub(crate) workflows_command: Option<JoinHandle<()>>,
    pub(crate) workitems: Option<WorkitemsWorkers>,
    pub(crate) connectors: Option<GithubConnectorWorkers>,
}

impl AppWorkers {
    /// The number of module worker groups armed in this process (`0` on an
    /// `api`-only process or when every module is `passive`).
    #[must_use]
    pub fn active_groups(&self) -> usize {
        usize::from(self.iam.is_some())
            + usize::from(self.sandbox.is_some())
            + usize::from(self.launcher.is_some())
            + usize::from(self.workflows_command.is_some())
            + usize::from(self.workitems.is_some())
            + usize::from(self.connectors.is_some())
    }

    /// Stops all started workers, draining GC/retention between sweeps.
    pub async fn shutdown(self) {
        if let Some(workers) = self.connectors {
            workers.shutdown().await;
        }
        if let Some(workers) = self.workitems {
            workers.shutdown().await;
        }
        if let Some(task) = self.workflows_command {
            task.abort();
        }
        if let Some(workers) = self.launcher {
            workers.shutdown().await;
        }
        if let Some(workers) = self.sandbox {
            workers.shutdown().await;
        }
        if let Some(workers) = self.iam {
            workers.shutdown().await;
        }
    }
}
