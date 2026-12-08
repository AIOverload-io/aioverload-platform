//! The shared boot of the harness's container-based integration tests:
//! real Postgres and NATS containers driven through bollard directly —
//! the org's precedent (the sandbox's full-stack test, the launcher's
//! common), because testcontainers 0.27 pins bollard 0.20 while the
//! sandbox crate needs 0.22 and cargo cannot resolve the two
//! bollard-stubs pins.
//!
//! Every started container is registered in the `Containers` guard, so
//! the explicit teardown and a panic mid-test take exactly one cleanup
//! path — the Drop impl removes them from the engine before the test
//! process moves on.

#![allow(dead_code)]

use std::time::Duration;

/// Everything a test can fail with.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One started container: its name (for cleanup) and the localhost port
/// something is published on.
pub struct Container {
    /// The container name, for cleanup.
    pub name: String,
    /// The published port, as text.
    pub port: String,
}

/// One connected engine with the containers this run started — the
/// guard whose Drop is the single cleanup path.
pub struct Containers {
    docker: bollard::Docker,
    containers: Vec<Container>,
}

/// How many containers one test binary starts at once: Docker Desktop's
/// port proxy on Windows resets early connections when a whole suite's
/// containers start in the same second — two at a time keeps every
/// forwarded port answerable.
static START_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

impl Containers {
    /// Connects to the engine and arms the guard.
    pub async fn connect() -> TestResult<Self> {
        let docker = bollard::Docker::connect_with_defaults()
            .map_err(|e| format!("no container engine: {e}"))?
            .negotiate_version()
            .await
            .map_err(|e| format!("no engine version: {e}"))?;
        Ok(Containers {
            docker,
            containers: Vec::new(),
        })
    }

    /// Starts one container and registers it.
    pub async fn start(
        &mut self,
        name: &str,
        image: &str,
        container_port: &str,
        env: Vec<String>,
    ) -> TestResult<Container> {
        self.start_cmd(name, image, container_port, env, Vec::new())
            .await
    }

    /// Starts one container with a command override (the NATS server
    /// needs `-js` for JetStream) and registers it.
    pub async fn start_cmd(
        &mut self,
        name: &str,
        image: &str,
        container_port: &str,
        env: Vec<String>,
        cmd: Vec<String>,
    ) -> TestResult<Container> {
        let _permit = START_PERMITS
            .acquire()
            .await
            .map_err(|e| format!("the container start permits closed: {e}"))?;
        let container =
            start_container(&self.docker, name, image, container_port, env, cmd).await?;
        self.containers.push(Container {
            name: container.name.clone(),
            port: container.port.clone(),
        });
        Ok(container)
    }

    /// The names this run started.
    pub fn names(&self) -> Vec<String> {
        self.containers
            .iter()
            .map(|container| container.name.clone())
            .collect()
    }

    /// Whether every registered container is gone from the engine — the
    /// zero-containers proof a run owes. Scoped to this run's names, so
    /// a parallel test's containers are neither asserted nor touched.
    pub async fn assert_gone(&self) -> TestResult<()> {
        for name in self.names() {
            match self.docker.inspect_container(&name, None).await {
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                other => {
                    return Err(format!(
                        "the container {name} must be gone after teardown, got {other:?}"
                    )
                    .into());
                }
            }
        }
        Ok(())
    }
}

impl Drop for Containers {
    fn drop(&mut self) {
        if self.containers.is_empty() {
            return;
        }
        // The cleanup for both ends: the explicit drop and a panic
        // unwind through it. Removal needs async, but Drop cannot await
        // — a dedicated thread runs its own runtime and this thread
        // joins it, so the containers are gone before the guard is.
        let docker = match bollard::Docker::connect_with_defaults() {
            Ok(docker) => docker,
            Err(e) => {
                eprintln!("reaching the container engine for the panic cleanup failed: {e}");
                return;
            }
        };
        let names = self.names();
        let done = std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the panic-cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                let docker = match docker.negotiate_version().await {
                    Ok(docker) => docker,
                    Err(e) => {
                        eprintln!("negotiating the container engine version failed: {e}");
                        return;
                    }
                };
                for name in &names {
                    remove_container(&docker, name).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the panic-cleanup thread failed");
        }
    }
}

/// Starts one image with one published container port, bound to
/// 127.0.0.1 on an ephemeral host port — the pattern proven by the
/// sandbox's full-stack test and the launcher's common.
pub async fn start_container(
    docker: &bollard::Docker,
    name: &str,
    image: &str,
    container_port: &str,
    env: Vec<String>,
    cmd: Vec<String>,
) -> TestResult<Container> {
    use bollard::models::{ContainerCreateBody, HostConfig, PortBinding};
    use futures::StreamExt;
    let options = bollard::query_parameters::CreateContainerOptionsBuilder::default()
        .name(name)
        .build();
    let config = ContainerCreateBody {
        image: Some(image.into()),
        env: Some(env),
        cmd: (!cmd.is_empty()).then_some(cmd),
        labels: Some(
            [(
                aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                "false".to_string(),
            )]
            .into(),
        ),
        host_config: Some(HostConfig {
            port_bindings: Some(
                std::iter::once((
                    container_port.to_string(),
                    Some(vec![PortBinding {
                        host_ip: Some("127.0.0.1".into()),
                        host_port: None,
                    }]),
                ))
                .collect(),
            ),
            ..HostConfig::default()
        }),
        ..ContainerCreateBody::default()
    };
    // Create first; the pull runs only when Docker reports the image missing
    // (404), then the create is retried once — the testcontainers pattern.
    match docker
        .create_container(Some(options.clone()), config.clone())
        .await
    {
        Ok(_) => {}
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => {
            let mut pull = docker.create_image(
                Some(
                    bollard::query_parameters::CreateImageOptionsBuilder::default()
                        .from_image(image)
                        .build(),
                ),
                None,
                None,
            );
            while let Some(progress) = pull.next().await {
                progress.map_err(|e| format!("pulling {image} failed: {e}"))?;
            }
            docker
                .create_container(Some(options), config)
                .await
                .map_err(|e| format!("creating {name} failed: {e}"))?;
        }
        Err(error) => return Err(format!("creating {name} failed: {error}").into()),
    }
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting {name} failed: {e}"))?;
    let inspect = docker
        .inspect_container(name, None)
        .await
        .map_err(|e| format!("inspecting {name} failed: {e}"))?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get(container_port).cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .unwrap_or_default();
    if port.is_empty() {
        return Err(
            format!("the {name} container published no host port for {container_port}").into(),
        );
    }
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// Force-removes one container, ignoring errors — the cleanup path.
pub async fn remove_container(docker: &bollard::Docker, name: &str) {
    if let Err(e) = docker
        .remove_container(
            name,
            Some(
                bollard::query_parameters::RemoveContainerOptionsBuilder::default()
                    .force(true)
                    .v(true)
                    .build(),
            ),
        )
        .await
    {
        // logged, never swallowed: a failed cleanup must be visible, or
        // the machine silts up with test containers
        eprintln!("removing the container {name} failed: {e}");
    }
}

/// Starts one real Postgres (`postgres:16-alpine`), answering once it
/// accepts connections.
pub async fn start_postgres(guard: &mut Containers, run: &str) -> TestResult<(String, String)> {
    let container = guard
        .start(
            &format!("harness-test-pg-{run}"),
            "postgres:16-alpine",
            "5432/tcp",
            vec!["POSTGRES_PASSWORD=postgres".into()],
        )
        .await?;
    let url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        container.port
    );
    // the engine reports started before Postgres accepts connections:
    // poll a real connect, the way the launcher's boot does — patiently,
    // because a suite's worth of containers starting at once can keep the
    // port proxy resetting for a while
    let mut attempt = 0;
    loop {
        attempt += 1;
        match sqlx::PgPool::connect(&url).await {
            Ok(pool) => {
                pool.close().await;
                break;
            }
            Err(_not_ready_yet) if attempt < 60 => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(e) => return Err(format!("connecting to the test Postgres failed: {e}").into()),
        }
    }
    Ok((container.name, url))
}

/// Starts one real NATS (JetStream-capable).
pub async fn start_nats(guard: &mut Containers, run: &str) -> TestResult<(String, String)> {
    let container = guard
        .start_cmd(
            &format!("harness-test-nats-{run}"),
            "nats:2.12.4",
            "4222/tcp",
            vec![],
            // JetStream: the durable command face and the event streams
            // need it; core pub/sub is unaffected
            vec!["-js".to_string()],
        )
        .await?;
    Ok((
        container.name,
        format!("nats://127.0.0.1:{}", container.port),
    ))
}
