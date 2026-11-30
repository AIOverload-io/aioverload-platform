//! OTLP traces + metrics providers, owned by a guard with explicit shutdown.

use crate::SharedResult;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{SdkTracer, SdkTracerProvider};

/// Owns the OTel providers; keep it alive for the app's lifetime, then call [`Self::shutdown`].
#[derive(Debug)]
pub struct ObservabilityGuard {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
}

impl ObservabilityGuard {
    /// Guard with no providers, for when observability is disabled.
    pub(crate) fn disabled() -> Self {
        Self {
            tracer_provider: None,
            meter_provider: None,
        }
    }

    /// Register the providers as the process globals; only called after init's
    /// try_init succeeds, so a failed init cannot poison the globals.
    pub(crate) fn register_globals(&self) {
        if let Some(provider) = &self.tracer_provider {
            opentelemetry::global::set_tracer_provider(provider.clone());
        }
        if let Some(provider) = &self.meter_provider {
            opentelemetry::global::set_meter_provider(provider.clone());
        }
    }

    /// Flush spans and metrics to the OTLP endpoint; reports the first failure.
    pub fn shutdown(&mut self) -> SharedResult<()> {
        let mut error: Option<String> = None;
        if let Some(provider) = self.tracer_provider.take()
            && let Err(e) = provider.shutdown()
        {
            error.get_or_insert_with(|| format!("traces: {e}"));
        }
        if let Some(provider) = self.meter_provider.take()
            && let Err(e) = provider.shutdown()
        {
            error.get_or_insert_with(|| format!("metrics: {e}"));
        }
        match error {
            Some(e) => Err(e.into()),
            None => Ok(()),
        }
    }
}

impl Drop for ObservabilityGuard {
    fn drop(&mut self) {
        // shortcut: shutdown errors are silently ignored on drop, log them when an app must react
        let _ = self.shutdown();
    }
}

/// Build the OTLP providers for `endpoint` and return the tracer (for the
/// tracing-opentelemetry layer) plus the guard holding the providers.
/// Does NOT set the global providers; `ObservabilityGuard::register_globals` does, once init succeeded.
pub(crate) fn setup(
    service_name: &str,
    endpoint: &str,
) -> SharedResult<(SdkTracer, ObservabilityGuard)> {
    // OTEL_SERVICE_NAME wins over the passed-in name, per spec
    let name = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| service_name.to_string());
    let resource = Resource::builder().with_service_name(name).build();

    // OTLP/HTTP exporters take full per-signal URLs, so append the signal paths to the base endpoint
    let endpoint = endpoint.trim_end_matches('/');
    let span_exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{endpoint}/v1/traces"))
        .build()?;
    let tracer_provider = SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(resource.clone())
        .build();
    let tracer = tracer_provider.tracer("aioverload-shared");

    let metric_exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{endpoint}/v1/metrics"))
        .build()?;
    let meter_provider = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(PeriodicReader::builder(metric_exporter).build())
        .build();

    Ok((
        tracer,
        ObservabilityGuard {
            tracer_provider: Some(tracer_provider),
            meter_provider: Some(meter_provider),
        },
    ))
}
