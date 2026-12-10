//! Building blocks for the global subscriber; [`crate::init`] composes and installs them.
//!
//! `--log-format` selects one of three output formats:
//!
//! - [`LogFormat::Pretty`] — human-readable, multi-line console output for a
//!   terminal during development.
//! - [`LogFormat::Json`] — one basic `tracing-subscriber` JSON object per line,
//!   for ad-hoc machine parsing.
//! - [`LogFormat::ProductionJson`] — one flat JSON object per line meant for a
//!   log pipeline: every line carries the `service.name` given to
//!   [`crate::init`], its `target` and the event's own fields; inside a span it
//!   also carries the `span` name, and the OpenTelemetry `trace_id`/`span_id`
//!   when an OpenTelemetry span is active, plus a `correlation_id` inherited from
//!   the nearest enclosing span that recorded it. `pretty` and `json` stay for
//!   humans.
//!
//! An event field whose name collides with one of the reserved keys
//! (`timestamp`, `level`, `service.name`, `target`, `message`, `span`,
//! `trace_id`, `span_id`, `correlation_id`) is emitted as `field.<name>`, so it
//! can never shadow the value the pipeline reads (a duplicate JSON key silently
//! wins in most parsers). An event field already named `field.<reserved>` (e.g.
//! `field.level`) collides with the namespaced key, so only one of the two values
//! survives.
//!
//! `production-json` lines are shaped by [`ProductionJsonFormat`]; the
//! correlation id comes from [`CorrelationLayer`], which copies a configured
//! span field into that span's extensions.

use crate::SharedResult;
use crate::cli::{CommonArgs, LogFormat};
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::Arc;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id};
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

/// The event field carrying the human-readable message; emitted as `message`.
const MESSAGE_FIELD: &str = "message";

/// Keys a `production-json` line reserves for itself: an event field with one of
/// these names is emitted as `field.<name>`, because a duplicate JSON key wins in
/// most parsers and would silently replace the value the pipeline reads.
///
/// `message` is documentation-only: [`FieldsVisitor::insert`] exempts it before
/// the lookup, because the formatter lifts that field into the reserved
/// `message` slot instead of flattening it.
const RESERVED_KEYS: [&str; 9] = [
    "timestamp",
    "level",
    "service.name",
    "target",
    "message",
    "span",
    "trace_id",
    "span_id",
    "correlation_id",
];

/// EnvFilter from the effective directives (see `CommonArgs::effective_log_level`).
pub fn env_filter(args: &CommonArgs) -> SharedResult<EnvFilter> {
    let directives = args.effective_log_level();
    EnvFilter::try_new(&directives)
        .map_err(|e| format!("invalid log directives `{directives}`: {e}").into())
}

/// Correlation id inherited from the nearest enclosing span that recorded the
/// configured field; `production-json` lines emit it as `correlation_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrelationId {
    /// The id value, as recorded on the span (e.g. the incoming `x-request-id`).
    pub value: String,
}

/// Picks the configured field off a span's own attributes and keeps its value.
struct CorrelationVisitor {
    field: &'static str,
    value: Option<String>,
}

impl CorrelationVisitor {
    /// Keeps the first value seen; an empty value counts as absent.
    fn capture(&mut self, value: String) {
        if self.value.is_none() && !value.is_empty() {
            self.value = Some(value);
        }
    }
}

impl Visit for CorrelationVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == self.field {
            self.capture(value.to_owned());
        }
    }

    // display (`%value`) and debug (`?value`) recordings land here; the shared
    // HTTP middleware records its request id as `request_id = %request_id`
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == self.field {
            self.capture(format!("{value:?}"));
        }
    }
}

/// Captures a correlation field from each new span's own attributes into that
/// span's extensions as [`CorrelationId`].
///
/// An event inherits the correlation id of the nearest enclosing span that
/// recorded the field, so lines emitted inside nested spans still carry the id
/// of the span that opened the request; a span recording its own value wins over
/// its ancestors. The shared HTTP middleware already records `request_id` on its
/// `http.request` span, which is what makes `correlation_id` non-empty for
/// request logs.
///
/// The field is read from the span's attributes when the span is created, so a
/// later `span.record("request_id", ...)` is not mirrored into the extension.
#[derive(Debug, Clone, Copy)]
pub struct CorrelationLayer {
    field: &'static str,
}

impl CorrelationLayer {
    /// Layer reading `field` (e.g. `"request_id"`) from each new span's attributes.
    pub fn new(field: &'static str) -> Self {
        Self { field }
    }
}

impl Default for CorrelationLayer {
    /// The layer [`crate::init`] installs: captures `request_id`.
    fn default() -> Self {
        Self::new("request_id")
    }
}

impl<S> Layer<S> for CorrelationLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut visitor = CorrelationVisitor {
            field: self.field,
            value: None,
        };
        attrs.record(&mut visitor);

        let Some(value) = visitor.value else {
            return;
        };
        let Some(span) = ctx.span(id) else {
            return;
        };
        span.extensions_mut().insert(CorrelationId { value });
    }
}

/// Event formatter for `--log-format production-json`: one JSON object per line,
/// no banner, no multi-line fields.
#[derive(Debug, Clone)]
pub struct ProductionJsonFormat {
    service_name: Arc<str>,
}

impl ProductionJsonFormat {
    /// Formatter stamping every line with `service_name` as `service.name`.
    pub fn new(service_name: impl Into<Arc<str>>) -> Self {
        Self {
            service_name: service_name.into(),
        }
    }
}

/// One `production-json` line; the declaration order is the JSON key order.
///
/// A derived struct rather than `serde_json::json!`, whose map sorts keys: this
/// keeps `timestamp` and `level` first for a human reading `docker compose logs`.
/// The event's remaining fields are flattened after the reserved keys.
#[derive(serde::Serialize)]
struct JsonLine<'a> {
    timestamp: String,
    level: &'a str,
    #[serde(rename = "service.name")]
    service_name: &'a str,
    target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    correlation_id: Option<String>,
    #[serde(flatten)]
    fields: BTreeMap<String, serde_json::Value>,
}

impl<S, N> FormatEvent<S, N> for ProductionJsonFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();

        // the event's own fields: `message` is pulled out, the rest is flattened
        let mut fields = BTreeMap::new();
        event.record(&mut FieldsVisitor(&mut fields));
        let message = fields.remove(MESSAGE_FIELD).map(|message| match message {
            serde_json::Value::String(text) => text,
            other => other.to_string(),
        });

        // the nearest enclosing span that recorded the field provides the id
        let current = ctx.lookup_current();
        let correlation_id = current.as_ref().and_then(|span| {
            span.scope().find_map(|ancestor| {
                ancestor
                    .extensions()
                    .get::<CorrelationId>()
                    .map(|correlation| correlation.value.clone())
            })
        });
        let (trace_id, span_id) = active_trace_ids().unzip();

        let line = JsonLine {
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            level: metadata.level().as_str(),
            service_name: self.service_name.as_ref(),
            target: metadata.target(),
            message,
            span: current.as_ref().map(|span| span.name()),
            trace_id,
            span_id,
            correlation_id,
            fields,
        };

        // stream into the formatter's sink, so serde adds no second intermediate
        // String (fmt_layer buffers the line already); that buffered write cannot
        // fail today, which makes the sink's io::Error branch defensive
        serde_json::to_writer(JsonSink(&mut writer), &line).map_err(|_| fmt::Error)?;
        writeln!(writer)
    }
}

/// Trace and span ids of the active OpenTelemetry span context, both in the
/// fixed-width lowercase hex of the W3C trace context; `None` when the active
/// context carries no valid span.
///
/// The ids live in the OpenTelemetry context the tracing bridge attaches while a
/// span is entered, so the subscriber itself needs to store no ids.
fn active_trace_ids() -> Option<(String, String)> {
    use opentelemetry::trace::TraceContextExt as _;

    let context = opentelemetry::Context::current();
    let span_ref = context.span();
    let span_context = span_ref.span_context();
    if !span_context.is_valid() {
        return None;
    }
    Some((
        span_context.trace_id().to_string(),
        span_context.span_id().to_string(),
    ))
}

/// Collects an event's fields, keeping numbers and booleans typed and rendering
/// everything else as a string.
struct FieldsVisitor<'a>(&'a mut BTreeMap<String, serde_json::Value>);

impl FieldsVisitor<'_> {
    /// Inserts one event field, namespacing a name that would shadow a reserved
    /// key. `message` is exempt: [`ProductionJsonFormat`] lifts it out into the
    /// reserved `message` slot instead of flattening it.
    fn insert(&mut self, field: &Field, value: serde_json::Value) {
        let name = field.name();
        let key = if name != MESSAGE_FIELD && RESERVED_KEYS.contains(&name) {
            format!("field.{name}")
        } else {
            name.to_owned()
        };
        self.0.insert(key, value);
    }
}

impl Visit for FieldsVisitor<'_> {
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        // JSON has no NaN or infinity, so those fall back to their text form
        let number = match serde_json::Number::from_f64(value) {
            Some(number) => serde_json::Value::Number(number),
            None => serde_json::Value::String(value.to_string()),
        };
        self.insert(field, number);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.into());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.insert(field, value.to_string().into());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}").into());
    }
}

/// `io::Write` bridge onto the formatter's `fmt::Write` sink, so `serde_json`
/// writes each line directly instead of through a second intermediate `String`
/// (the fmt layer already buffers the line in one of its own).
struct JsonSink<'a, 'b>(&'a mut Writer<'b>);

impl io::Write for JsonSink<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text =
            std::str::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.0
            .write_str(text)
            .map_err(|_| io::Error::other("log writer rejected the line"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fmt layer per `--log-format`; boxed because Pretty, Json, and ProductionJson are distinct types
/// (applied to a bare `Registry`, see `crate::init`).
pub fn fmt_layer(
    args: &CommonArgs,
    service_name: &str,
) -> Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync> {
    match args.log_format {
        LogFormat::Pretty => Box::new(tracing_subscriber::fmt::layer().pretty()),
        LogFormat::Json => Box::new(tracing_subscriber::fmt::layer().json()),
        LogFormat::ProductionJson => Box::new(
            tracing_subscriber::fmt::layer().event_format(ProductionJsonFormat::new(service_name)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    /// Appends every emitted byte to a shared buffer.
    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        /// The captured output, parsed as one JSON object per line.
        fn lines(&self) -> Vec<serde_json::Value> {
            let buffer = self.0.lock().expect("capture buffer is never poisoned");
            let text = std::str::from_utf8(&buffer).expect("log output is UTF-8");
            text.lines()
                .map(|line| serde_json::from_str(line).expect("each line is one JSON object"))
                .collect()
        }

        /// The captured output verbatim, one JSON object per line.
        fn raw(&self) -> String {
            let buffer = self.0.lock().expect("capture buffer is never poisoned");
            std::str::from_utf8(&buffer)
                .expect("log output is UTF-8")
                .to_owned()
        }
    }

    /// One writer handed out by [`CaptureWriter`] per emission.
    struct CaptureGuard<'a>(&'a Arc<Mutex<Vec<u8>>>);

    impl io::Write for CaptureGuard<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut buffer = self.0.lock().expect("capture buffer is never poisoned");
            buffer.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureGuard<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureGuard(&self.0)
        }
    }

    /// Runs `emit` under a scoped `production-json` subscriber writing into
    /// `writer`; the subscriber is thread-local, never the global one.
    fn emit_production_json(writer: &CaptureWriter, emit: impl FnOnce()) {
        let subscriber = tracing_subscriber::registry()
            .with(CorrelationLayer::default())
            .with(
                tracing_subscriber::fmt::layer()
                    .event_format(ProductionJsonFormat::new("test-service"))
                    .with_ansi(false)
                    .with_writer(writer.clone()),
            );
        let dispatch = tracing::Dispatch::new(subscriber);
        tracing::dispatcher::with_default(&dispatch, emit);
    }

    /// The lines one scoped `production-json` run captured, parsed.
    fn production_json_lines(emit: impl FnOnce()) -> Vec<serde_json::Value> {
        let writer = CaptureWriter::default();
        emit_production_json(&writer, emit);
        writer.lines()
    }

    /// The lines one scoped `production-json` run captured, verbatim.
    fn production_json_raw(emit: impl FnOnce()) -> String {
        let writer = CaptureWriter::default();
        emit_production_json(&writer, emit);
        writer.raw()
    }

    #[test]
    fn production_json_line_carries_service_level_message_and_fields() {
        let lines = production_json_lines(|| {
            let span = tracing::info_span!("http.request", request_id = "req-42");
            let _entered = span.enter();
            tracing::info!(bind = "0.0.0.0:8080", "serving the API");
        });

        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert_eq!(line["service.name"], "test-service");
        assert_eq!(line["level"], "INFO");
        assert_eq!(line["message"], "serving the API");
        assert_eq!(line["bind"], "0.0.0.0:8080");
        assert_eq!(line["span"], "http.request");
        assert_eq!(line["correlation_id"], "req-42");
        assert!(line.get("trace_id").is_none());
        assert!(line.get("span_id").is_none());
    }

    #[test]
    fn production_json_inherits_the_correlation_id_from_an_enclosing_span() {
        let lines = production_json_lines(|| {
            let outer = tracing::info_span!("http.request", request_id = "req-42");
            let _outer = outer.enter();
            let inner = tracing::info_span!("storage.put", bucket = "artifacts");
            let _inner = inner.enter();
            tracing::info!("nested event");
        });

        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["span"], "storage.put");
        assert_eq!(lines[0]["correlation_id"], "req-42");
    }

    #[test]
    fn production_json_child_span_request_id_wins_over_its_parent() {
        let lines = production_json_lines(|| {
            let outer = tracing::info_span!("http.request", request_id = "req-parent");
            let _outer = outer.enter();
            let inner = tracing::info_span!("worker.job", request_id = "req-child");
            let _inner = inner.enter();
            tracing::info!("nested event with its own id");
        });

        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["correlation_id"], "req-child");
    }

    #[test]
    fn production_json_reads_a_display_recorded_correlation_id() {
        let lines = production_json_lines(|| {
            let request_id = String::from("req-display");
            let span = tracing::info_span!("http.request", request_id = %request_id);
            let _entered = span.enter();
            tracing::info!("display-recorded request id");
        });

        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["correlation_id"], "req-display");
    }

    #[test]
    fn production_json_omits_an_empty_correlation_id() {
        let empty_id = production_json_lines(|| {
            let span = tracing::info_span!("http.request", request_id = "");
            let _entered = span.enter();
            tracing::info!("empty request id");
        });

        assert_eq!(empty_id.len(), 1);
        assert!(
            empty_id[0].get("correlation_id").is_none(),
            "an empty request_id counts as absent: {}",
            empty_id[0]
        );

        let inherited = production_json_lines(|| {
            let outer = tracing::info_span!("http.request", request_id = "req-42");
            let _outer = outer.enter();
            let inner = tracing::info_span!("worker.job", request_id = "");
            let _inner = inner.enter();
            tracing::info!("empty request id on the child");
        });

        assert_eq!(inherited.len(), 1);
        assert_eq!(
            inherited[0]["correlation_id"], "req-42",
            "an empty id on the child must not shadow the enclosing one"
        );
    }

    #[test]
    fn production_json_namespaces_event_fields_named_like_reserved_keys() {
        let lines = production_json_lines(|| {
            let span = tracing::info_span!("worker.job");
            let _entered = span.enter();
            tracing::info!(
                level = "injected",
                target = "injected",
                timestamp = "injected",
                span = "injected",
                service.name = "injected",
                trace_id = "injected",
                span_id = "injected",
                correlation_id = "injected",
                "the real message"
            );
        });

        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert_eq!(line["level"], "INFO");
        assert_eq!(line["target"], module_path!());
        assert_eq!(line["span"], "worker.job");
        assert_eq!(line["service.name"], "test-service");
        assert_eq!(line["message"], "the real message");
        assert!(
            chrono::DateTime::parse_from_rfc3339(
                line["timestamp"].as_str().expect("a timestamp string")
            )
            .is_ok(),
            "timestamp keeps its own value: {}",
            line["timestamp"]
        );
        assert!(line.get("trace_id").is_none());
        assert!(line.get("span_id").is_none());

        for name in [
            "level",
            "target",
            "timestamp",
            "span",
            "service.name",
            "trace_id",
            "span_id",
            "correlation_id",
        ] {
            assert_eq!(
                line.get(format!("field.{name}"))
                    .and_then(|value| value.as_str()),
                Some("injected"),
                "the injected `{name}` field is namespaced as field.{name}"
            );
        }
    }

    #[test]
    fn production_json_omits_an_absent_message() {
        let lines = production_json_lines(|| tracing::info!(only = 1));

        assert_eq!(lines.len(), 1);
        assert!(lines[0].get("message").is_none());
        assert_eq!(lines[0]["only"], 1);
    }

    #[test]
    fn production_json_key_order_keeps_the_human_fields_first() {
        let raw = production_json_raw(|| tracing::info!("order matters"));

        assert!(raw.starts_with("{\"timestamp\":"), "raw line: {raw}");
        let level = raw.find("\"level\"").expect("a level key");
        let service_name = raw.find("\"service.name\"").expect("a service.name key");
        let target = raw.find("\"target\"").expect("a target key");
        let message = raw.find("\"message\"").expect("a message key");
        assert!(
            level < service_name && service_name < target && target < message,
            "raw line: {raw}"
        );
    }

    #[test]
    fn production_json_carries_trace_ids_from_the_active_otel_context() {
        use opentelemetry::trace::{
            SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState,
        };

        let span_context = SpanContext::new(
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").expect("valid trace id"),
            SpanId::from_hex("00f067aa0ba902b7").expect("valid span id"),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        let context = opentelemetry::Context::current().with_remote_span_context(span_context);

        let guard = context.attach();
        let attached = production_json_lines(|| tracing::info!("with a remote span"));
        drop(guard);

        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0]["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(attached[0]["span_id"], "00f067aa0ba902b7");

        let detached = production_json_lines(|| tracing::info!("without a remote span"));
        assert_eq!(detached.len(), 1);
        assert!(detached[0].get("trace_id").is_none());
        assert!(detached[0].get("span_id").is_none());
    }

    #[test]
    fn timestamp_is_rfc3339_utc_millis() {
        let lines = production_json_lines(|| tracing::info!("tick"));

        assert_eq!(lines.len(), 1);
        let timestamp = lines[0]["timestamp"]
            .as_str()
            .expect("timestamp is a JSON string");
        assert!(
            timestamp.ends_with('Z'),
            "UTC designator expected in {timestamp}"
        );

        let parsed = chrono::DateTime::parse_from_rfc3339(timestamp).expect("RFC 3339 timestamp");
        assert_eq!(parsed.offset().local_minus_utc(), 0);
        assert_eq!(
            parsed.timestamp_subsec_nanos() % 1_000_000,
            0,
            "millisecond precision expected in {timestamp}"
        );
    }
}
