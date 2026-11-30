//! End-to-end telemetry test against a fake OTLP/HTTP collector.
//! Integration tests get their own process, so this binary may install the
//! global subscriber; per the one-subscriber rule it holds exactly one test.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use aioverload_shared::clap::Parser;
use aioverload_shared::{cli::CommonArgs, init, opentelemetry, tracing};

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    content_type: Option<String>,
    body: Vec<u8>,
}

/// Fake collector: accepts connections on 127.0.0.1:0, records each request
/// (line + headers + Content-Length body) and replies 200.
fn start_collector() -> (String, Arc<Mutex<Vec<Recorded>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let sink = Arc::clone(&sink);
            std::thread::spawn(move || {
                if let Some(request) = read_request(&mut stream) {
                    // record before replying, so a 200 implies the request is in
                    sink.lock().unwrap().push(request);
                }
                // Connection: close keeps it to one request per connection
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            });
        }
    });
    (format!("http://{addr}"), recorded)
}

fn read_request(stream: &mut TcpStream) -> Option<Recorded> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = headers.split("\r\n");
    let request_line = lines.next()?;
    let mut method = String::new();
    let mut path = String::new();
    if let Some((m, rest)) = request_line.split_once(' ') {
        method = m.to_string();
        path = rest
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
    }
    let mut content_type = None;
    let mut content_length = 0usize;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "content-type" => content_type = Some(value.trim().to_string()),
            "content-length" => content_length = value.trim().parse().unwrap_or(0),
            _ => {}
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end..].to_vec();
    Some(Recorded {
        method,
        path,
        content_type,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn telemetry_end_to_end_with_collector() {
    let (endpoint, recorded) = start_collector();

    let args = CommonArgs::try_parse_from(["e2e", "--otlp-endpoint", &endpoint]).unwrap();
    let mut guard = init("e2e", &args).expect("init with a live collector must succeed");

    // second init must fail while leaving the first setup intact
    let err = init("e2e", &args).unwrap_err();
    assert!(
        err.to_string().contains("global subscriber"),
        "second init should fail about the global subscriber: {err}"
    );

    // emitted AFTER the failed second init: B1 regression check, must still export
    let span = tracing::info_span!("post_second_init");
    span.in_scope(|| tracing::info!("still emitting"));
    drop(span);
    let counter = opentelemetry::global::meter("e2e")
        .u64_counter("post_second_init_counter")
        .build();
    counter.add(1, &[]);

    // shutdown flushes both signals and is the synchronization point; also idempotent
    guard.shutdown().expect("shutdown flushes cleanly");
    guard.shutdown().expect("shutdown is idempotent");

    let requests = recorded.lock().unwrap();
    let traces: Vec<&Recorded> = requests
        .iter()
        .filter(|r| r.method == "POST" && r.path == "/v1/traces")
        .collect();
    let metrics: Vec<&Recorded> = requests
        .iter()
        .filter(|r| r.method == "POST" && r.path == "/v1/metrics")
        .collect();
    assert!(
        !traces.is_empty(),
        "no POST /v1/traces received: {requests:?}"
    );
    assert!(
        !metrics.is_empty(),
        "no POST /v1/metrics received: {requests:?}"
    );
    for request in traces.iter().chain(metrics.iter()) {
        assert_eq!(
            request.content_type.as_deref(),
            Some("application/x-protobuf"),
            "wrong content type: {request:?}"
        );
    }
    assert!(
        traces
            .iter()
            .any(|r| find_subslice(&r.body, b"post_second_init").is_some()),
        "post-second-init span not exported, bodies: {:?}",
        traces.iter().map(|r| r.body.clone()).collect::<Vec<_>>()
    );
}
