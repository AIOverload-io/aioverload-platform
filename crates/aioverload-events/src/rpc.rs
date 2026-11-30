//! Request-reply over NATS, for the few synchronous service-to-service calls.
//!
//! The platform prefers events for cross-service state changes; request-reply exists
//! for the calls that genuinely need an answer now (authorizations, lookups, probes).
//!
//! Both sides go through the bus:
//!
//! - [`EventBus::serve`] runs the responder side: it subscribes to a subject, runs the
//!   handler for each request and publishes the response on the request's reply
//!   inbox.
//! - [`EventBus::request`] / [`EventBus::request_with_options`] run the caller side
//!   with a timeout and a bounded number of retries: a responder that is not up yet
//!   (the usual cause of `no responders`) is retried, which is exactly what happens
//!   during a rolling restart.
//!
//! # Wire protocol
//!
//! Requests and responses travel as JSON. Responses are always tagged:
//! `{"Ok": <value>}` on success, `{"Err": "<message>"}` on failure, so a caller can
//! always tell an application error apart from a transport failure:
//!
//! | Outcome                              | Caller sees                                   |
//! |--------------------------------------|-----------------------------------------------|
//! | handler returned `Ok`                | `Ok(value)`                                   |
//! | handler returned `Err`               | `Err` carrying the handler's message          |
//! | malformed request payload           | `Err` carrying a parse message (per request)  |
//! | no responder / timeout after retries| `Err` carrying the transport error            |
//! | reply could not be sent (responder)  | caller times out; responder logs and keeps serving |
//!
//! # Timeout and retry resolution
//!
//! The timeout is the bus-level [`crate::bus::BusOptions::request_timeout`] (default
//! 5s), set once per connection and shared with JetStream control calls; retries and
//! the delay between them are per call in [`RpcOptions`].
//!
//! Only transport-level failures are retried (no responders, timeouts, connection
//! losses); an error returned by the handler is a valid response and is not retried.
//! On the responder side, a reply that cannot be sent or serialized is logged
//! (`warn!`) and skipped — [`EventBus::serve`] only stops if the subscription itself
//! fails, never because one response failed.

use std::future::Future;
use std::time::Duration;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use futures::StreamExt;
use futures_timer::Delay;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::SharedResult;
use crate::bus::EventBus;
use crate::subject::Subject;

/// Retry behavior for a request-reply call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcOptions {
    /// Number of retries after a failed attempt (0 = a single attempt).
    pub retries: u32,
    /// Delay between attempts, applied after every failed attempt.
    pub retry_delay: Duration,
}

impl Default for RpcOptions {
    fn default() -> Self {
        RpcOptions {
            retries: 2,
            retry_delay: Duration::from_millis(200),
        }
    }
}

/// The tagged response wire format; see the [module documentation](self).
#[derive(Debug, Serialize, Deserialize)]
enum RpcWire<T> {
    /// The handler succeeded; carries the response value.
    Ok(T),
    /// The handler failed; carries its error message.
    Err(String),
}

impl EventBus {
    /// Sends a request and waits for the response, with default retry behavior.
    ///
    /// # Errors
    ///
    /// Returns an error after the retries run out, or when the responder reports a
    /// failure or the response does not parse. See the [module documentation](self)
    /// for the exact mapping.
    pub async fn request<Req: Serialize, Res: DeserializeOwned>(
        &self,
        subject: &Subject,
        request: &Req,
    ) -> SharedResult<Res> {
        self.request_with_options(subject, request, &RpcOptions::default())
            .await
    }

    /// Like [`EventBus::request`], with explicit retry options.
    ///
    /// # Errors
    ///
    /// Same as [`EventBus::request`].
    pub async fn request_with_options<Req: Serialize, Res: DeserializeOwned>(
        &self,
        subject: &Subject,
        request: &Req,
        options: &RpcOptions,
    ) -> SharedResult<Res> {
        let span = tracing::debug_span!("events.request", subject = %subject);
        async {
            let payload = serde_json::to_vec(request)
                .map_err(|e| format!("failed to serialize request for `{subject}`: {e}"))?;
            let mut attempts_left = options.retries.saturating_add(1);
            loop {
                attempts_left = attempts_left.saturating_sub(1);
                match self
                    .client
                    .request(subject.to_string(), payload.clone().into())
                    .await
                {
                    Ok(reply) => return Self::parse_response(subject, &reply.payload),
                    Err(error) => {
                        if attempts_left == 0 {
                            return Err(format!(
                                "request on `{subject}` failed after {} retries: {error}",
                                options.retries
                            )
                            .into());
                        }
                        tracing::debug!(
                            subject = %subject,
                            error = %error,
                            attempts_left,
                            "request failed, retrying"
                        );
                        Delay::new(options.retry_delay).await;
                    }
                }
            }
        }
        .instrument(span)
        .await
    }

    /// Parses a tagged response into the caller's type.
    fn parse_response<Res: DeserializeOwned>(
        subject: &Subject,
        payload: &[u8],
    ) -> SharedResult<Res> {
        let reply: RpcWire<serde_json::Value> = serde_json::from_slice(payload)
            .map_err(|e| format!("malformed response on `{subject}`: {e}"))?;
        match reply {
            RpcWire::Ok(value) => Ok(serde_json::from_value(value).map_err(|e| {
                format!("response on `{subject}` does not match the expected type: {e}")
            })?),
            RpcWire::Err(message) => {
                Err(format!("request on `{subject}` failed: {message}").into())
            }
        }
    }

    /// Runs the responder side on a subject, one request at a time, in order.
    ///
    /// This future runs until the subscription ends; run it inside a spawned task:
    ///
    /// ```no_run
    /// # use aioverload_events::{bus::EventBus, subject::{Subject, Version}};
    /// # async fn demo(bus: EventBus) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    /// let subject = Subject::new("sandbox", Version::V0, "env.describe")?;
    /// let responder = bus.clone();
    /// let task = tokio::spawn(async move {
    ///     responder
    ///         .serve(&subject, |request: String| async move { Ok(format!("echo: {request}")) })
    ///         .await
    /// });
    /// # let _ = task; Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error when the subscription cannot be established — the only way
    /// `serve` stops. Individual request failures are answered to the caller, and a
    /// reply that cannot be sent or serialized is logged (`warn!`) and skipped while
    /// the loop keeps serving.
    pub async fn serve<Req: DeserializeOwned, Res: Serialize, F, Fut>(
        &self,
        subject: &Subject,
        handler: F,
    ) -> SharedResult<()>
    where
        F: Fn(Req) -> Fut,
        Fut: Future<Output = SharedResult<Res>>,
    {
        let span = tracing::info_span!("events.serve", subject = %subject);
        async move {
            tracing::debug!("serving requests");
            let mut subscriber = self
                .client
                .subscribe(subject.to_string())
                .await
                .map_err(|e| format!("failed to subscribe for requests on `{subject}`: {e}"))?;
            while let Some(message) = subscriber.next().await {
                let Some(reply) = message.reply.clone() else {
                    tracing::warn!(
                        subject = %message.subject,
                        "dropping request without a reply subject"
                    );
                    continue;
                };
                let wire = match serde_json::from_slice::<Req>(&message.payload) {
                    Ok(request) => match handler(request).await {
                        Ok(response) => serde_json::to_value(&response)
                            .map(RpcWire::Ok)
                            .unwrap_or_else(|e| {
                                RpcWire::Err(format!("failed to serialize the response: {e}"))
                            }),
                        Err(error) => RpcWire::Err(error.to_string()),
                    },
                    Err(error) => RpcWire::Err(format!("malformed request payload: {error}")),
                };
                let payload = match serde_json::to_vec(&wire) {
                    Ok(payload) => payload,
                    Err(error) => {
                        tracing::warn!(
                            subject = %subject,
                            error = %error,
                            "failed to serialize the response; continuing to serve"
                        );
                        continue;
                    }
                };
                if let Err(error) = self.client.publish(reply, payload.into()).await {
                    tracing::warn!(
                        subject = %subject,
                        error = %error,
                        "failed to send the response; continuing to serve"
                    );
                }
            }
            Ok(())
        }
        .instrument(span)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_travel_tagged() {
        let ok = serde_json::to_string(&RpcWire::Ok(42)).unwrap();
        assert_eq!(ok, r#"{"Ok":42}"#);
        let err = serde_json::to_string(&RpcWire::<i32>::Err("denied".into())).unwrap();
        assert_eq!(err, r#"{"Err":"denied"}"#);
    }

    #[test]
    fn default_options_retry_twice_quickly() {
        let options = RpcOptions::default();
        assert_eq!(options.retries, 2);
        assert_eq!(options.retry_delay, Duration::from_millis(200));
    }
}
