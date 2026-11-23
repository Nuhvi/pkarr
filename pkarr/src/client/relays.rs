use std::collections::HashMap;
use std::fmt::Debug;
#[cfg(not(wasm_browser))]
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_buffered::FuturesUnorderedBounded;
#[cfg(not(wasm_browser))]
use futures_lite::Stream;
use futures_lite::StreamExt;
use ntimestamp::Timestamp;
use reqwest::Method;
use url::Url;

use reqwest::{
    header::{self, HeaderValue},
    Client, StatusCode,
};

use super::{BuildError, ConcurrencyError, PublishError, QueryError};
use crate::{PublicKey, SignedPacket};

#[derive(Clone)]
pub(crate) struct RelaysClient {
    relays: Box<[Url]>,
    http_client: Client,
    timeout: Duration,
    pub(crate) inflight_publish: InflightPublishRequests,
}

impl Debug for RelaysClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug_struct = f.debug_struct("RelaysClient");

        debug_struct.field(
            "relays",
            &self
                .relays
                .as_ref()
                .iter()
                .map(|url| url.as_str())
                .collect::<Vec<_>>(),
        );

        debug_struct.finish()
    }
}

impl RelaysClient {
    pub(crate) fn new(relays: Box<[Url]>, timeout: Duration) -> Result<Self, BuildError> {
        let inflight_publish = InflightPublishRequests::new(relays.len());
        let http_client = Client::builder().build()?;

        Ok(Self {
            relays,
            http_client,

            timeout,
            inflight_publish,
        })
    }

    pub(crate) async fn publish(
        &self,
        signed_packet: &SignedPacket,
        cas: Option<Timestamp>,
    ) -> Result<(), PublishError> {
        let public_key = signed_packet.public_key();

        self.inflight_publish
            .start_request(&public_key, signed_packet, cas)?;

        let mut futures = futures_buffered::FuturesUnorderedBounded::new(self.relays.len());

        let body = signed_packet.to_relay_payload();
        let cas = cas.map(|timestamp| timestamp.as_u64().to_string());

        for relay in &self.relays {
            let http_client = self.http_client.clone();
            let timeout = self.timeout;

            let cas = cas.clone();
            let body = body.clone();

            let public_key = public_key.clone();
            let relay = relay.clone();

            let mut inflight = self.inflight_publish.clone();

            futures.push(async move {
                let result = publish_to_relay(http_client, relay, &public_key, body, cas, timeout)
                    .await
                    .map_err(map_reqwest_error);

                inflight.add_result(&public_key, result)
            });
        }

        let result = futures
            .filter_map(|result| match result {
                Ok(true) => Some(Ok(())),
                Ok(false) => None,
                Err(err) => Some(Err(err)),
            })
            .next()
            .await;

        match result {
            Some(result) => result,
            None => unreachable!("every in-flight publish request returns a result"),
        }
    }

    #[cfg(not(wasm_browser))]
    /// Cancel an inflight publish request.
    pub(crate) fn cancel_publish(&self, public_key: &PublicKey) {
        self.inflight_publish.cancel_request(public_key);
    }

    #[cfg(not(wasm_browser))]
    pub(crate) fn resolve(
        &self,
        public_key: &PublicKey,
        more_recent_than: Option<Timestamp>,
    ) -> Pin<Box<dyn Stream<Item = SignedPacket> + Send>> {
        Box::pin(
            self.resolve_futures(public_key, more_recent_than)
                .filter_map(|opt| opt),
        )
    }

    pub(crate) fn resolve_futures(
        &self,
        public_key: &PublicKey,
        more_recent_than: Option<Timestamp>,
    ) -> FuturesUnorderedBounded<impl futures_lite::Future<Output = Option<SignedPacket>>> {
        let mut futures = FuturesUnorderedBounded::new(self.relays.len());

        let if_modified_since = more_recent_than.map(|t| t.format_http_date());

        self.relays.iter().for_each(|relay| {
            let http_client = self.http_client.clone();
            let relay = relay.clone();
            let public_key = public_key.clone();
            let if_modified_since = if_modified_since.clone();
            let timeout = self.timeout;

            futures.push(resolve_from_relay(
                http_client,
                relay,
                public_key,
                if_modified_since,
                timeout,
            ));
        });

        futures
    }
}

#[derive(Debug)]
struct InflightPublishRequest {
    signed_packet: SignedPacket,
    success_count: usize,
    errors: HashMap<PublishError, usize>,
}

#[derive(Clone, Debug)]
pub(crate) struct InflightPublishRequests {
    relays_count: usize,
    requests: Arc<Mutex<HashMap<PublicKey, InflightPublishRequest>>>,
}

// The Google Rust style guide forbids access to the data of a poisoned lock.
// This code panics instead. A poisoned lock shows that another thread panicked.
#[allow(clippy::expect_used)]
impl InflightPublishRequests {
    fn new(relays_count: usize) -> Self {
        Self {
            relays_count,
            requests: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn start_request(
        &self,
        public_key: &PublicKey,
        signed_packet: &SignedPacket,
        cas: Option<Timestamp>,
    ) -> Result<(), PublishError> {
        let mut requests = self
            .requests
            .lock()
            .expect("InflightPublishRequests lock is poisoned");

        if let Some(inflight_request) = requests.get_mut(public_key) {
            if signed_packet.signature() == inflight_request.signed_packet.signature() {
                // No-op, the inflight query is sufficient.
            } else if !signed_packet.more_recent_than(&inflight_request.signed_packet) {
                return Err(ConcurrencyError::NotMostRecent.into());
            } else if let Some(cas) = cas {
                if cas != inflight_request.signed_packet.timestamp() {
                    return Err(ConcurrencyError::CasFailed.into());
                }
            } else {
                return Err(ConcurrencyError::ConflictRisk.into());
            };
        } else {
            requests.insert(
                public_key.clone(),
                InflightPublishRequest {
                    signed_packet: signed_packet.clone(),
                    success_count: 0,
                    errors: Default::default(),
                },
            );
        };

        Ok(())
    }

    #[cfg(not(wasm_browser))]
    pub(crate) fn cancel_request(&self, public_key: &PublicKey) {
        let mut inflight = self
            .requests
            .lock()
            .expect("InflightPublishRequests lock is poisoned");

        inflight.remove(public_key);
    }

    pub(crate) fn add_result(
        &mut self,
        public_key: &PublicKey,
        result: Result<(), PublishError>,
    ) -> Result<bool, PublishError> {
        match result {
            Ok(_) => self.add_success(public_key),
            Err(error) => self.add_error(public_key, error),
        }
    }

    /// Returns true if request is done.
    fn add_success(&self, public_key: &PublicKey) -> Result<bool, PublishError> {
        let mut inflight = self
            .requests
            .lock()
            .expect("InflightPublishRequests lock is poisoned");

        if let Some(request) = inflight.get_mut(public_key) {
            let majority = self.relays_count / 2 + self.relays_count % 2;

            request.success_count += 1;

            if self.done(request) || request.success_count >= majority {
                inflight.remove(public_key);

                Ok(true)
            } else {
                Ok(false)
            }
        } else {
            Ok(true)
        }
    }

    /// Returns true if request is done.
    fn add_error(
        &mut self,
        public_key: &PublicKey,
        error: PublishError,
    ) -> Result<bool, PublishError> {
        let mut inflight = self
            .requests
            .lock()
            .expect("InflightPublishRequests lock is poisoned");

        if let Some(request) = inflight.get_mut(public_key) {
            let majority = self.relays_count / 2 + self.relays_count % 2;

            // Add error, and return early error if necessary.
            {
                let count = request.errors.get(&error).unwrap_or(&0) + 1;

                if count >= majority
                    && matches!(
                        error,
                        PublishError::Concurrency(ConcurrencyError::NotMostRecent)
                    ) | matches!(
                        error,
                        PublishError::Concurrency(ConcurrencyError::CasFailed)
                    )
                {
                    inflight.remove(public_key);

                    return Err(error);
                }

                request.errors.insert(error, count);
            }

            if self.done(request) {
                let Some(request) = inflight.remove(public_key) else {
                    return Ok(false);
                };

                if request.success_count >= majority {
                    Ok(true)
                } else {
                    match request.errors.into_iter().max_by_key(|&(_, count)| count) {
                        Some((error, _)) => Err(error),
                        None => Ok(false),
                    }
                }
            } else {
                Ok(false)
            }
        } else {
            Ok(true)
        }
    }

    fn done(&self, request: &InflightPublishRequest) -> bool {
        let total_errors: usize = request.errors.values().sum();
        (total_errors + request.success_count) >= self.relays_count
    }
}

pub(crate) async fn publish_to_relay(
    http_client: reqwest::Client,
    relay: Url,
    public_key: &PublicKey,
    body: Bytes,
    cas: Option<String>,
    timeout: Duration,
) -> Result<(), reqwest::Error> {
    let url = format_url(&relay, public_key);

    let mut request = http_client.put(url.clone());

    request = request
        // Publish combines the http latency with the PUT query to the dht
        // on the relay side, so we should be as generous as possible
        .timeout(timeout * 3);

    if let Some(cas) = cas {
        request = request.header(header::IF_MATCH, cas);
    }

    let response = request.body(body).send().await.inspect_err(|error| {
        cross_debug!("PUT {:?}", error);
    })?;

    let status = response.status();

    if let Err(error) = response.error_for_status_ref() {
        let text = response.text().await.unwrap_or("".to_string());

        cross_debug!("Got error response for PUT {url} {status} {text}");

        return Err(error);
    };

    if status.is_success() {
        cross_debug!("Successfully published to {url}");
    } else {
        cross_debug!("Got neither 2xx nor >=400 status code {status} for PUT {url}",);
    }

    Ok(())
}

fn map_reqwest_error(error: reqwest::Error) -> PublishError {
    if error.is_timeout() {
        PublishError::Query(QueryError::Timeout)
    } else if let Some(status) = error.status() {
        match status {
            StatusCode::BAD_REQUEST => {
                // This should be very unlikely unless relays are misbehaving, still worth
                // returning to the user to know that relays are misbehaving, and not just a
                // network issue.
                PublishError::Query(QueryError::BadRequest)
            }
            StatusCode::CONFLICT => PublishError::Concurrency(ConcurrencyError::NotMostRecent),
            StatusCode::PRECONDITION_FAILED => {
                PublishError::Concurrency(ConcurrencyError::CasFailed)
            }
            StatusCode::PRECONDITION_REQUIRED => {
                PublishError::Concurrency(ConcurrencyError::ConflictRisk)
            }
            _ => PublishError::UnexpectedResponses,
        }
    } else {
        PublishError::UnexpectedResponses
    }
}

pub(crate) fn format_url(relay: &Url, public_key: &PublicKey) -> Url {
    let mut url = relay.clone();
    let path = format!("{}/{}", url.path().trim_end_matches('/'), public_key);

    url.set_path(&path);

    url
}

pub(crate) async fn resolve_from_relay(
    http_client: reqwest::Client,
    relay: Url,
    public_key: PublicKey,
    if_modified_since: Option<String>,
    timeout: Duration,
) -> Option<SignedPacket> {
    let url = format_url(&relay, &public_key);

    let mut request = reqwest::Request::new(Method::GET, url.clone());

    *request.timeout_mut() = Some(timeout);

    if let Some(ref httpdate) = if_modified_since {
        if let Ok(httpdate) = HeaderValue::from_str(httpdate) {
            request
                .headers_mut()
                .insert(header::IF_MODIFIED_SINCE, httpdate);
        }
    }

    let response = loop {
        let Some(request_to_send) = request.try_clone() else {
            cross_debug!("Could not clone the relay request");

            return None;
        };

        let response = match http_client.execute(request_to_send).await {
            Ok(response) => response,
            Err(error) => {
                cross_debug!("GET {:?}", error);

                return None;
            }
        };

        let status = response.status();

        if response.error_for_status_ref().is_err() {
            let text = response.text().await.unwrap_or("".to_string());

            cross_debug!("Got error response for GET {url} {status} {text}");

            return None;
        };

        if should_retry_with_cache_disabled(
            &mut request,
            &if_modified_since,
            &status,
            response.content_length(),
        ) {
            continue;
        } else {
            break response;
        }
    };

    if response.content_length().unwrap_or_default() > SignedPacket::MAX_BYTES {
        cross_debug!("Response too large for GET {url}");

        return None;
    }

    let payload = match response.bytes().await {
        Ok(payload) => payload,
        Err(error) => {
            cross_debug!("Failed to read relay response from GET {url} {error}");

            return None;
        }
    };

    match SignedPacket::from_relay_payload(&public_key, &payload) {
        Ok(signed_packet) => Some(signed_packet),
        Err(error) => {
            cross_debug!("Invalid signed_packet {url}:{error}");

            None
        }
    }
}

fn should_retry_with_cache_disabled(
    request: &mut reqwest::Request,
    if_modified_since: &Option<String>,
    status: &StatusCode,
    content_length: Option<u64>,
) -> bool {
    // We got a 304 not modified, even though we don't have any packet in cache.
    let unexpected_not_modified =
        (*status == StatusCode::NOT_MODIFIED) && if_modified_since.is_none();

    // We got a success response, but the packet is empty.
    let broken_cache = status.is_success() && (content_length.unwrap_or_default() == 0);

    let needs_retry_with_cache_disabled = unexpected_not_modified || broken_cache;

    let havent_retried_with_cache_disabled_already =
        request.headers().get(header::CACHE_CONTROL).is_none();

    if needs_retry_with_cache_disabled && havent_retried_with_cache_disabled_already {
        request.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-store, must-revalidate"),
        );

        return true;
    }

    false
}
