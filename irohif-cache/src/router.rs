//! The HTTP surface Nix talks to.
//!
//! Nix sends three kinds of request to a substituter: `/nix-cache-info` once, a
//! narinfo per path it wants, and a NAR for each narinfo it accepts. The router
//! answers the first itself and forwards the other two, so the shape of the
//! upstream caches never leaks into the URLs Nix has to remember.
//!
//! Three decisions are load-bearing:
//!
//! - A narinfo is asked of every live upstream at once and the first `200`
//!   wins. Sequentially, a single slow peer would add its latency to every
//!   build step.
//! - A peer that misses an answer is left out of the lookups until it answers
//!   again. A machine that loses its network does not say so, and the mesh needs
//!   half a minute to notice; without this, every lookup would wait for it.
//! - Whatever no peer has, or no peer could deliver, is a `404`, never a `5xx`,
//!   for a narinfo and a NAR alike. Nix treats `404` as "not here" and moves on
//!   to the next substituter or builds the path. It retries an error, and then
//!   fails the build when no other cache has the path. That is the whole point
//!   of the router: the mesh coming and going is invisible to Nix.
//! - A narinfo's `URL:` line is rewritten to `/peer/<name>/<url>` and the NAR is
//!   proxied, because a NAR exists only in the store of the peer that announced
//!   it. The proxy streams the upstream body instead of buffering it: NARs are
//!   the large part of a cache and buffering one per request would turn a small
//!   router into a memory multiplier. The price is that a peer that vanishes
//!   *during* a NAR cannot become a `404` any more: the download breaks off, and
//!   Nix needs its `fallback` setting to build the path instead.

use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use futures::StreamExt as _;
use futures::stream::{self, FuturesUnordered};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout};

use crate::config::Config;

/// One reachable binary cache.
#[derive(Debug, Clone)]
pub struct Upstream {
    /// The peer name. It names the peer in `/peer/<name>/...` URLs, so it has
    /// to be stable for as long as Nix may hold a rewritten narinfo.
    pub name: String,
    /// The cache server's base URL, e.g. `http://[2d4::1]:5000`.
    pub base: Uri,
}

/// Where the live upstreams come from.
///
/// Consulted per request, so a peer that drops off the mesh stops being asked
/// without a restart. A source may cache its own answer briefly when fetching it
/// is expensive: [`crate::daemon::DaemonPeers`] asks the irohif daemon, and
/// keeps the answer for a couple of seconds. [`StaticPeers`] is the fixed list.
pub trait PeerSource: Send + Sync + 'static {
    fn live_peers(&self) -> impl Future<Output = Vec<Upstream>> + Send;
}

/// A fixed peer list.
#[derive(Debug, Clone, Default)]
pub struct StaticPeers(pub Vec<Upstream>);

impl PeerSource for StaticPeers {
    async fn live_peers(&self) -> Vec<Upstream> {
        self.0.clone()
    }
}

/// Errors a response body can carry: the upstream stream, or a mapped error.
type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Every response, buffered or streamed, in one type so handlers can return
/// either without a generic body parameter.
type ResBody = BoxBody<Bytes, BoxError>;

/// A narinfo is a handful of lines. A peer that streams more than this is
/// either broken or hostile; buffering it would be a memory leak per request.
const MAX_NARINFO: usize = 1024 * 1024;

/// What Nix says about a NAR request that the peer has to know. Without
/// `Accept-Encoding` the peer sends the NAR uncompressed, more than twice the
/// bytes over the mesh; `Range` is how Nix resumes a download.
static NAR_REQUEST_HEADERS: [HeaderName; 2] = [header::ACCEPT_ENCODING, header::RANGE];

/// What the peer says about a NAR that Nix has to know to read the bytes: they
/// pass through as they are, so their encoding and range have to come along.
static NAR_RESPONSE_HEADERS: [HeaderName; 5] = [
    header::CONTENT_TYPE,
    header::CONTENT_LENGTH,
    header::CONTENT_ENCODING,
    header::ACCEPT_RANGES,
    header::CONTENT_RANGE,
];

/// The client the router asks the peers with.
type PeerClient = Client<HttpConnector, Full<Bytes>>;

/// The always-up substituter in front of the mesh.
pub struct Router<S: PeerSource> {
    config: Config,
    source: S,
    client: PeerClient,
    timeout: Duration,
    /// The longest silence of a peer that a NAR download survives.
    stall: Duration,
    /// The names of the peers that missed an answer and are left out of the
    /// lookups for now, see [`Router::leave_out`].
    silent: Arc<Mutex<HashSet<String>>>,
}

impl<S: PeerSource> Router<S> {
    /// Build a router. The client's connect timeout is the narinfo budget: a
    /// peer that is not accepting connections within it is as useful as one
    /// that answers too late.
    pub fn new(config: Config, source: S) -> Self {
        let timeout = config.narinfo_timeout();
        let stall = config.nar_stall_timeout();
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(timeout));
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self {
            config,
            source,
            client,
            timeout,
            stall,
            silent: Arc::default(),
        }
    }

    /// Serve until the listener fails.
    ///
    /// Each connection gets its own task: a slow NAR download must not hold up
    /// the narinfo lookups Nix is blocking on.
    pub async fn serve(self, listener: TcpListener) -> anyhow::Result<()> {
        let router = Arc::new(self);
        loop {
            let (stream, peer) = listener.accept().await.context("accepting a connection")?;
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let router = Arc::clone(&router);
                    async move { router.handle(request).await }
                });
                if let Err(err) = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                {
                    tracing::debug!(%peer, error = %err, "connection ended");
                }
            });
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Result<Response<ResBody>, Infallible> {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().map(str::to_owned);

        let response = if method != Method::GET && method != Method::HEAD {
            tracing::debug!(%method, %path, "method not allowed");
            plain(StatusCode::METHOD_NOT_ALLOWED, Bytes::new())
        } else if path == "/nix-cache-info" {
            self.cache_info(&method)
        } else if let Some(hash) = narinfo_hash(&path) {
            self.narinfo(&method, hash).await
        } else if let Some(rest) = path.strip_prefix("/peer/") {
            self.proxy_request(&method, rest, query.as_deref(), request.headers())
                .await
        } else {
            tracing::debug!(%path, "not found");
            plain(StatusCode::NOT_FOUND, Bytes::new())
        };
        Ok(response)
    }

    /// `/nix-cache-info` is answered locally and never forwarded: it is what Nix
    /// probes to decide the substituter is healthy, so the answer cannot depend
    /// on a peer being up.
    fn cache_info(&self, method: &Method) -> Response<ResBody> {
        let text = format!(
            "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: {}\n",
            self.config.priority
        );
        let body = if *method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(text)
        };
        let mut response = plain(StatusCode::OK, body);
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/x-nix-cache-info"),
        );
        response
    }

    async fn narinfo(&self, method: &Method, hash: &str) -> Response<ResBody> {
        let mut peers = self.live_peers().await;
        {
            let silent = self.silent.lock().unwrap();
            peers.retain(|peer| !silent.contains(&peer.name));
        }
        if peers.is_empty() {
            tracing::debug!(hash, "narinfo miss: no live peers to ask");
            return plain(StatusCode::NOT_FOUND, Bytes::new());
        }

        // Racing the lookups means one dead peer costs nothing beyond its own
        // budget: the first `200` returns, the rest are dropped.
        let mut lookups = FuturesUnordered::new();
        for upstream in &peers {
            lookups.push(self.lookup(upstream, hash));
        }
        while let Some(found) = lookups.next().await {
            let Some((peer, body)) = found else {
                continue;
            };
            tracing::debug!(hash, peer = %peer, "narinfo hit");
            let text = rewrite_narinfo(&body, &peer);
            let body = if *method == Method::HEAD {
                Bytes::new()
            } else {
                Bytes::from(text)
            };
            let mut response = plain(StatusCode::OK, body);
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/x-nix-narinfo"),
            );
            return response;
        }
        tracing::debug!(
            hash,
            asked = peers.len(),
            "narinfo miss: no peer returned it"
        );
        plain(StatusCode::NOT_FOUND, Bytes::new())
    }

    /// Ask one peer for one narinfo, giving up after the configured budget. Any
    /// failure — timeout, refused connection, `404` — is a miss for this lookup.
    /// A timeout also keeps the next lookups from waiting for the same peer.
    async fn lookup(&self, upstream: &Upstream, hash: &str) -> Option<(String, String)> {
        match in_time(self.timeout, fetch_narinfo(&self.client, upstream, hash)).await {
            Some(Ok(body)) => Some((upstream.name.clone(), body)),
            Some(Err(err)) => {
                tracing::debug!(peer = %upstream.name, error = %err, "narinfo lookup failed");
                None
            }
            None => {
                tracing::debug!(peer = %upstream.name, "narinfo lookup timed out");
                self.leave_out(upstream, hash);
                None
            }
        }
    }

    /// Leave a peer that did not answer the lookup of `hash` out of the next ones
    /// until it answers, for [`Config::silent_peer_pause`] at most.
    ///
    /// The pause must not outlast the silence. What the router answers without
    /// the peer is a miss, Nix remembers it, and builds what the peer has. So
    /// the router repeats the lookup in the background, and a network that drops
    /// out for a moment costs that moment, not the whole pause. It has to be the
    /// same question: a cache that is stuck on its store still answers easier
    /// ones, such as `nix-cache-info`.
    fn leave_out(&self, peer: &Upstream, hash: &str) {
        let pause = self.config.silent_peer_pause();
        if pause.is_zero() {
            return;
        }
        if !self.silent.lock().unwrap().insert(peer.name.clone()) {
            // A lookup at the same time was faster, and is asking already.
            return;
        }
        tracing::info!(peer = %peer.name, "the peer does not answer, leaving it out for up to {pause:?}");

        let (silent, client) = (Arc::clone(&self.silent), self.client.clone());
        let (peer, hash, budget) = (peer.clone(), hash.to_owned(), self.timeout);
        tokio::spawn(async move {
            // Every attempt that fails takes the whole budget, so this loop
            // needs no sleep of its own.
            let answer = async {
                while in_time(budget, fetch_narinfo(&client, &peer, &hash))
                    .await
                    .is_none()
                {}
            };
            let answered = timeout(pause, answer).await.is_ok();
            silent.lock().unwrap().remove(&peer.name);
            if answered {
                tracing::info!(peer = %peer.name, "the peer answers again");
            }
        });
    }

    /// Serve `/peer/<name>/<rest>`: look the peer up, then stream its response
    /// back. The name is resolved against the *current* live peers, so a peer
    /// that left the mesh stops serving its NARs even if Nix still has the URL.
    ///
    /// A peer that cannot deliver what it announced is a `404` too: to Nix the
    /// path is gone from this cache, which costs a warning and no retries.
    async fn proxy_request(
        &self,
        method: &Method,
        rest: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Response<ResBody> {
        let Some((name, path)) = rest.split_once('/') else {
            tracing::debug!("peer request without a path");
            return plain(StatusCode::NOT_FOUND, Bytes::new());
        };
        if name.is_empty() || path.is_empty() || has_dot_segment(path) {
            tracing::debug!(path = %rest, "refusing a peer path");
            return plain(StatusCode::NOT_FOUND, Bytes::new());
        }

        let peers = self.live_peers().await;
        let Some(upstream) = peers.iter().find(|upstream| upstream.name == name) else {
            tracing::debug!(peer = %name, "peer request for an unknown peer");
            return plain(StatusCode::NOT_FOUND, Bytes::new());
        };

        let target = match query {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        };
        let uri = match join_uri(&upstream.base, &target) {
            Ok(uri) => uri,
            Err(err) => {
                tracing::warn!(peer = %name, error = %err, "bad upstream url");
                return plain(StatusCode::NOT_FOUND, Bytes::new());
            }
        };
        let mut request = match Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Full::new(Bytes::new()))
        {
            Ok(request) => request,
            Err(err) => {
                tracing::warn!(peer = %name, error = %err, "bad upstream request");
                return plain(StatusCode::NOT_FOUND, Bytes::new());
            }
        };
        copy_headers(&NAR_REQUEST_HEADERS, headers, request.headers_mut());

        let response = match timeout(self.stall, self.client.request(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => {
                tracing::warn!(peer = %name, error = %err, "the peer cannot be reached for a NAR");
                return plain(StatusCode::NOT_FOUND, Bytes::new());
            }
            Err(_) => {
                tracing::warn!(peer = %name, waited = ?self.stall, "the peer does not answer a NAR request");
                return plain(StatusCode::NOT_FOUND, Bytes::new());
            }
        };
        if response.status().is_server_error() {
            tracing::warn!(peer = %name, status = %response.status(), "the peer failed to serve a NAR");
            return plain(StatusCode::NOT_FOUND, Bytes::new());
        }
        stream_upstream(method, response, name, self.stall)
    }

    /// The live peers, narrowed to the configured names. The filter applies to
    /// both the fan-out and the `/peer/<name>/` path, so a filtered peer is
    /// unreachable even by URL.
    async fn live_peers(&self) -> Vec<Upstream> {
        let live = self.source.live_peers().await;
        if self.config.peers.is_empty() {
            return live;
        }
        live.into_iter()
            .filter(|upstream| self.config.peers.contains(&upstream.name))
            .collect()
    }
}

/// Run one exchange with a peer. `None` means that the peer was silent for the
/// whole `budget`. An error that comes sooner, such as a refused connection, is
/// an answer: it costs no time, so there is no reason to stop asking.
async fn in_time<T>(budget: Duration, exchange: impl Future<Output = T>) -> Option<T> {
    let started = Instant::now();
    let outcome = timeout(budget, exchange).await.ok()?;
    // The connector gives up on a connection after the same time, and its error
    // can win the race against the timeout above.
    (started.elapsed() < budget).then_some(outcome)
}

async fn fetch_narinfo(
    client: &PeerClient,
    upstream: &Upstream,
    hash: &str,
) -> anyhow::Result<String> {
    let uri = join_uri(&upstream.base, &format!("{hash}.narinfo"))?;
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Full::new(Bytes::new()))
        .context("building a narinfo request")?;
    let response = client
        .request(request)
        .await
        .context("requesting a narinfo")?;
    if response.status() != StatusCode::OK {
        anyhow::bail!("upstream answered {}", response.status());
    }
    let body = read_narinfo(response.into_body()).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Pass the response of `peer` through, streaming the body. A `HEAD` gets the
/// same status and headers with no body.
fn stream_upstream(
    method: &Method,
    upstream: Response<Incoming>,
    peer: &str,
    stall: Duration,
) -> Response<ResBody> {
    let (parts, body) = upstream.into_parts();
    let body = if *method == Method::HEAD {
        full(Bytes::new())
    } else {
        relay(body, peer.to_owned(), stall)
    };
    let mut response = Response::new(body);
    *response.status_mut() = parts.status;
    copy_headers(
        &NAR_RESPONSE_HEADERS,
        &parts.headers,
        response.headers_mut(),
    );
    response
}

/// Stream a body from `peer`, and end it with an error when the peer breaks off
/// or sends nothing for `stall`.
///
/// The error is what tells Nix that the NAR is incomplete: the server closes the
/// connection before the promised length, or without the last chunk. The clock
/// starts anew with every frame, and runs only while the client wants more, so
/// neither a large NAR nor a client that reads slowly counts as silence.
fn relay(body: Incoming, peer: String, stall: Duration) -> ResBody {
    let frames = stream::try_unfold((body, peer), move |(mut body, peer)| async move {
        let err: BoxError = match timeout(stall, body.frame()).await {
            Ok(None) => return Ok(None),
            Ok(Some(Ok(frame))) => return Ok(Some((frame, (body, peer)))),
            Ok(Some(Err(err))) => err.into(),
            Err(_) => format!("no data for {stall:?}").into(),
        };
        tracing::warn!(%peer, error = %err, "a NAR download broke off");
        Err(err)
    });
    BodyExt::boxed(StreamBody::new(frames))
}

/// Copy the headers in `names` from one message to another.
fn copy_headers(names: &[HeaderName], from: &HeaderMap, to: &mut HeaderMap) {
    for name in names {
        for value in from.get_all(name) {
            to.append(name, value.clone());
        }
    }
}

/// Read a narinfo body, refusing one larger than [`MAX_NARINFO`].
async fn read_narinfo(body: Incoming) -> anyhow::Result<Vec<u8>> {
    let mut body = body;
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.context("reading a narinfo body")?;
        let Some(data) = frame.data_ref() else {
            continue;
        };
        if out.len() + data.len() > MAX_NARINFO {
            anyhow::bail!("narinfo larger than {MAX_NARINFO} bytes");
        }
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// Point a narinfo's `URL:` line at this router.
///
/// A relative URL is what caches write, and it is relative to the cache that
/// served the narinfo, so it has to be rewritten to name that peer; an absolute
/// URL already resolves somewhere and is left alone. Every other line is copied
/// verbatim: signatures cover the store path, not the URL, but Nix compares
/// narinfos field by field when it queries several substituters.
fn rewrite_narinfo(text: &str, peer: &str) -> String {
    let mut out = String::with_capacity(text.len() + peer.len() + 16);
    for line in text.split_inclusive('\n') {
        let (content, ending) = match line.strip_suffix('\n') {
            Some(rest) => match rest.strip_suffix('\r') {
                Some(rest) => (rest, "\r\n"),
                None => (rest, "\n"),
            },
            None => (line, ""),
        };
        let Some(url) = content.strip_prefix("URL:") else {
            out.push_str(line);
            continue;
        };
        let url = url.trim();
        out.push_str("URL: ");
        if url.is_empty() || url.contains("://") {
            out.push_str(url);
        } else {
            out.push_str("peer/");
            out.push_str(peer);
            out.push('/');
            out.push_str(url.trim_start_matches('/'));
        }
        out.push_str(ending);
    }
    out
}

/// The narinfo hash for a path like `/<32 chars of Nix base32>.narinfo`.
fn narinfo_hash(path: &str) -> Option<&str> {
    let hash = path.strip_prefix('/')?.strip_suffix(".narinfo")?;
    if hash.len() == 32 && hash.bytes().all(is_nix_base32) {
        Some(hash)
    } else {
        None
    }
}

/// Nix's base32 alphabet, `0123456789abcdfghijklmnpqrsvwxyz`. It is not RFC 4648
/// base32, and `e`, `o`, `t` and `u` are left out so they cannot be read as
/// digits. A hash using any other byte cannot be a store path.
fn is_nix_base32(byte: u8) -> bool {
    matches!(byte,
        b'0'..=b'9'
        | b'a'..=b'd'
        | b'f'..=b'n'
        | b'p'..=b's'
        | b'v'..=b'z'
    )
}

/// Whether any segment of a proxied path is `.` or `..`. The path is forwarded
/// to a peer's store, so a traversal must not get that far.
fn has_dot_segment(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment == "." || segment == "..")
}

/// Join a base URL and a path into an absolute URI.
fn join_uri(base: &Uri, path: &str) -> anyhow::Result<Uri> {
    let base = base.to_string();
    let joined = format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    );
    joined
        .parse()
        .with_context(|| format!("building an upstream url from {joined}"))
}

/// A response with a buffered body.
fn plain(status: StatusCode, body: Bytes) -> Response<ResBody> {
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    response
}

fn full(bytes: Bytes) -> ResBody {
    Full::new(bytes)
        .map_err(|never: Infallible| -> BoxError { match never {} })
        .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn narinfo_hashes_are_validated() {
        assert_eq!(
            narinfo_hash(&format!("/{HASH}.narinfo")),
            Some(HASH),
            "a 32 character Nix base32 hash is a narinfo path"
        );
        assert!(
            narinfo_hash(&format!("/{HASH}n.narinfo")).is_none(),
            "33 characters is not a hash"
        );
        assert!(
            narinfo_hash(&format!("/{}.narinfo", &HASH[1..])).is_none(),
            "31 characters is not a hash"
        );
        assert!(
            narinfo_hash("/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.narinfo").is_none(),
            "uppercase is not Nix base32"
        );
        assert!(
            narinfo_hash("/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae.narinfo").is_none(),
            "`e` is not in the alphabet"
        );
        assert!(
            narinfo_hash("/1g8j1x9m5k3h7q2w4r6y1a3b5c7d1g8j.narinfo").is_some(),
            "a real store hash uses the whole alphabet"
        );
        assert!(narinfo_hash("/log/xyz.narinfo").is_none(), "wrong shape");
        assert!(
            narinfo_hash(&format!("{HASH}.narinfo")).is_none(),
            "no slash"
        );
    }

    #[test]
    fn a_relative_url_is_rewritten_to_the_peer() {
        let body =
            format!("StorePath: /nix/store/{HASH}-xyz\nURL: nar/xyz.nar.xz\nCompression: xz\n");
        let rewritten = rewrite_narinfo(&body, "b");
        assert_eq!(
            rewritten,
            format!(
                "StorePath: /nix/store/{HASH}-xyz\nURL: peer/b/nar/xyz.nar.xz\nCompression: xz\n"
            ),
            "only the URL line changes"
        );
    }

    #[test]
    fn a_leading_slash_is_dropped_from_the_url() {
        let body = "URL: /nar/xyz.nar.xz\n";
        assert_eq!(rewrite_narinfo(body, "b"), "URL: peer/b/nar/xyz.nar.xz\n");
    }

    #[test]
    fn an_absolute_url_is_left_alone() {
        let body = "URL: https://cache.nixos.org/nar/xyz.nar.xz\n";
        assert_eq!(rewrite_narinfo(body, "b"), body);
    }

    #[test]
    fn a_body_without_a_url_line_is_unchanged() {
        let body = "StorePath: /nix/store/xyz\nNarHash: sha256:abc\n";
        assert_eq!(rewrite_narinfo(body, "b"), body);
    }

    #[test]
    fn traversal_segments_are_recognised() {
        assert!(has_dot_segment("../etc/passwd"));
        assert!(has_dot_segment("nar/../x"));
        assert!(has_dot_segment("./x"));
        assert!(!has_dot_segment("nar/xyz.nar.xz"));
        assert!(!has_dot_segment("nar/..x"));
    }

    #[test]
    fn urls_join_without_doubling_slashes() {
        let base: Uri = "http://[2d4::1]:5000".parse().unwrap();
        assert_eq!(
            join_uri(&base, "/nar/x.nar.xz").unwrap(),
            "http://[2d4::1]:5000/nar/x.nar.xz"
        );
        let base: Uri = "http://[2d4::1]:5000/".parse().unwrap();
        assert_eq!(
            join_uri(&base, "nar/x.nar.xz").unwrap(),
            "http://[2d4::1]:5000/nar/x.nar.xz"
        );
    }
}
