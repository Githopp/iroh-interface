//! End-to-end tests for the router: mock upstreams as plain hyper servers, the
//! router on a loopback port, and a real hyper client asking it what Nix would.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use irohif_cache::config::Config;
use irohif_cache::router::{Router, StaticPeers, Upstream};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NARINFO_PATH: &str = "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo";
const OTHER_NARINFO_PATH: &str = "/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo";
const NARINFO_TYPE: &str = "text/x-nix-narinfo";
const NAR_PATH: &str = "/nar/xyz.nar.xz";

fn narinfo() -> String {
    format!(
        "StorePath: /nix/store/{HASH}-xyz\n\
         URL: nar/xyz.nar.xz\n\
         Compression: xz\n\
         FileHash: sha256:0000\n\
         FileSize: 4096\n\
         NarHash: sha256:1111\n\
         NarSize: 8192\n\
         References: {HASH}-xyz\n\
         Sig: irohif-cache-1:abcdef\n"
    )
}

fn rewritten(peer: &str) -> String {
    narinfo().replace(
        "URL: nar/xyz.nar.xz\n",
        &format!("URL: peer/{peer}/nar/xyz.nar.xz\n"),
    )
}

/// One canned upstream response.
#[derive(Debug, Clone)]
struct Route {
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
}

impl Route {
    fn ok(content_type: &'static str, body: impl Into<Bytes>) -> Self {
        Self {
            status: StatusCode::OK,
            content_type,
            body: body.into(),
        }
    }
}

impl Default for Route {
    fn default() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            content_type: "text/plain",
            body: Bytes::from_static(b"not found\n"),
        }
    }
}

/// A fake peer cache: a hyper server answering a fixed path map, optionally
/// after a delay, so a hung peer can be simulated.
struct Mock {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    async fn start(routes: Vec<(&str, Route)>, delay: Option<Duration>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a mock upstream");
        let addr = listener.local_addr().expect("mock upstream address");
        let routes: HashMap<String, Route> = routes
            .into_iter()
            .map(|(path, route)| (path.to_owned(), route))
            .collect();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let routes = routes.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let routes = routes.clone();
                        async move {
                            if let Some(delay) = delay {
                                tokio::time::sleep(delay).await;
                            }
                            // Keyed on path and query, so a proxied query is
                            // visible to the test that checks the forward.
                            let target = request
                                .uri()
                                .path_and_query()
                                .map_or("/", |target| target.as_str())
                                .to_owned();
                            let route = routes.get(&target).cloned().unwrap_or_default();
                            let response = Response::builder()
                                .status(route.status)
                                .header(header::CONTENT_TYPE, route.content_type)
                                .body(Full::new(route.body))
                                .expect("build a mock response");
                            Ok::<_, Infallible>(response)
                        }
                    });
                    // The router drops losers of a narinfo race, so a closed
                    // connection here is expected, not a test failure.
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self { addr, task }
    }

    fn upstream(&self, name: &str) -> Upstream {
        Upstream {
            name: name.to_owned(),
            base: format!("http://{}", self.addr).parse().expect("mock uri"),
        }
    }
}

/// An address that refuses every connection for as long as the socket is kept.
/// The socket is bound and never listens. A port that is bound and released
/// again would not do: a test running at the same time can get it for its mock.
fn refusing_port() -> (TcpSocket, SocketAddr) {
    let socket = TcpSocket::new_v4().expect("open a socket");
    socket
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("reserve a port");
    let addr = socket.local_addr().expect("the reserved address");
    (socket, addr)
}

/// What a [`RawPeer`] does with the connection once it has sent everything.
#[derive(Debug, Clone, Copy)]
enum Then {
    /// Close it, as a cache that crashes or restarts does.
    Close,
    /// Keep it open and send nothing more, as a machine that lost power or went
    /// to sleep does: the other side is never told.
    GoSilent,
}

/// A peer cache that writes raw bytes, for what a well-behaved server never
/// does: stop halfway through a body, or go silent. It also keeps the requests
/// it was sent, so a test can assert on what the router forwarded.
struct RawPeer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    /// While set, a narinfo lookup is taken and never answered. Other requests
    /// are, as by a cache that is stuck on its store.
    silent: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RawPeer {
    /// Answer every request with `parts`, waiting `pause` before each one.
    async fn start(parts: &[&str], pause: Duration, then: Then) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a raw peer");
        let addr = listener.local_addr().expect("raw peer address");
        let parts: Vec<String> = parts.iter().map(|part| (*part).to_owned()).collect();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let silent = Arc::new(AtomicBool::new(false));
        let mute = Arc::clone(&silent);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                let parts = parts.clone();
                let seen = Arc::clone(&seen);
                let mute = Arc::clone(&mute);
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => head.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_lowercase();
                    let lookup = head.contains(".narinfo ");
                    seen.lock().expect("the request log").push(head);
                    if lookup && mute.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
                    for part in parts {
                        tokio::time::sleep(pause).await;
                        if stream.write_all(part.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                    match then {
                        Then::Close => {}
                        Then::GoSilent => std::future::pending().await,
                    }
                });
            }
        });
        Self {
            addr,
            requests,
            silent,
            task,
        }
    }

    /// Answer with `body`, but no narinfo lookup until told so.
    async fn silent(body: &str) -> Self {
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let peer = Self::start(&[&answer], Duration::ZERO, Then::Close).await;
        peer.go_silent(true);
        peer
    }

    fn go_silent(&self, silent: bool) {
        self.silent.store(silent, Ordering::SeqCst);
    }

    /// How often the peer was asked for `path`.
    fn requests_for(&self, path: &str) -> usize {
        let requests = self.requests.lock().expect("the request log");
        requests
            .iter()
            .filter(|request| request.starts_with(&format!("get {path} ")))
            .count()
    }

    fn upstream(&self, name: &str) -> Upstream {
        Upstream {
            name: name.to_owned(),
            base: format!("http://{}", self.addr).parse().expect("peer uri"),
        }
    }

    /// The one request the peer was sent, in lowercase.
    fn request(&self) -> String {
        let requests = self.requests.lock().expect("the request log");
        assert_eq!(requests.len(), 1, "one request: {requests:?}");
        requests[0].clone()
    }
}

/// The router under test, on a loopback port.
struct Service {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Service {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(config: Config, peers: Vec<Upstream>) -> Service {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the router");
    let addr = listener.local_addr().expect("router address");
    let router = Router::new(config, StaticPeers(peers));
    let task = tokio::spawn(async move {
        let _ = router.serve(listener).await;
    });
    Service { addr, task }
}

fn client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

async fn ask(addr: SocketAddr, method: Method, path: &str) -> (StatusCode, HeaderMap, Bytes) {
    let uri = format!("http://{addr}{path}");
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(Bytes::new()))
        .expect("build a request");
    let response = client()
        .request(request)
        .await
        .expect("the router always answers");
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("read the body")
        .to_bytes();
    (status, headers, body)
}

async fn get(addr: SocketAddr, path: &str) -> (StatusCode, HeaderMap, Bytes) {
    ask(addr, Method::GET, path).await
}

/// Download [`NAR_PATH`] from the peer `b` through the router, sending
/// `headers`. The body is a `Result`: a download that breaks off is an answer
/// the tests below assert on.
async fn download(
    addr: SocketAddr,
    headers: &[(header::HeaderName, &str)],
) -> (StatusCode, HeaderMap, Result<Bytes, hyper::Error>) {
    let mut request = Request::builder().uri(format!("http://{addr}/peer/b{NAR_PATH}"));
    for (name, value) in headers {
        request = request.header(name, *value);
    }
    let request = request
        .body(Full::new(Bytes::new()))
        .expect("build a request");
    let exchange = async {
        let response = client()
            .request(request)
            .await
            .expect("the router always answers");
        let (parts, body) = response.into_parts();
        let body = body.collect().await.map(|body| body.to_bytes());
        (parts.status, parts.headers, body)
    };
    timeout(Duration::from_secs(10), exchange)
        .await
        .expect("the router ends every download, also one the peer abandoned")
}

fn content_type(headers: &HeaderMap) -> &str {
    headers
        .get(header::CONTENT_TYPE)
        .expect("a content type")
        .to_str()
        .expect("utf-8 content type")
}

#[tokio::test]
async fn cache_info_advertises_the_configured_priority() {
    let service = serve(
        Config {
            priority: 12,
            ..Config::default()
        },
        Vec::new(),
    )
    .await;

    let (status, headers, body) = get(service.addr, "/nix-cache-info").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type(&headers), "text/x-nix-cache-info");
    assert_eq!(
        body,
        Bytes::from_static(b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 12\n")
    );

    let (status, _, body) = ask(service.addr, Method::HEAD, "/nix-cache-info").await;
    assert_eq!(status, StatusCode::OK, "HEAD is answered too");
    assert!(body.is_empty(), "HEAD carries no body");
}

#[tokio::test]
async fn narinfo_comes_from_the_one_peer_that_has_it() {
    let missing = Mock::start(Vec::new(), None).await;
    let has_it = Mock::start(
        vec![(NARINFO_PATH, Route::ok(NARINFO_TYPE, narinfo()))],
        None,
    )
    .await;
    let service = serve(
        Config::default(),
        vec![missing.upstream("a"), has_it.upstream("b")],
    )
    .await;

    let (status, headers, body) = get(service.addr, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type(&headers), NARINFO_TYPE);
    assert_eq!(
        String::from_utf8(body.to_vec()).expect("utf-8 narinfo"),
        rewritten("b")
    );

    // The rewritten narinfo keeps every line Nix validates, and only moves the
    // URL to the peer that has the NAR.
    let text = String::from_utf8(body.to_vec()).expect("utf-8 narinfo");
    assert!(text.contains("URL: peer/b/nar/xyz.nar.xz\n"), "{text}");
    assert!(text.contains(&format!("StorePath: /nix/store/{HASH}-xyz\n")));
    assert!(text.contains("NarHash: sha256:1111\n"));
    assert!(text.contains(&format!("References: {HASH}-xyz\n")));
    assert!(text.contains("Sig: irohif-cache-1:abcdef\n"));
}

#[tokio::test]
async fn narinfo_no_peer_has_is_a_404() {
    let a = Mock::start(Vec::new(), None).await;
    let b = Mock::start(Vec::new(), None).await;
    let service = serve(Config::default(), vec![a.upstream("a"), b.upstream("b")]).await;

    let (status, _, body) = get(service.addr, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.is_empty());
}

#[tokio::test]
async fn narinfo_with_no_live_peers_is_a_404() {
    let service = serve(Config::default(), Vec::new()).await;

    let (status, _, _) = get(service.addr, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_refused_and_a_hung_peer_still_answer_404_in_time() {
    let (_reserved, refused) = refusing_port();
    let hung = Mock::start(
        vec![(NARINFO_PATH, Route::ok(NARINFO_TYPE, narinfo()))],
        Some(Duration::from_secs(5)),
    )
    .await;
    let budget = Duration::from_millis(300);
    let service = serve(
        Config {
            narinfo_timeout_ms: budget.as_millis() as u64,
            ..Config::default()
        },
        vec![
            Upstream {
                name: "refused".to_owned(),
                base: format!("http://{refused}").parse().expect("peer uri"),
            },
            hung.upstream("hung"),
        ],
    )
    .await;

    let started = Instant::now();
    let (status, _, _) = get(service.addr, NARINFO_PATH).await;
    let elapsed = started.elapsed();

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        elapsed < budget + Duration::from_secs(1),
        "answered in {elapsed:?}, budget {budget:?}"
    );
}

/// A router that waits `budget` for a narinfo and leaves a silent peer out for
/// `pause` at most.
async fn serve_with_pause(budget: Duration, pause: Duration, peer: &RawPeer) -> Service {
    serve(
        Config {
            narinfo_timeout_ms: budget.as_millis() as u64,
            silent_peer_pause_ms: pause.as_millis() as u64,
            ..Config::default()
        },
        vec![peer.upstream("b")],
    )
    .await
}

#[tokio::test]
async fn lookups_wait_only_once_for_a_silent_peer() {
    let peer = RawPeer::silent(&narinfo()).await;
    let budget = Duration::from_millis(500);
    let service = serve_with_pause(budget, Duration::from_secs(60), &peer).await;

    let started = Instant::now();
    let (status, _, _) = get(service.addr, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(started.elapsed() >= budget, "the first lookup waits");

    let started = Instant::now();
    for _ in 0..20 {
        let (status, _, _) = get(service.addr, OTHER_NARINFO_PATH).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let elapsed = started.elapsed();
    assert!(elapsed < 4 * budget, "the next 20 do not: {elapsed:?}");
    assert_eq!(peer.requests_for(OTHER_NARINFO_PATH), 0);
}

#[tokio::test]
async fn a_silent_peer_is_asked_again_as_soon_as_it_answers() {
    let peer = RawPeer::silent(&narinfo()).await;
    let pause = Duration::from_secs(60);
    let service = serve_with_pause(Duration::from_millis(200), pause, &peer).await;
    let (status, _, _) = get(service.addr, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    peer.go_silent(false);
    let back = async {
        while get(service.addr, NARINFO_PATH).await.0 != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(Duration::from_secs(10), back)
        .await
        .expect("the peer is back long before the pause is over");
}

#[tokio::test]
async fn a_silent_peer_is_asked_again_after_the_pause() {
    let peer = RawPeer::silent(&narinfo()).await;
    let pause = Duration::from_millis(300);
    let service = serve_with_pause(Duration::from_millis(100), pause, &peer).await;
    get(service.addr, NARINFO_PATH).await;

    // It never answers, so only the end of the pause can bring it back.
    let asked_again = async {
        while peer.requests_for(OTHER_NARINFO_PATH) == 0 {
            get(service.addr, OTHER_NARINFO_PATH).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(Duration::from_secs(10), asked_again)
        .await
        .expect("a peer is never left out for good");
}

#[tokio::test]
async fn a_pause_of_zero_asks_a_silent_peer_every_time() {
    let peer = RawPeer::silent(&narinfo()).await;
    let service = serve_with_pause(Duration::from_millis(100), Duration::ZERO, &peer).await;

    for _ in 0..3 {
        let (status, _, _) = get(service.addr, NARINFO_PATH).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(peer.requests_for(NARINFO_PATH), 3);
}

#[tokio::test]
async fn a_peer_that_answers_with_an_error_is_not_left_out() {
    let failure = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
    let peer = RawPeer::start(&[failure], Duration::ZERO, Then::Close).await;
    let service = serve_with_pause(Duration::from_secs(5), Duration::from_secs(60), &peer).await;

    for _ in 0..3 {
        let (status, _, _) = get(service.addr, NARINFO_PATH).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(peer.requests_for(NARINFO_PATH), 3);
}

#[tokio::test]
async fn head_of_a_narinfo_hit_has_headers_only() {
    let peer = Mock::start(
        vec![(NARINFO_PATH, Route::ok(NARINFO_TYPE, narinfo()))],
        None,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, headers, body) = ask(service.addr, Method::HEAD, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type(&headers), NARINFO_TYPE);
    assert!(body.is_empty(), "HEAD has no body");
}

#[tokio::test]
async fn a_nar_is_streamed_through_the_peer_path() {
    let nar: Bytes = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let peer = Mock::start(
        vec![(NAR_PATH, Route::ok("application/x-nix-nar", nar.clone()))],
        None,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, headers, body) = get(service.addr, &format!("/peer/b{NAR_PATH}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type(&headers), "application/x-nix-nar");
    assert_eq!(
        headers
            .get(header::CONTENT_LENGTH)
            .expect("a content length"),
        &format!("{}", nar.len()).as_str()
    );
    assert_eq!(body.len(), nar.len());
    assert_eq!(body, nar, "every byte arrives unchanged");
}

#[tokio::test]
async fn a_nar_query_is_forwarded_to_the_peer() {
    let peer = Mock::start(
        vec![(
            "/nar/xyz.nar.xz?token=1",
            Route::ok("application/x-nix-nar", Bytes::from_static(b"nar")),
        )],
        None,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, _, body) = get(service.addr, "/peer/b/nar/xyz.nar.xz?token=1").await;
    assert_eq!(status, StatusCode::OK, "the query reaches the peer");
    assert_eq!(body, Bytes::from_static(b"nar"));
}

#[tokio::test]
async fn the_peer_path_rejects_bad_input() {
    let peer = Mock::start(
        vec![
            (NARINFO_PATH, Route::ok(NARINFO_TYPE, narinfo())),
            (
                NAR_PATH,
                Route::ok("application/x-nix-nar", Bytes::from_static(b"nar")),
            ),
            (
                "/x",
                Route::ok("text/plain", Bytes::from_static(b"reached")),
            ),
            (
                "/nar/../x",
                Route::ok("text/plain", Bytes::from_static(b"reached")),
            ),
        ],
        None,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, _, _) = get(service.addr, "/peer/unknown/nar/x").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown peer");

    let (status, _, _) = get(service.addr, "/peer/b/../x").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "traversal");

    // Any HTTP hop in between may fold `nar/../` away, so the mock also serves
    // both paths the fold could produce: a `200` here would mean the traversal
    // was forwarded, a `404` that the router refused it.
    let (status, _, _) = get(service.addr, "/peer/b/nar/../x").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "traversal with a live peer");

    let (status, _, _) = ask(service.addr, Method::POST, "/nix-cache-info").await;
    assert_eq!(
        status,
        StatusCode::METHOD_NOT_ALLOWED,
        "only GET and HEAD are served"
    );

    let (status, _, _) = get(service.addr, "/log/xyz").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "logs are not proxied");

    let (status, _, _) = get(service.addr, "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "31 characters is not a hash");

    let (status, _, _) = get(service.addr, "/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.narinfo").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "uppercase is not a hash");
}

#[tokio::test]
async fn the_peers_filter_hides_a_peer_that_has_the_path() {
    let peer = Mock::start(
        vec![
            (NARINFO_PATH, Route::ok(NARINFO_TYPE, narinfo())),
            (
                NAR_PATH,
                Route::ok("application/x-nix-nar", Bytes::from_static(b"nar")),
            ),
        ],
        None,
    )
    .await;
    let service = serve(
        Config {
            peers: vec!["a".to_owned()],
            ..Config::default()
        },
        vec![peer.upstream("b")],
    )
    .await;

    let (status, _, _) = get(service.addr, NARINFO_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "filtered out of the fan-out");

    let (status, _, _) = get(service.addr, &format!("/peer/b{NAR_PATH}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "filtered out of the proxy");
}

#[tokio::test]
async fn a_nar_from_an_unreachable_peer_is_a_404() {
    let (_reserved, refused) = refusing_port();
    let service = serve(
        Config::default(),
        vec![Upstream {
            name: "b".to_owned(),
            base: format!("http://{refused}").parse().expect("peer uri"),
        }],
    )
    .await;

    let (status, _, _) = download(service.addr, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_nar_the_peer_fails_to_serve_is_a_404() {
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let peer = Mock::start(
            vec![(
                NAR_PATH,
                Route {
                    status,
                    ..Route::default()
                },
            )],
            None,
        )
        .await;
        let service = serve(Config::default(), vec![peer.upstream("b")]).await;

        let (answered, _, _) = download(service.addr, &[]).await;
        assert_eq!(answered, StatusCode::NOT_FOUND, "the peer said {status}");
    }
}

#[tokio::test]
async fn a_peer_that_never_answers_a_nar_request_is_a_404() {
    let peer = RawPeer::start(&[], Duration::ZERO, Then::GoSilent).await;
    let service = serve(
        Config {
            nar_stall_timeout_ms: 300,
            ..Config::default()
        },
        vec![peer.upstream("b")],
    )
    .await;

    let (status, _, _) = download(service.addr, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_peer_that_goes_silent_halfway_ends_the_download() {
    let peer = RawPeer::start(
        &["HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nonly the start"],
        Duration::ZERO,
        Then::GoSilent,
    )
    .await;
    let service = serve(
        Config {
            nar_stall_timeout_ms: 300,
            ..Config::default()
        },
        vec![peer.upstream("b")],
    )
    .await;

    let (status, _, body) = download(service.addr, &[]).await;
    assert_eq!(status, StatusCode::OK, "the headers were already sent");
    body.expect_err("the half that never came is an error, not a short NAR");
}

#[tokio::test]
async fn a_slow_peer_is_not_cut_off() {
    // Ten bytes, one every 100 ms: the whole download takes about three times
    // the limit, but no single gap comes near it.
    let peer = RawPeer::start(
        &[
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n",
            "0",
            "1",
            "2",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            "9",
        ],
        Duration::from_millis(100),
        Then::Close,
    )
    .await;
    let service = serve(
        Config {
            nar_stall_timeout_ms: 400,
            ..Config::default()
        },
        vec![peer.upstream("b")],
    )
    .await;

    let (status, _, body) = download(service.addr, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.expect("a complete NAR"), "0123456789");
}

#[tokio::test]
async fn a_client_that_reads_slowly_is_not_cut_off() {
    // More than the socket buffers on the way hold, so that the router has to
    // wait for the client, as it does while Nix unpacks to a slow disk.
    let nar: Bytes = vec![7u8; 32 * 1024 * 1024].into();
    let peer = Mock::start(
        vec![(NAR_PATH, Route::ok("application/x-nix-nar", nar.clone()))],
        None,
    )
    .await;
    let service = serve(
        Config {
            nar_stall_timeout_ms: 200,
            ..Config::default()
        },
        vec![peer.upstream("b")],
    )
    .await;

    let request = Request::builder()
        .uri(format!("http://{}/peer/b{NAR_PATH}", service.addr))
        .body(Full::new(Bytes::new()))
        .expect("build a request");
    let response = client()
        .request(request)
        .await
        .expect("the router always answers");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let body = response
        .into_body()
        .collect()
        .await
        .expect("the peer was never silent, the client was")
        .to_bytes();
    assert_eq!(body.len(), nar.len());
}

#[tokio::test]
async fn a_nar_cut_halfway_does_not_look_complete() {
    for (framing, answer) in [
        (
            "with a length",
            "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nonly the start",
        ),
        // What harmonia sends when it compresses: the length is not known in
        // advance, and only the missing last chunk says that the body is cut.
        (
            "in chunks",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nonly the start\r\n",
        ),
    ] {
        let peer = RawPeer::start(&[answer], Duration::ZERO, Then::Close).await;
        let service = serve(Config::default(), vec![peer.upstream("b")]).await;

        let (status, _, body) = download(service.addr, &[]).await;
        assert_eq!(status, StatusCode::OK, "{framing}");
        assert!(body.is_err(), "{framing}: {body:?}");
    }
}

#[tokio::test]
async fn a_nar_stays_compressed_on_its_way_through() {
    // The router never looks inside a NAR, so the body need not be real zstd.
    let peer = RawPeer::start(
        &[
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-nix-archive\r\n\
           Content-Encoding: zstd\r\nContent-Length: 10\r\n\r\ncompressed",
        ],
        Duration::ZERO,
        Then::Close,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, headers, body) = download(
        service.addr,
        &[(header::ACCEPT_ENCODING, "deflate, gzip, br, zstd")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_ENCODING)
            .expect("without it Nix would unpack compressed bytes as a NAR"),
        "zstd"
    );
    assert_eq!(body.expect("a complete NAR"), "compressed");
    let request = peer.request();
    assert!(
        request.contains("accept-encoding: deflate, gzip, br, zstd\r\n"),
        "the peer is told what Nix can unpack: {request}"
    );
}

#[tokio::test]
async fn a_peer_is_not_asked_to_compress_for_a_client_that_cannot_unpack() {
    let peer = RawPeer::start(
        &["HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain"],
        Duration::ZERO,
        Then::Close,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, headers, body) = download(service.addr, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::CONTENT_ENCODING).is_none());
    assert_eq!(body.expect("a complete NAR"), "plain");
    let request = peer.request();
    assert!(!request.contains("accept-encoding"), "{request}");
}

#[tokio::test]
async fn a_resumed_download_reaches_the_peer_as_a_range() {
    let peer = RawPeer::start(
        &["HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\n\
           Content-Range: bytes 5-9/10\r\nContent-Length: 5\r\n\r\n56789"],
        Duration::ZERO,
        Then::Close,
    )
    .await;
    let service = serve(Config::default(), vec![peer.upstream("b")]).await;

    let (status, headers, body) = download(service.addr, &[(header::RANGE, "bytes=5-")]).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers
            .get(header::CONTENT_RANGE)
            .expect("which part it is"),
        "bytes 5-9/10"
    );
    assert_eq!(
        headers
            .get(header::ACCEPT_RANGES)
            .expect("Nix resumes only when the cache says it can"),
        "bytes"
    );
    assert_eq!(body.expect("a complete part"), "56789");
    let request = peer.request();
    assert!(request.contains("range: bytes=5-\r\n"), "{request}");
}
