// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The HTTP side towards the browser. Everything that reaches it is treated
//! as hostile until it has shown the right name, capability and origin.

use std::convert::Infallible;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use pqn_proto::Code;

use crate::grant::Grant;
use crate::lock;

pub const CAPABILITY: HeaderName = HeaderName::from_static("x-pqn-cap");

/// Limits every request of the page to its own site. Without it, a page from
/// the tunnel could reach other programs on this machine, because Chrome
/// counts it as local.
pub const POLICY: &str =
    "default-src 'self' 'unsafe-inline' data: blob:; form-action 'self'; base-uri 'none'; frame-ancestors 'self'; worker-src 'none'";

/// Everything below this path belongs to the bridge and never reaches a site.
const RESERVED: &str = "/.pqn/";
/// The one address that may be entered from outside, once per grant.
const ENTER: &str = "/.pqn/enter";
/// Answers everyone, under the plain address only. See `enter_page`.
const REACH: &str = "/.pqn/reach";
/// Where the entry page goes if the browser does not hold pages back.
const OPEN_BROWSER: &str = "/.pqn/open-browser";

/// Which places a page may connect to: its own address and nothing else. This
/// covers what the policy above cannot, such as WebRTC, connection hints and
/// scripts that send the tab elsewhere. The bridge checks every redirect
/// itself, so the browser may follow them.
const ALLOWLIST: &str = "(response-origin); redirects=allow; webrtc=block";

type Body = BoxBody<Bytes, hyper::Error>;

/// Open grants. Two tabs may show the same site, each with its own tunnel.
#[derive(Default)]
pub struct Table(Mutex<Vec<Arc<Grant>>>);

impl Table {
    pub fn insert(&self, g: Arc<Grant>) {
        lock(&self.0).push(g);
    }

    pub fn by_id(&self, id: u32) -> Option<Arc<Grant>> {
        lock(&self.0).iter().find(|g| g.id == id).cloned()
    }

    pub fn take(&self, pick: impl Fn(&Grant) -> bool) -> Vec<Arc<Grant>> {
        lock(&self.0).extract_if(.., |g| pick(g)).collect()
    }

    pub fn len(&self) -> usize {
        lock(&self.0).len()
    }

    fn find(&self, host: &str, capability: &str) -> Result<Arc<Grant>, Code> {
        let all = lock(&self.0);
        let mut here = all.iter().filter(|g| g.host == host).peekable();
        here.peek().ok_or(Code::UnknownHost)?;
        here.find(|g| g.matches(capability.as_bytes())).cloned().ok_or(Code::CapabilityInvalid)
    }
}

/// Accepts browser connections on one listener, for ever.
pub async fn run(listener: TcpListener, table: Arc<Table>) -> std::io::Result<()> {
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        let table = table.clone();
        tokio::spawn(async move {
            let service = service_fn(move |r| {
                let table = table.clone();
                async move { Ok::<_, Infallible>(handle(&table, port, r).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(120))
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

async fn handle(table: &Table, port: u16, request: Request<Incoming>) -> Response<Body> {
    if request.uri().path() == REACH
        && request.headers().get(header::HOST).is_some_and(|h| h.as_bytes() == format!("127.0.0.1:{port}").as_bytes())
    {
        let mut r = Response::new(Full::new(Bytes::new()).map_err(|e: Infallible| match e {}).boxed());
        *r.status_mut() = StatusCode::NO_CONTENT;
        // Without this, the browser would hide the answer, and the check would
        // pass although the connection was made.
        r.headers_mut().insert("cross-origin-resource-policy", HeaderValue::from_static("cross-origin"));
        return r;
    }
    let mut policy = HeaderValue::from_static(POLICY);
    let result = match check(table, &request) {
        Ok(grant) => match request.uri().path() {
            ENTER => {
                policy = enter_policy(port);
                Ok(enter_page(port))
            }
            OPEN_BROWSER => {
                grant.end().await;
                Err(Code::BrowserOpen)
            }
            p if p.starts_with(RESERVED) => Err(Code::Unsupported),
            _ => forward(&grant, request).await,
        },
        Err(code) => Err(code),
    };
    let mut response = result.unwrap_or_else(error_page);
    protect(response.headers_mut(), policy);
    response
}

/// The rules of docs/PROTOCOL.md, in order.
fn check(table: &Table, r: &Request<Incoming>) -> Result<Arc<Grant>, Code> {
    let one = |n: &HeaderName| {
        let mut all = r.headers().get_all(n).iter();
        match (all.next(), all.next()) {
            (Some(v), None) => v.to_str().ok(),
            _ => None,
        }
    };
    let host = one(&header::HOST).ok_or(Code::UnknownHost)?;
    let grant = table.find(host, one(&CAPABILITY).unwrap_or_default())?;
    let fetch = |n: &'static str| one(&HeaderName::from_static(n));
    if r.uri().path() == ENTER {
        let page = fetch("sec-fetch-mode") == Some("navigate") && fetch("sec-fetch-dest") == Some("document");
        if !page || r.method() != Method::GET || !grant.enter() {
            return Err(Code::CrossSite);
        }
    } else if !matches!(fetch("sec-fetch-site"), Some("same-origin" | "none")) {
        return Err(Code::CrossSite);
    }
    let method = [Method::GET, Method::HEAD, Method::POST].contains(r.method());
    if !method || r.version() != Version::HTTP_11 || r.headers().contains_key(header::UPGRADE) || r.headers().contains_key("service-worker")
    {
        return Err(Code::Unsupported);
    }
    // Only plain paths: no absolute addresses, no CONNECT targets.
    if r.uri().authority().is_some() || !r.uri().path().starts_with('/') {
        return Err(Code::Unsupported);
    }
    Ok(grant)
}

const HOP_BY_HOP: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

fn strip(h: &mut HeaderMap, more: &[HeaderName]) {
    for n in HOP_BY_HOP {
        h.remove(n);
    }
    for n in more {
        h.remove(n);
    }
}

async fn forward(grant: &Grant, request: Request<Incoming>) -> Result<Response<Body>, Code> {
    let (mut head, body) = request.into_parts();
    // The site must not learn the capability or the local address. Cookies are
    // not supported: Chrome shares them between all ports of a host name.
    strip(&mut head.headers, &[CAPABILITY, header::COOKIE, header::REFERER, header::ORIGIN]);
    let host = grant.origin.to_string();
    head.headers.insert(header::HOST, HeaderValue::from_str(&host).map_err(|_| Code::AddressInvalid)?);
    head.uri = head.uri.path_and_query().map_or("/", |p| p.as_str()).parse::<Uri>().map_err(|_| Code::AddressInvalid)?;
    let limit = Duration::from_secs(60);
    let response = tokio::time::timeout(limit, grant.send(Request::from_parts(head, body))).await.map_err(|_| Code::SiteUnavailable)??;
    let (mut head, body) = response.into_parts();
    if head.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(Code::Unsupported);
    }
    strip(
        &mut head.headers,
        &[
            header::SET_COOKIE,
            header::ALT_SVC,
            header::STRICT_TRANSPORT_SECURITY,
            HeaderName::from_static("service-worker-allowed"),
            header::REFRESH,
            header::LINK,
        ],
    );
    if let Some(to) = head.headers.get(header::LOCATION) {
        let to = to.to_str().ok().and_then(|t| redirect(t, &host, &grant.host)).ok_or(Code::RedirectBlocked)?;
        head.headers.insert(header::LOCATION, to);
    }
    Ok(Response::from_parts(head, body.boxed()))
}

/// Keeps redirects inside the tunnel. `None` for any other host.
fn redirect(to: &str, host: &str, loopback: &str) -> Option<HeaderValue> {
    let relative = !to.starts_with("//")
        && !to.starts_with("/\\")
        && !to.contains('\\')
        && !to.split(['/', '?', '#']).next().is_some_and(|s| s.contains(':'));
    if relative {
        return HeaderValue::from_str(to).ok();
    }
    let rest = ["pqn://", "https://", "http://"].iter().find_map(|p| to.strip_prefix(p))?;
    let tail = rest.strip_prefix(host)?;
    (tail.is_empty() || tail.starts_with(['/', '?', '#'])).then(|| HeaderValue::from_str(&format!("http://{loopback}{tail}")).ok())?
}

/// Added to every answer, including error pages. A second policy header can
/// only make the site's own policy stricter.
fn protect(h: &mut HeaderMap, policy: HeaderValue) {
    h.append(header::CONTENT_SECURITY_POLICY, policy);
    for (n, v) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("x-dns-prefetch-control", "off"),
        ("connection-allowlist", ALLOWLIST),
    ] {
        h.insert(HeaderName::from_static(n), HeaderValue::from_static(v));
    }
}

/// The page through which every visit starts. It has two jobs.
///
/// It tries to connect to another address, which `ALLOWLIST` forbids and its
/// own content policy permits. The bridge listens there, so if the attempt
/// succeeds, this browser does not hold pages back, and the visit ends here.
///
/// Then it moves on to the real page, whose address is in the fragment. Chrome
/// counts the extension's own navigation as cross-site and would repeat that
/// on every reload; from this page on, everything is same-origin.
fn enter_page(port: u16) -> Response<Body> {
    let page = format!(
        "<!doctype html><meta charset=utf-8><title>PostQNet</title><script>\
        const to=location.hash.slice(1),u=new URL(to.startsWith('/')?to:'/',location.origin);\
        fetch('http://127.0.0.1:{port}{REACH}',{{mode:'no-cors'}}).then(\
        ()=>location.replace('{OPEN_BROWSER}'),\
        ()=>location.replace(u.origin===location.origin?u.href:'/'))\
        </script>"
    );
    let mut r = Response::new(Full::new(Bytes::from(page)).map_err(|e: Infallible| match e {}).boxed());
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    r
}

fn enter_policy(port: u16) -> HeaderValue {
    let p = format!(
        "default-src 'none'; script-src 'unsafe-inline'; connect-src http://127.0.0.1:{port}; base-uri 'none'; frame-ancestors 'none'"
    );
    HeaderValue::from_str(&p).expect("plain ASCII")
}

fn error_page(code: Code) -> Response<Body> {
    let page = format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'><title>PostQNet: {name}</title>\
         <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1.5rem;color:#1b1f24;background:#fff}}\
         code{{color:#57606a}}@media(prefers-color-scheme:dark){{body{{color:#e6edf3;background:#0d1117}}code{{color:#8d96a0}}}}</style>\
         <h1>This page did not open</h1><p>{text}</p><p><code>PQN-E{number} {name}</code></p></html>",
        name = code.name(),
        number = code.number(),
        text = code.explain(),
    );
    let mut r = Response::new(Full::new(Bytes::from(page)).map_err(|e: Infallible| match e {}).boxed());
    *r.status_mut() = StatusCode::from_u16(code.http()).unwrap_or(StatusCode::BAD_GATEWAY);
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_stay_inside() {
        let r =
            |to: &str| redirect(to, "postqnet.pages.dev", "postqnet.pages.dev.abc.localhost:30000").map(|v| v.to_str().unwrap().to_owned());
        assert_eq!(r("/a?b#c").as_deref(), Some("/a?b#c"));
        assert_eq!(r("a/b").as_deref(), Some("a/b"));
        assert_eq!(r("?x=http://y").as_deref(), Some("?x=http://y"));
        for scheme in ["https", "http", "pqn"] {
            assert_eq!(r(&format!("{scheme}://postqnet.pages.dev/x")).as_deref(), Some("http://postqnet.pages.dev.abc.localhost:30000/x"));
        }
        for to in [
            "https://evil.example/",
            "//evil.example/",
            "/\\evil.example/",
            "https://postqnet.pages.dev.evil.example/",
            "https://postqnet.pages.dev@evil.example/",
            "javascript:alert(1)",
            "http://127.0.0.1/",
            "https://postqnet.pages.dev:8443/",
        ] {
            assert_eq!(r(to), None, "{to}");
        }
    }

    #[test]
    fn every_code_has_a_page() {
        for c in Code::ALL {
            let mut r = error_page(*c);
            protect(r.headers_mut(), HeaderValue::from_static(POLICY));
            assert_eq!(r.status().as_u16(), c.http());
            assert_eq!(r.headers()[header::CONTENT_SECURITY_POLICY], POLICY);
        }
    }
}
