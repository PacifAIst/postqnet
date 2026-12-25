// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! A small static file server for the demo site. GET and HEAD only.

use std::convert::Infallible;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::Upstream;

fn mime(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// The file for a request path, or `None` for anything unusual. Percent signs,
/// dot segments and hidden files are not supported, so there is nothing to
/// decode wrongly.
fn locate(root: &Path, path: &str) -> Option<PathBuf> {
    let mut p = root.to_path_buf();
    for part in path.split('/').filter(|s| !s.is_empty()) {
        if part.starts_with('.') || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return None;
        }
        p.push(part);
    }
    if p.is_dir() {
        p.push("index.html");
    }
    // Symbolic links must not lead out of the folder.
    let p = p.canonicalize().ok()?;
    (p.is_file() && p.starts_with(root)).then_some(p)
}

fn answer(root: &Path, r: &Request<Incoming>) -> Response<Full<Bytes>> {
    let plain = |s: StatusCode, t: &'static str| {
        let mut r = Response::new(Full::new(Bytes::from_static(t.as_bytes())));
        *r.status_mut() = s;
        r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        r
    };
    if r.method() != Method::GET && r.method() != Method::HEAD {
        let mut r = plain(StatusCode::METHOD_NOT_ALLOWED, "Only GET and HEAD are supported.\n");
        r.headers_mut().insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    match locate(root, r.uri().path()).and_then(|p| std::fs::read(&p).ok().map(|b| (b, mime(&p)))) {
        Some((body, kind)) => {
            // hyper leaves the body out for HEAD and keeps the length.
            let mut r = Response::new(Full::new(Bytes::from(body)));
            r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(kind));
            r
        }
        None => plain(StatusCode::NOT_FOUND, "There is no such page.\n"),
    }
}

async fn connection(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static, root: Arc<PathBuf>) {
    let service = service_fn(move |r| {
        let root = root.clone();
        async move { Ok::<_, Infallible>(answer(&root, &r)) }
    });
    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(io), service).await;
}

/// Serves `root` at the address where the edge expects its site.
pub async fn serve_site(root: &Path, at: &Upstream) -> io::Result<()> {
    let root = Arc::new(root.canonicalize()?);
    match at {
        Upstream::Tcp(a) => {
            let l = tokio::net::TcpListener::bind(a).await?;
            loop {
                let (s, _) = l.accept().await?;
                let _ = s.set_nodelay(true);
                tokio::spawn(connection(s, root.clone()));
            }
        }
        #[cfg(unix)]
        Upstream::Unix(p) => {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::remove_file(p);
            let l = tokio::net::UnixListener::bind(p)?;
            // The edge runs as another user of the same group.
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o660))?;
            loop {
                let (s, _) = l.accept().await?;
                tokio::spawn(connection(s, root.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_files_inside_the_folder() {
        let root = std::env::temp_dir().join(format!("pqn-site-{}", std::process::id()));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.html"), "home").unwrap();
        std::fs::write(root.join("sub/a.css"), "a").unwrap();
        std::fs::write(root.join(".secret"), "no").unwrap();
        let root = root.canonicalize().unwrap();
        assert_eq!(locate(&root, "/"), Some(root.join("index.html")));
        assert_eq!(locate(&root, "/sub/a.css"), Some(root.join("sub/a.css")));
        for p in ["/sub", "/../etc/passwd", "/sub/../index.html", "/.secret", "/%2e%2e/x", "/a b", "/missing", "/sub\\a.css"] {
            assert_eq!(locate(&root, p), None, "{p}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", root.join("link.txt")).unwrap();
            assert_eq!(locate(&root, "/link.txt"), None);
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
