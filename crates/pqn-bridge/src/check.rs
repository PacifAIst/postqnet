// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! `pqn-bridge check FILE`: opens the site that a key file names and reads its
//! front page, without a browser. Whoever sets up a server finds out at once
//! whether it can be reached.

use std::sync::Arc;
use std::time::Instant;

use pqn_carrier::{FetchOptions, WtLink};
use pqn_epoch::Timing;
use pqn_proto::{Code, Descriptor, Identity, Origin, Padding, PublicKeys};
use pqn_tunnel::{Session, SessionConfig, StreamOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::grant::reach;

pub async fn check(file: &[u8]) -> Result<(), Code> {
    let options = FetchOptions::from_environment();
    let origin = serde_json::from_slice::<serde_json::Value>(file)
        .ok()
        .and_then(|v| v["origin"].as_str().map(str::to_owned))
        .ok_or(Code::DescriptorInvalid)?;
    let origin = Origin::parse(&origin)?;
    let d = Descriptor::parse(file, &origin, options.allow_local())?;
    for keys in d.public_keys().ok_or(Code::DescriptorInvalid)? {
        let t = Instant::now();
        let link = reach(&d, &origin, &options).await?;
        println!("OK: {} answers on UDP ({} ms)", link.remote_address(), t.elapsed().as_millis());
        visit(link, &origin, keys, d.private).await?;
    }
    Ok(())
}

async fn visit(link: WtLink, origin: &Origin, peer: PublicKeys, private: bool) -> Result<(), Code> {
    let t = Instant::now();
    let suite = peer.suite;
    let me = Arc::new(Identity::generate(suite));
    let config =
        SessionConfig { timing: Timing::default(), padding: Padding::Off, origin: origin.wire(), peer, me, streams: StreamOptions::CLIENT };
    let session = match Session::connect(link, config, |_| {}).await {
        // Only the real server can say this, so the tunnel works.
        Err(Code::ClientNotAllowed) if private => {
            println!("OK: the server answers with {}. The site is private, so it turned this test away", suite.label());
            return Ok(());
        }
        r => r?,
    };
    println!("OK: keys agreed with {} ({} ms)", suite.label(), t.elapsed().as_millis());

    let t = Instant::now();
    let request = format!("GET / HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n");
    let fetch = async {
        let mut s = session.open()?;
        s.write_all(request.as_bytes()).await?;
        let mut answer = vec![];
        s.take(1 << 20).read_to_end(&mut answer).await?;
        Ok::<_, std::io::Error>(answer)
    };
    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), fetch)
        .await
        .map_err(|_| Code::SiteUnavailable)?
        .map_err(|_| Code::SiteUnavailable)?;
    let status = std::str::from_utf8(answer.get(9..12).unwrap_or_default()).unwrap_or_default();
    if status != "200" {
        return Err(Code::SiteUnavailable);
    }
    println!("OK: the site answered with {} bytes ({} ms)", answer.len(), t.elapsed().as_millis());
    Ok(())
}
