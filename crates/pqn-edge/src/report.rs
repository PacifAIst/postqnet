// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! What the operator reads when a visitor's connection was intercepted (E103).

use std::fmt::Write;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use pqn_proto::Diagnosis;
use pqn_tunnel::Intercepted;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn addr(a: Option<SocketAddr>) -> String {
    a.map_or_else(|| "null".into(), |a| format!("\"{a}\""))
}

/// Two lines: what to do, in words, then the same facts as one JSON object
/// for monitoring. Every value comes from this edge or from the visitor's
/// sealed report, never from the interceptor.
pub fn interception(i: &Intercepted, at: u64) -> String {
    let what = match i.diagnosis() {
        Diagnosis::KeyFileAltered => {
            "the visitor was given another certificate than this edge's: the key file (pqn.json) was changed at the web host, on the way, or before publishing. Check the published file against the one this edge wrote"
        }
        Diagnosis::EdgeKeyCompromised => {
            "the visitor accepted this edge's own certificate, yet the connection ended elsewhere: someone else holds this edge's TLS private key. Make a new one (pqn-edge certificate --dir DIR), publish the new key file, restart"
        }
        Diagnosis::Unknown => "the visitor's report did not arrive, so the cause is open",
    };
    let (cert, to) = match &i.dialed {
        Some(d) => (format!("\"{}\"", hex(&d.certificate)), addr(Some(d.address))),
        None => ("null".into(), "null".into()),
    };
    format!(
        "pqn-edge: INTERCEPTION (E103) from {}: {what}. The visitor was stopped before any byte of the site; the site saw nothing.\n\
         pqn-edge: report {{\"event\":\"interception\",\"code\":103,\"time\":{at},\"seen_from\":{},\"edge_certificate\":\"{}\",\"visitor_dialed\":{to},\"visitor_certificate\":{cert},\"diagnosis\":\"{}\"}}",
        i.seen_from.map_or_else(|| "an unknown address".into(), |a| a.to_string()),
        addr(i.seen_from),
        hex(&i.edge_certificate),
        i.diagnosis().label(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqn_proto::Dialed;

    #[test]
    fn the_report_names_the_cause() {
        let mitm: SocketAddr = "198.51.100.7:51234".parse().unwrap();
        let to: SocketAddr = "203.0.113.9:443".parse().unwrap();
        let mut i =
            Intercepted { seen_from: Some(mitm), edge_certificate: [1; 32], dialed: Some(Dialed { certificate: [2; 32], address: to }) };
        let r = interception(&i, 7);
        assert!(r.contains("key file") && r.contains("\"diagnosis\":\"key-file-altered\""));
        assert!(r.contains("\"seen_from\":\"198.51.100.7:51234\"") && r.contains("\"visitor_dialed\":\"203.0.113.9:443\""));
        i.dialed = Some(Dialed { certificate: [1; 32], address: to });
        assert!(interception(&i, 7).contains("edge-key-compromised"));
        i.dialed = None;
        assert!(interception(&i, 7).contains("\"visitor_certificate\":null"));
    }
}
