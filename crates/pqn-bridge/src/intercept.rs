// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! E103 as the visitor's browser shows it: the facts from both ends, as JSON
//! in the error's detail. The extension adds the time and the site.

use std::fmt::Write;

use pqn_proto::{Diagnosis, Dialed, Interception};

fn hex(b: &[u8; 32]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn text(s: Option<String>) -> String {
    s.map_or_else(|| "null".into(), |s| format!("\"{s}\""))
}

/// `edge` came sealed from the site's edge, so it is authentic; `dialed` is
/// what this browser had been told to connect to, which it has sent back to
/// the edge, sealed, for the site's operator.
pub fn detail(edge: Option<Interception>, dialed: Option<Dialed>) -> String {
    let diagnosis = Diagnosis::of(dialed.as_ref(), edge.as_ref().map(|e| &e.edge_certificate));
    format!(
        "{{\"diagnosis\":\"{}\",\"dialed\":{},\"dialed_certificate\":{},\"edge_certificate\":{},\"edge_saw\":{},\"edge_told\":{}}}",
        diagnosis.label(),
        text(dialed.map(|d| d.address.to_string())),
        text(dialed.map(|d| hex(&d.certificate))),
        text(edge.map(|e| hex(&e.edge_certificate))),
        text(edge.map(|e| e.seen_from.to_string())),
        dialed.is_some(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_detail_is_json_with_the_cause() {
        let d = Dialed { certificate: [2; 32], address: at("203.0.113.9:443") };
        let e = Interception { edge_certificate: [1; 32], seen_from: at("198.51.100.7:51234") };
        let v: serde_json::Value = serde_json::from_str(&detail(Some(e), Some(d))).unwrap();
        assert_eq!(v["diagnosis"], "key-file-altered");
        assert_eq!(v["dialed"], "203.0.113.9:443");
        assert_eq!(v["edge_saw"], "198.51.100.7:51234");
        assert_eq!(v["edge_told"], true);
        let same = Dialed { certificate: [1; 32], ..d };
        let v: serde_json::Value = serde_json::from_str(&detail(Some(e), Some(same))).unwrap();
        assert_eq!(v["diagnosis"], "edge-key-compromised");
        let v: serde_json::Value = serde_json::from_str(&detail(None, None)).unwrap();
        assert_eq!((v["diagnosis"].as_str(), v["edge_saw"].is_null()), (Some("unknown"), true));
    }
}
