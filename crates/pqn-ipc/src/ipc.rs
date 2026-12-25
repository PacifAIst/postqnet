// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Local control messages.
//!
//! Chrome and `pqn-host` speak JSON (Native Messaging). `pqn-host` checks it
//! strictly and passes typed binary messages on to `pqn-bridge`, so the
//! process that holds the keys never parses JSON from the browser. No message
//! carries key material in either direction.

use std::io::{self, Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Code, Padding};

/// Largest message in either direction. Chrome itself allows 1 MB.
pub const MAX: usize = 64 * 1024;
/// Largest `ping` padding.
pub const MAX_PAD: usize = 60 * 1024;
/// Shortest and longest grant, in seconds.
pub const TTL: std::ops::RangeInclusive<u32> = 60..=28_800;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Hello {
        ext_version: String,
        profile_id: [u8; 32],
    },
    Resolve {
        url: String,
    },
    /// `first_contact` must be true exactly when `resolve` said first contact:
    /// the user ticked that they trust the site without a fingerprint.
    Grant {
        origin: String,
        fingerprint: String,
        suite: u8,
        tab_id: u32,
        ttl_s: u32,
        padding: Padding,
        first_contact: bool,
    },
    Revoke {
        grant_id: u32,
    },
    Forget {
        origin: String,
    },
    Status {
        grant_id: u32,
    },
    Ping {
        pad: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Saved earlier for this origin in this browser profile.
    Pinned,
    /// The link carried the fingerprint.
    Link,
    /// Only a web certificate vouches for it.
    FirstContact,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolved {
    pub origin: String,
    pub path: String,
    pub fragment: Option<String>,
    pub fingerprint: String,
    pub suites: Vec<SuiteInfo>,
    pub trust: Trust,
}

/// A suite the site offers. The first one is used unless the user chooses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteInfo {
    pub id: u8,
    pub label: String,
    pub experimental: bool,
    /// Only for private sites: the fingerprint under which the site knows this
    /// browser profile.
    pub you: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Granted {
    pub grant_id: u32,
    /// `http://host.label.localhost:port`
    pub loopback_origin: String,
    /// `label.localhost`, the registrable part used in the header rules.
    pub domain: String,
    pub capability: String,
    pub ttl_s: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub connected: bool,
    pub epoch: u64,
    pub age_s: u32,
    pub suite: String,
    pub rtt_ms: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub expires_in_s: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Hello { host_version: String, port: u16 },
    Resolved(Resolved),
    Granted(Granted),
    Status(Status),
    Done,
    Pong { pad: String },
    Error { code: Code, detail: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// New keys are in use.
    Epoch,
    /// Sending is on hold until new keys arrive.
    Stalled,
    /// The tunnel is closed; the grant may still be alive.
    Closed,
    /// The grant itself has ended.
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromBridge {
    Reply { id: u32, reply: Reply },
    Event { grant_id: u32, kind: EventKind, epoch: u64, code: Option<Code> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToBridge {
    pub id: u32,
    pub request: Request,
}

fn body<T: DeserializeOwned>(v: Value) -> Result<T, Code> {
    serde_json::from_value(v).map_err(|_| Code::HostSchema)
}

/// Parses one message from the extension. Unknown types, unknown fields and
/// out-of-range values are errors, never ignored.
pub fn from_extension(raw: &[u8]) -> Result<ToBridge, Code> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        v: u32,
        id: u32,
        r#type: String,
        body: Value,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Hello {
        ext_version: String,
        profile_id: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Url {
        url: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Grant {
        origin: String,
        fingerprint: String,
        suite: u8,
        tab_id: u32,
        ttl_s: u32,
        padding: Padding,
        #[serde(default)]
        first_contact: bool,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GrantId {
        grant_id: u32,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ByOrigin {
        origin: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pad {
        pad: String,
    }

    if raw.len() > MAX {
        return Err(Code::HostSchema);
    }
    let e: Envelope = serde_json::from_slice(raw).map_err(|_| Code::HostSchema)?;
    if e.v != 1 {
        return Err(Code::VersionSkew);
    }
    let request = match e.r#type.as_str() {
        "hello" => {
            let h: Hello = body(e.body)?;
            let profile_id = B64URL.decode(&h.profile_id).ok().and_then(|b| b.try_into().ok()).ok_or(Code::HostSchema)?;
            Request::Hello { ext_version: h.ext_version, profile_id }
        }
        "resolve" => Request::Resolve { url: body::<Url>(e.body)?.url },
        "grant" => {
            let g: Grant = body(e.body)?;
            if !TTL.contains(&g.ttl_s) {
                return Err(Code::HostSchema);
            }
            Request::Grant {
                origin: g.origin,
                fingerprint: g.fingerprint,
                suite: g.suite,
                tab_id: g.tab_id,
                ttl_s: g.ttl_s,
                padding: g.padding,
                first_contact: g.first_contact,
            }
        }
        "revoke" => Request::Revoke { grant_id: body::<GrantId>(e.body)?.grant_id },
        "status" => Request::Status { grant_id: body::<GrantId>(e.body)?.grant_id },
        "forget" => Request::Forget { origin: body::<ByOrigin>(e.body)?.origin },
        "ping" => {
            let pad = body::<Pad>(e.body)?.pad;
            if pad.len() > MAX_PAD {
                return Err(Code::HostSchema);
            }
            Request::Ping { pad }
        }
        _ => return Err(Code::HostSchema),
    };
    Ok(ToBridge { id: e.id, request })
}

/// Turns a bridge message into JSON for the extension.
pub fn to_extension(m: &FromBridge) -> Vec<u8> {
    let (id, kind, body) = match m {
        FromBridge::Event { grant_id, kind, epoch, code } => (
            0,
            "event",
            json!({ "grant_id": grant_id, "kind": kind, "epoch": epoch, "code": code.map(Code::number), "text": code.map(Code::explain) }),
        ),
        FromBridge::Reply { id, reply } => {
            let (kind, body) = match reply {
                Reply::Hello { host_version, port } => ("hello", json!({ "host_version": host_version, "port": port })),
                Reply::Resolved(r) => ("resolved", json!(r)),
                Reply::Granted(g) => ("granted", json!(g)),
                Reply::Status(s) => ("status", json!(s)),
                Reply::Done => ("done", json!({})),
                Reply::Pong { pad } => ("pong", json!({ "pad": pad })),
                Reply::Error { code, detail } => {
                    ("error", json!({ "code": code.number(), "name": code.name(), "text": code.explain(), "detail": detail }))
                }
            };
            (*id, kind, body)
        }
    };
    json!({ "v": 1, "id": id, "type": kind, "body": body }).to_string().into_bytes()
}

pub fn encode<T: Serialize>(m: &T) -> Vec<u8> {
    postcard::to_stdvec(m).expect("these types always serialize")
}

pub fn decode<T: DeserializeOwned>(raw: &[u8]) -> Result<T, Code> {
    postcard::from_bytes(raw).map_err(|_| Code::HostSchema)
}

/// Reads one length-prefixed message. `None` means the pipe was closed. Native
/// Messaging and the pipe between host and bridge use the same framing.
pub fn read_frame(r: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write_frame(w: &mut impl Write, msg: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(4 + msg.len());
    out.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    out.extend_from_slice(msg);
    w.write_all(&out)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Request, Code> {
        from_extension(s.as_bytes()).map(|m| m.request)
    }

    #[test]
    fn accepts_the_documented_messages() {
        let id = B64URL.encode([1u8; 32]);
        assert_eq!(
            parse(&format!(r#"{{"v":1,"id":1,"type":"hello","body":{{"ext_version":"0.1.0","profile_id":"{id}"}}}}"#)),
            Ok(Request::Hello { ext_version: "0.1.0".into(), profile_id: [1; 32] })
        );
        assert_eq!(
            parse(r#"{"v":1,"id":2,"type":"resolve","body":{"url":"pqn://a.example/"}}"#),
            Ok(Request::Resolve { url: "pqn://a.example/".into() })
        );
        assert_eq!(
            parse(
                r#"{"v":1,"id":3,"type":"grant","body":{"origin":"a.example","fingerprint":"x","suite":1,"tab_id":5,"ttl_s":900,"padding":"bucket"}}"#
            ),
            Ok(Request::Grant {
                origin: "a.example".into(),
                fingerprint: "x".into(),
                suite: 1,
                tab_id: 5,
                ttl_s: 900,
                padding: Padding::Bucket,
                first_contact: false
            })
        );
    }

    #[test]
    fn rejects_everything_else() {
        for s in [
            "",
            "null",
            "[]",
            "{}",
            r#"{"v":1,"id":1,"type":"nope","body":{}}"#,
            r#"{"v":1,"id":1,"type":"ping","body":{"pad":"","more":1}}"#,
            r#"{"v":1,"id":1,"type":"ping","body":{"pad":""},"more":1}"#,
            r#"{"v":1,"id":-1,"type":"ping","body":{"pad":""}}"#,
            r#"{"v":1,"id":4294967296,"type":"ping","body":{"pad":""}}"#,
            r#"{"v":1,"id":1,"type":"grant","body":{"origin":"a","fingerprint":"x","suite":1,"tab_id":5,"ttl_s":59,"padding":"off"}}"#,
            r#"{"v":1,"id":1,"type":"grant","body":{"origin":"a","fingerprint":"x","suite":1,"tab_id":5,"ttl_s":28801,"padding":"off"}}"#,
            r#"{"v":1,"id":1,"type":"hello","body":{"ext_version":"1","profile_id":"AAAA"}}"#,
        ] {
            assert_eq!(parse(s), Err(Code::HostSchema), "{s}");
        }
        assert_eq!(parse(r#"{"v":2,"id":1,"type":"ping","body":{"pad":""}}"#), Err(Code::VersionSkew));
        assert_eq!(from_extension(&vec![b' '; MAX + 1]), Err(Code::HostSchema));
    }

    /// The part of JSON Schema that docs/native-messaging.schema.json uses.
    fn matches(schema: &Value, root: &Value, v: &Value) -> bool {
        let empty = serde_json::Map::new();
        let s = schema.as_object().unwrap();
        s.iter().all(|(k, rule)| match k.as_str() {
            "$ref" => matches(root.pointer(rule.as_str().unwrap().trim_start_matches('#')).unwrap(), root, v),
            "oneOf" => rule.as_array().unwrap().iter().filter(|s| matches(s, root, v)).count() == 1,
            "const" => rule == v,
            "enum" => rule.as_array().unwrap().contains(v),
            "type" => {
                let is = |t: &Value| match t.as_str().unwrap() {
                    "object" => v.is_object(),
                    "array" => v.is_array(),
                    "string" => v.is_string(),
                    "integer" => v.is_u64(),
                    "boolean" => v.is_boolean(),
                    "null" => v.is_null(),
                    other => panic!("type {other}"),
                };
                rule.as_array().map_or_else(|| is(rule), |all| all.iter().any(is))
            }
            "required" => rule.as_array().unwrap().iter().all(|k| v.get(k.as_str().unwrap()).is_some()),
            "properties" => v.as_object().unwrap_or(&empty).iter().all(|(k, x)| rule.get(k).is_none_or(|s| matches(s, root, x))),
            "additionalProperties" => v.as_object().unwrap_or(&empty).keys().all(|k| s["properties"].get(k).is_some()),
            "items" => v.as_array().is_none_or(|a| a.iter().all(|x| matches(rule, root, x))),
            "minItems" => v.as_array().is_none_or(|a| a.len() as u64 >= rule.as_u64().unwrap()),
            "minimum" => v.as_u64().is_none_or(|n| n >= rule.as_u64().unwrap()),
            "maximum" => v.as_u64().is_none_or(|n| n <= rule.as_u64().unwrap()),
            "maxLength" => v.as_str().is_none_or(|x| x.len() as u64 <= rule.as_u64().unwrap()),
            "description" | "examples" | "pattern" => true,
            other => panic!("keyword {other}"),
        })
    }

    #[test]
    fn the_schema_describes_this_code() {
        let schema: Value = serde_json::from_str(include_str!("../../../docs/native-messaging.schema.json")).unwrap();
        let (defs, ok) = (&schema["$defs"], |kind: &str, v: &Value| matches(&schema["$defs"][kind], &schema, v));

        // Every documented request is accepted, and none that is changed.
        for r in defs["request"]["oneOf"].as_array().unwrap() {
            let good = &schema.pointer(&r["$ref"].as_str().unwrap()[1..]).unwrap()["examples"][0];
            let same = |v: &Value| {
                let (a, b) = (ok("request", v), from_extension(v.to_string().as_bytes()).is_ok());
                assert_eq!(a, b, "schema and code disagree about {v}");
                a
            };
            assert!(same(good));
            for k in good["body"].as_object().unwrap().keys() {
                let mut v = good.clone();
                v["body"].as_object_mut().unwrap().remove(k);
                assert!(!same(&v));
                v["body"][k] = json!([]);
                assert!(!same(&v));
            }
            for (at, x) in
                [("/body/more", json!(1)), ("/more", json!(1)), ("/type", json!("granted")), ("/v", json!(2)), ("/id", json!(-1))]
            {
                let mut v = good.clone();
                let (parent, k) = at.rsplit_once('/').unwrap();
                v.pointer_mut(parent).unwrap()[k] = x;
                assert!(!same(&v));
            }
        }

        // Everything we send is documented.
        let f = "a".repeat(52);
        let suite = SuiteInfo { id: 0xe1, label: "x".into(), experimental: true, you: None };
        let suites = vec![SuiteInfo { you: Some(f.clone()), ..suite.clone() }, suite];
        let resolved = |fragment, trust| {
            let suites = suites.clone();
            Reply::Resolved(Resolved { origin: "a.example".into(), path: "/".into(), fragment, fingerprint: f.clone(), suites, trust })
        };
        let granted = Granted {
            grant_id: 1,
            loopback_origin: "http://a.example.x.localhost:20000".into(),
            domain: "x.localhost".into(),
            capability: "c".into(),
            ttl_s: 60,
        };
        let status = Status {
            connected: false,
            epoch: 1 << 40,
            age_s: 1,
            suite: "x".into(),
            rtt_ms: 0,
            bytes_in: 1 << 50,
            bytes_out: 0,
            expires_in_s: 9,
        };
        let replies = [
            Reply::Hello { host_version: "1".into(), port: 20_000 },
            resolved(None, Trust::Pinned),
            resolved(Some("x".into()), Trust::Link),
            resolved(None, Trust::FirstContact),
            Reply::Granted(granted),
            Reply::Status(status),
            Reply::Done,
            Reply::Pong { pad: "x".into() },
            Reply::Error { code: Code::PinMismatch, detail: String::new() },
        ];
        let kinds = [EventKind::Epoch, EventKind::Stalled, EventKind::Closed, EventKind::Expired];
        let events = kinds.map(|kind| FromBridge::Event { grant_id: 1, kind, epoch: 2, code: Some(Code::RekeyDeadline) });
        let quiet = FromBridge::Event { grant_id: 1, kind: EventKind::Closed, epoch: 0, code: None };
        let all = replies.into_iter().map(|reply| FromBridge::Reply { id: 5, reply }).chain(events).chain([quiet]);
        let mut seen = std::collections::BTreeSet::new();
        for m in all {
            let v: Value = serde_json::from_slice(&to_extension(&m)).unwrap();
            assert!(ok("answer", &v), "{v}");
            seen.insert(v["type"].as_str().unwrap().to_owned());
        }
        assert_eq!(seen.len(), defs["answer"]["oneOf"].as_array().unwrap().len(), "every kind of answer was checked");
        for r in defs["answer"]["oneOf"].as_array().unwrap() {
            let example = &schema.pointer(&r["$ref"].as_str().unwrap()[1..]).unwrap()["examples"][0];
            assert!(ok("answer", example), "{example}");
        }
    }

    #[test]
    fn binary_round_trip_and_frames() {
        let m = FromBridge::Event { grant_id: 4, kind: EventKind::Epoch, epoch: 9, code: Some(Code::RekeyDeadline) };
        assert_eq!(decode::<FromBridge>(&encode(&m)), Ok(m.clone()));
        let j: Value = serde_json::from_slice(&to_extension(&m)).unwrap();
        assert_eq!((j["type"].as_str(), j["body"]["kind"].as_str(), j["body"]["code"].as_u64()), (Some("event"), Some("epoch"), Some(301)));

        let mut buf = vec![];
        write_frame(&mut buf, b"abc").unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r, 10).unwrap().as_deref(), Some(&b"abc"[..]));
        assert_eq!(read_frame(&mut r, 10).unwrap(), None);
        assert!(read_frame(&mut &buf[..], 2).is_err());
        assert!(read_frame(&mut &buf[..5], 10).is_err());
    }
}
