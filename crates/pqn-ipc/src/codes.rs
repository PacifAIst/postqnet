// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use serde::{Deserialize, Serialize};

macro_rules! codes {
    ($($variant:ident = $num:literal, $name:literal, $http:literal, $text:literal;)*) => {
        /// Why something was refused. Every failure ends in exactly one of these.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum Code { $($variant,)* }

        impl Code {
            pub const ALL: &'static [Code] = &[$(Code::$variant,)*];
            pub const fn number(self) -> u16 { match self { $(Code::$variant => $num,)* } }
            pub const fn name(self) -> &'static str { match self { $(Code::$variant => $name,)* } }
            /// HTTP status used when the bridge answers a browser request.
            pub const fn http(self) -> u16 { match self { $(Code::$variant => $http,)* } }
            /// One plain sentence for the error page.
            pub const fn explain(self) -> &'static str { match self { $(Code::$variant => $text,)* } }
        }
    };
}

codes! {
    OuterCertUntrusted = 101, "OUTER_CERT_UNTRUSTED", 502, "The outer connection presented a certificate that is not the expected one. Something between you and the server may be intercepting it.";
    OuterPqRefused = 102, "OUTER_PQ_REFUSED", 502, "The other end would not use post-quantum key agreement for the outer connection.";
    OuterIntercepted = 103, "OUTER_INTERCEPTED", 502, "The server reports a different outer connection than yours. Something in between ended your connection and opened its own.";
    UdpBlocked = 104, "UDP_BLOCKED", 504, "This PC or its network does not let UDP port 443 through.";
    WebTransportStripped = 105, "WEBTRANSPORT_STRIPPED", 502, "The connection works, but WebTransport or its datagrams were refused or removed.";
    DatagramsLost = 106, "DATAGRAMS_LOST", 504, "Control messages arrive but data packets do not.";
    Unreachable = 107, "UNREACHABLE", 504, "The server does not answer.";
    PinMismatch = 201, "PIN_MISMATCH", 502, "The server's identity is not the one in the link or the one saved earlier.";
    SuiteNotPinned = 202, "SUITE_NOT_PINNED", 502, "The other end uses a different set of algorithms than the one agreed.";
    ExchangeAuth = 203, "EXCHANGE_AUTH", 502, "The key exchange failed its authenticity check.";
    EpochMismatch = 204, "EPOCH_MISMATCH", 502, "The two ends disagree about the current key epoch.";
    ClientNotAllowed = 205, "CLIENT_NOT_ALLOWED", 502, "The server does not accept this client.";
    DescriptorInvalid = 206, "DESCRIPTOR_INVALID", 502, "The site's key file is missing or malformed.";
    EdgeBusy = 207, "EDGE_BUSY", 503, "The server has no room for another session right now.";
    OriginUnknown = 208, "ORIGIN_UNKNOWN", 502, "The server does not serve this site.";
    SiteUnavailable = 209, "SITE_UNAVAILABLE", 502, "The tunnel works, but the site behind it did not answer.";
    IdentityUnverified = 210, "IDENTITY_UNVERIFIED", 403, "Nothing vouches for this site's identity but its own web server. Open it with a link that carries its fingerprint, or confirm first contact yourself.";
    RekeyDeadline = 301, "REKEY_DEADLINE", 504, "No new keys were agreed in time, so the old ones were erased.";
    MessageCap = 302, "MESSAGE_CAP", 502, "Too many packets were sent under one key.";
    TunnelAuth = 303, "TUNNEL_AUTH", 502, "The tunnel handshake failed.";
    CapabilityInvalid = 401, "CAPABILITY_INVALID", 403, "This tab has no valid permission for this address, or it has run out. Open the pqn:// link again.";
    CrossSite = 402, "CROSS_SITE", 403, "Another website tried to use this address.";
    UnknownHost = 403, "UNKNOWN_HOST", 421, "No open pqn:// site has this address. Open the pqn:// link again.";
    Unsupported = 404, "UNSUPPORTED", 501, "This kind of request is not supported on pqn:// pages.";
    RedirectBlocked = 405, "REDIRECT_BLOCKED", 502, "The site tried to send you outside the tunnel.";
    BrowserOpen = 406, "BROWSER_OPEN", 403, "This browser does not stop pages from connecting to other places, so nothing was opened. Use a current version of Chrome or Edge (152 or newer).";
    TooManyTabs = 407, "TOO_MANY_TABS", 503, "Sixteen tabs with pqn:// sites are open, which is the limit. Close one of them and try again.";
    HostSchema = 501, "HOST_SCHEMA", 500, "The extension and its local program do not understand each other.";
    VersionSkew = 502, "VERSION_SKEW", 500, "The extension and its local program have different versions. Install both again.";
    PortTaken = 503, "PORT_TAKEN", 500, "Another program is using the local port that belongs to this browser profile.";
    StoreFailed = 504, "STORE_FAILED", 500, "The saved keys of this browser profile cannot be read or written.";
    AddressInvalid = 505, "ADDRESS_INVALID", 400, "This is not a valid pqn:// address.";
    HostMissing = 506, "HOST_MISSING", 500, "The local PostQNet program is not installed, or the browser cannot start it.";
}

/// What a failure does to a tunnel session: the edges of the failure state
/// machine in docs/PROTOCOL.md, section 7.2. Each code has exactly one class,
/// and the match below lists every code, so a new code does not compile until
/// it has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The session ends at once and erases every key: identity, policy,
    /// interception, ends out of step, or a deadline missed. Terminal.
    Terminal,
    /// The running attempt is dropped, the same epoch is tried again after a
    /// pause. Nothing is sent meanwhile under keys that this attempt would
    /// have made.
    Retry,
    /// About a browser request, the native host or this profile's store, not
    /// about a session. A session never fails with one of these; if one did,
    /// it would end (fail closed).
    Local,
}

impl Code {
    pub fn from_number(n: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.number() == n)
    }

    pub const fn class(self) -> Class {
        use Code::*;
        match self {
            OuterCertUntrusted | OuterPqRefused | OuterIntercepted | UdpBlocked | WebTransportStripped | DatagramsLost | PinMismatch
            | SuiteNotPinned | EpochMismatch | ClientNotAllowed | DescriptorInvalid | OriginUnknown | IdentityUnverified
            | RekeyDeadline | MessageCap => Class::Terminal,
            Unreachable | ExchangeAuth | EdgeBusy | TunnelAuth => Class::Retry,
            SiteUnavailable | CapabilityInvalid | CrossSite | UnknownHost | Unsupported | RedirectBlocked | BrowserOpen | TooManyTabs
            | HostSchema | VersionSkew | PortTaken | StoreFailed | AddressInvalid | HostMissing => Class::Local,
        }
    }

    /// Retrying cannot help.
    pub const fn is_final(self) -> bool {
        matches!(self.class(), Class::Terminal)
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PQN-E{} {}", self.number(), self.name())
    }
}

impl std::error::Error for Code {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_protocol_document_classes_every_code_the_same_way() {
        let doc = include_str!("../../../docs/PROTOCOL.md");
        for c in Code::ALL {
            let class = match c.class() {
                Class::Terminal => "terminal",
                Class::Retry => "retry",
                Class::Local => "local",
            };
            assert!(doc.contains(&format!("| E{} | {} | {class} |", c.number(), c.name())), "docs/PROTOCOL.md classes {c} otherwise");
        }
    }

    #[test]
    fn numbers_and_names_are_unique() {
        for (i, a) in Code::ALL.iter().enumerate() {
            assert_eq!(Code::from_number(a.number()), Some(*a));
            assert!(Code::ALL[i + 1..].iter().all(|b| b.name() != a.name() && b.number() != a.number()));
        }
    }

    #[test]
    fn protocol_document_lists_the_same_codes() {
        let doc = include_str!("../../../docs/PROTOCOL.md");
        for c in Code::ALL {
            assert!(doc.contains(&format!("| E{} | {} |", c.number(), c.name())), "docs/PROTOCOL.md lacks {c}");
        }
    }
}
