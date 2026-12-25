// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// Runs in the page's own world, before any of its scripts, in every frame of a
// page that came through the tunnel. Peer-to-peer connections would leave the
// tunnel, and the browser's Connection-Allowlist is one vendor's header, so
// this takes them away a second time. Pages elsewhere are left alone.
(() => {
  if (!/\.[a-z2-7]{26}\.localhost$/.test(location.hostname)) return;
  const NAMES = ['RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel', 'RTCRtpSender', 'RTCRtpReceiver', 'RTCIceCandidate', 'RTCSessionDescription'];
  function gone() {
    throw new DOMException('Peer-to-peer connections are not available on pqn:// pages.', 'NotSupportedError');
  }
  const strip = (w) => {
    for (const name of NAMES) {
      try {
        Object.defineProperty(w, name, { value: gone, writable: false, configurable: false, enumerable: false });
      } catch {
        // Already locked: then it cannot be used either.
      }
    }
  };
  strip(window);
  // A frame that a script creates can be reached before this script runs in
  // it. Every way to reach a same-origin frame's window strips it first.
  const wrap = (proto, prop, toWindow) => {
    const d = Object.getOwnPropertyDescriptor(proto, prop);
    if (!d?.get) return;
    Object.defineProperty(proto, prop, {
      configurable: false,
      enumerable: d.enumerable,
      get() {
        const v = d.get.call(this);
        try {
          const w = toWindow(v);
          if (w) strip(w);
        } catch {
          // Another origin: not reachable from here, and guarded by its own run.
        }
        return v;
      },
    });
  };
  for (const proto of [HTMLIFrameElement.prototype, HTMLFrameElement.prototype, HTMLObjectElement.prototype]) {
    wrap(proto, 'contentWindow', (w) => w);
    wrap(proto, 'contentDocument', (d) => d?.defaultView);
  }
  const open = window.open;
  Object.defineProperty(window, 'open', {
    configurable: false,
    writable: false,
    value: function (...a) {
      const w = open.apply(this, a);
      try {
        if (w) strip(w);
      } catch {
        // Another origin.
      }
      return w;
    },
  });
})();
