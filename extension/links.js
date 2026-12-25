// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

// Opens pqn:// links. Runs on the project's own page, on pages opened through
// the tunnel, and on sites where the user switched it on.
(() => {
  if (window.top !== window) return;

  // Pages from the tunnel live at SITE.LABEL.localhost. Other pages on this
  // computer, such as a developer's own, are left alone.
  const inside = location.hostname.match(/^(.+)\.[a-z2-7]{26}\.localhost$/)?.[1];

  if (location.origin === 'https://postqnet.pages.dev') {
    // Lets the project's page say "installed" instead of "install".
    document.documentElement.dataset.pqn = 'ready';
  }

  function follow(event) {
    // Only a real click by the user counts, never a scripted one.
    if (!event.isTrusted || event.defaultPrevented || event.button > 1) return;
    const link = event.composedPath().find((n) => n instanceof Element && n.localName === 'a' && n.hasAttribute('href'));
    const url = link && URL.parse(link.getAttribute('href'), document.baseURI);
    if (!url) return;
    const ours = url.protocol === 'pqn:';
    // The browser keeps pages from the tunnel from going anywhere else. If the
    // user wants to leave, the extension opens the address.
    const leaving = inside && /^https?:$/.test(url.protocol) && url.origin !== location.origin;
    if (!ours && !leaving) return;

    event.preventDefault();
    event.stopImmediatePropagation();
    const newTab = event.button === 1 || event.ctrlKey || event.metaKey || event.shiftKey || link.target === '_blank';
    const same = ours && inside && url.href.match(/^pqn:\/\/(?:[a-z2-7]{52}@)?([^/?#@]+)([/?].*|#.*|)$/i);
    if (same && same[1].toLowerCase() === inside && !newTab) {
      location.href = new URL(same[2] || '/', location.origin).href;
      return;
    }
    chrome.runtime.sendMessage({ t: ours ? 'open' : 'leave', url: url.href, newTab }).catch(() => {});
  }

  addEventListener('click', follow, true);
  addEventListener('auxclick', follow, true);
})();
