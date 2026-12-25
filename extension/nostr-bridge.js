(() => {
  if (window !== top || location.protocol !== 'https:') return;
  // Never send diagnostics, passwords or decision tickets into the page.
  chrome.runtime.onMessage.addListener((m, sender, reply) => {
    if (sender.id !== chrome.runtime.id || m?.type !== 'bg.nostrProbe' ||
        sender.url !== chrome.runtime.getURL('popup/popup.html')) return false;
    let provider = 'missing';
    function observe(e) {
      if (['missing','other','ours'].includes(e.detail)) provider = e.detail;
    }
    window.addEventListener('solcrypt-provider-status', observe);
    window.dispatchEvent(new Event('solcrypt-provider-check'));
    window.removeEventListener('solcrypt-provider-status', observe);
    reply({provider});
    return false;
  });
  // This port belongs to the isolated world in one browser document.
  // A history change keeps it alive. A real navigation (including bfcache)
  // must end the outstanding requests before the document can be restored.
  const busy = new Set();
  chrome.runtime.onConnect.addListener(port => {
    if (port.name !== 'nostr-document') return;
    if (port.sender?.id !== chrome.runtime.id || port.sender.tab || !busy.size) {
      port.disconnect();
      return;
    }
    function leave() {
      busy.clear();
      port.disconnect();
    }
    window.addEventListener('pagehide', leave, {once:true});
    port.onDisconnect.addListener(() => window.removeEventListener('pagehide', leave));
    port.postMessage({ids:[...busy]});
  });
  window.addEventListener('message', async e => {
    if (e.source !== window || e.origin !== location.origin) return;
    const id = e.data?.solcryptRequest;
    if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id) || busy.has(id)) return;
    const { method, event, peer } = e.data;
    if (!['get_public_key', 'sign_event', 'nip44_encrypt', 'nip44_decrypt'].includes(method) ||
        typeof event !== 'string' || typeof peer !== 'string') return;
    let result = null, why = 'unavailable';
    if (busy.size >= 32) why = 'busy';
    else if (event.length > 90000 || peer.length > 64) why = 'unsupported';
    else {
      busy.add(id);
      try {
        const r = await chrome.runtime.sendMessage({ type: 'cs.nostr', id, method, event, ...(peer ? { peer } : {}) });
        if (r?.ok && r.result) result = r.result;
        else if (typeof r?.why === 'string') why = r.why;
      } catch { /* fail closed on extension reload */ }
      if (!busy.delete(id)) return; // the page was left
    }
    window.postMessage({ solcryptAnswer: id, result, ...(result ? {} : { why }) }, e.origin);
  });
})();
