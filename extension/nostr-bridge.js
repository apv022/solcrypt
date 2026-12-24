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
  // must end the outstanding request before the document can be restored.
  let busy = null;
  chrome.runtime.onConnect.addListener(port => {
    if (port.name !== 'nostr-document') return;
    if (port.sender?.id !== chrome.runtime.id || port.sender.tab || !busy) {
      port.disconnect();
      return;
    }
    function leave() {
      busy = null;
      port.disconnect();
    }
    window.addEventListener('pagehide', leave, {once:true});
    port.onDisconnect.addListener(() => window.removeEventListener('pagehide', leave));
    port.postMessage({id:busy});
  });
  window.addEventListener('message', async e => {
    if (e.source !== window || e.origin !== location.origin || busy) return;
    const id = e.data?.solcryptRequest;
    if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) return;
    const { method, event } = e.data;
    if (!['get_public_key', 'sign_event'].includes(method) ||
        typeof event !== 'string' || event.length > 16384) return;
    busy = id;
    let result = null;
    try {
      const r = await chrome.runtime.sendMessage({ type: 'cs.nostr', id, method, event });
      if (r?.ok) result = r.result;
    } catch { /* fail closed on extension reload */ }
    if (busy !== id) return;
    busy = null;
    window.postMessage({ solcryptAnswer: id, result }, e.origin);
  });
})();
