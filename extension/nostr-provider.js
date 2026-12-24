// MAIN world. This is an untrusted convenience API. No authority lives here.
(() => {
  if (window !== top || location.protocol !== 'https:') return;
  // Advisory only. The page can spoof these events. Never use them for trust.
  let ours;
  window.addEventListener('solcrypt-provider-check', () => {
    const state = !window.nostr ? 'missing' : window.nostr === ours ? 'ours' : 'other';
    window.dispatchEvent(new CustomEvent('solcrypt-provider-status', {detail:state}));
  });
  if (window.nostr) return;
  function request(method, event = '') {
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID().replaceAll('-', '');
      function finish(value) {
        clearTimeout(timer);
        window.removeEventListener('message', receive);
        if (value) resolve(value);
        else reject(new Error('SolCrypt denied the request'));
      }
      function receive(e) {
        if (e.source === window && e.origin === location.origin &&
            e.data?.solcryptAnswer === id) finish(e.data.result);
      }
      const timer = setTimeout(() => finish(null), 75000);
      window.addEventListener('message', receive);
      window.postMessage({ solcryptRequest: id, method, event }, location.origin);
    });
  }
  // Some clients race the call against a short timer. Concurrent reads
  // await the same outstanding disclosure. Never cache a resolved key.
  let pendingKey;
  window.nostr = ours = Object.freeze({
    getPublicKey: () => pendingKey ??= request('get_public_key').finally(() => { pendingKey = null; }),
    signEvent: async event => request('sign_event', JSON.stringify(event)),
  });
})();
