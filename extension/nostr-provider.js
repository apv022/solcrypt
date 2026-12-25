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
  // Fixed words. Which vault problem it is stays between SolCrypt and its owner.
  const words = {
    denied: 'You denied this in SolCrypt.',
    expired: 'SolCrypt waited a minute for your answer and stopped. Try again.',
    unsupported: 'SolCrypt doesn’t sign this kind of request.',
    not_an_order: 'SolCrypt opens only messages about orders.',
    busy: 'Too many requests for SolCrypt. Wait two minutes and try again.',
    away: 'SolCrypt answers only the page in front. Come back to it and try again.',
    unavailable: 'SolCrypt couldn’t answer. Its button in the toolbar says why.',
  };
  function request(method, event = '', peer = '') {
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID().replaceAll('-', '');
      function finish(value, why) {
        clearTimeout(timer);
        window.removeEventListener('message', receive);
        if (value) { resolve(value); return; }
        const code = Object.hasOwn(words, why) ? why : 'unavailable';
        reject(Object.assign(new Error(words[code]), { code }));
      }
      function receive(e) {
        if (e.source === window && e.origin === location.origin &&
            e.data?.solcryptAnswer === id) finish(e.data.result, e.data.why);
      }
      // Longer than a turn in line and a minute to answer.
      const timer = setTimeout(() => finish(null, 'expired'), 240000);
      window.addEventListener('message', receive);
      window.postMessage({ solcryptRequest: id, method, event, peer }, location.origin);
    });
  }
  // Some clients race the call against a short timer. Concurrent reads
  // await the same outstanding disclosure. Never cache a resolved key.
  let pendingKey;
  window.nostr = ours = Object.freeze({
    getPublicKey: () => pendingKey ??= request('get_public_key').finally(() => { pendingKey = null; }),
    signEvent: async event => request('sign_event', JSON.stringify(event)),
    // For orders only: SolCrypt shows the message, and refuses any other.
    nip44: Object.freeze({
      encrypt: async (peer, text) => request('nip44_encrypt', String(text), String(peer)),
      decrypt: async (peer, text) => request('nip44_decrypt', String(text), String(peer)),
    }),
  });
})();
