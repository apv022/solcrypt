// MAIN world. This is an untrusted convenience API. No authority lives here.
(() => {
  if (window !== top || window.nostr || location.protocol !== 'https:') return;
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
  window.nostr = Object.freeze({
    getPublicKey: () => request('get_public_key'),
    signEvent: async event => request('sign_event', JSON.stringify(event)),
  });
})();
