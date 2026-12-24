// The background binds this port to one newly created extension tab.
// The website never receives the ticket, review state or password.
'use strict';
const el = id => document.getElementById(id);
const port = chrome.runtime.connect({ name: 'nostr-review' });
port.onDisconnect.addListener(() => { el('password').value = ''; window.close(); });
port.onMessage.addListener(({ client, method, event, keys, preferred }) => {
  const profile = event?.kind === 0;
  el('operation').textContent = !event ? 'Share your public key?' : ({
    0:'Replace your public profile?', 1:'Sign a public note?', 7:'Publish a reaction?',
    1111:'Publish a public comment?', 30023:'Publish or replace a public article?',
  })[event.kind] || 'Unsupported request';
  el('origin').textContent = client;
  el('method').textContent = method + (event ? ' · kind ' + event.kind : '') + ' · one request only';
  el('warning').textContent = profile ? 'Omitted fields may disappear. Links, NIP-05 and Lightning addresses are unverified. No payment is authorized.' :
    'Deny unexpected requests, even from familiar sites.';
  if (event) {
    el('event').hidden = false;
    el('event').textContent = (profile ? JSON.stringify(JSON.parse(event.content), null, 2) + '\n\n' : '') + JSON.stringify(event, null, 2);
  }
  for (const key of keys) {
    const label = document.createElement('label'), radio = document.createElement('input');
    radio.type = 'radio';
    radio.name = 'identity';
    radio.value = key.Hex;
    radio.checked = keys.length === 1 || key.Hex === preferred;
    label.append(radio, ' ', key.Npub, document.createElement('br'), key.Hex);
    el('keys').append(label);
  }
  el('allow').disabled = !keys.length;
  if (!keys.length) el('status').textContent = 'No matching identity in this vault.';
});
el('mute').onclick = e => {
  if (e.isTrusted && document.hasFocus()) port.postMessage({mute:true});
};
el('deny').onclick = e => { if (e.isTrusted) window.close(); };
el('allow').onclick = e => {
  if (!e.isTrusted || !document.hasFocus() || el('allow').disabled) return;
  const key = document.querySelector('input:checked')?.value;
  const password = el('password').value;
  if (!key || !password) {
    el('status').textContent = 'Choose a public identity and enter your master password.';
    return;
  }
  el('allow').disabled = true;
  el('password').value = '';
  port.postMessage({ key, password, remember:el('remember').checked });
};
