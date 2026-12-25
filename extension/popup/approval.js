// The background binds this port to one newly created extension tab.
// The website never receives the ticket, review state or password.
'use strict';
const el = id => document.getElementById(id);
const port = chrome.runtime.connect({ name: 'nostr-review' });
port.onDisconnect.addListener(() => { el('password').value = ''; window.close(); });
let sharing = false, reading = false;
port.onMessage.addListener(m => {
  if (m.done) finished();
  else ask(m);
});
// The window stays a moment: a site's one action is often two requests.
function finished() {
  el('operation').textContent = 'Approved';
  for (const e of document.body.children) if (!['HEADER','H1','SCRIPT'].includes(e.tagName)) e.hidden = true;
}
function ask({ v, client, method, event, review, raw, keys, preferred, unlocked, more }) {
  el('reauth').hidden = unlocked === true;
  sharing = v === 2 && method === 'get_public_key';
  reading = v === 2 && method === 'nip44_decrypt';
  el('share').hidden = el('once').hidden = !sharing;
  el('read').hidden = !reading;
  el('pin').hidden = sharing || method.startsWith('nip44_');
  if (sharing) el('allow').textContent = 'Share and remember';
  if (reading) el('allow').textContent = 'Let it read this';
  const profile = event?.kind === 0;
  el('operation').textContent = review ? review.Title : !event ? 'Share your public key?' : ({
    0:'Replace your public profile?', 1:'Sign a public note?', 7:'Publish a reaction?',
    3:'Replace your public follow list?', 6:'Repost a signed public note?',
    10002:'Replace your public relay list?',
    1111:'Publish a public comment?', 30023:'Publish or replace a public article?',
  })[event.kind] || 'Unsupported request';
  el('origin').textContent = client;
  el('method').textContent = method + (event ? ' · kind ' + event.kind : '') + (sharing ? '' : ' · one request only');
  el('warning').textContent = profile ? 'Omitted fields may disappear. Links, NIP-05 and Lightning addresses are unverified. No payment is authorized.' :
    'Deny unexpected requests, even from familiar sites.';
  if (more > 0) {
    el('waiting').hidden = false;
    el('waiting').textContent = more + (more > 1 ? ' more requests' : ' more request') + ' from this page after this one. Deny stops ' + (more > 1 ? 'them all.' : 'both.');
  }
  // Every value here came from the site. The vault checked it and put it into words.
  for (const line of review?.Lines || []) {
    const p = document.createElement('p');
    p.textContent = line;
    el('words').append(p);
    el('words').hidden = false;
  }
  if (preferred && v !== 2) el('method').textContent += ' · pinned identity';
  if (event?.kind === 3 || event?.kind === 10002) {
    const follows = event.kind === 3;
    const count = event.tags.filter(t => t[0] === (follows ? 'p' : 'r')).length;
    const list = follows ? 'follows' : 'relays';
    el('warning').textContent = (count ? count + ' ' + list + '. Omitted entries will be removed.' :
      'Empty list. This removes all public ' + list + '.') +
      (follows ? ' Names are unverified.' : ' Read and write describe your usage. Unmarked relays mean both. No connection is made.');
  }
  if (event?.kind === 6) {
    const note = JSON.parse(event.content);
    el('warning').textContent = 'Republish this signed note by ' + note.pubkey + '?';
    if (event.tags.some(t => t[0] === 'e' && t.length === 2)) el('warning').textContent += ' Missing NIP-18 relay hint. Some clients may not find the original.';
  }
  if (raw) {
    el('whole').hidden = false;
    el('event').textContent = raw;
  }
  if (event) {
    el('whole').hidden = false;
    el('whole').open = !review;
    el('event').textContent = (profile || event.kind === 6 ? JSON.stringify(JSON.parse(event.content), null, 2) + '\n\n' : '') + JSON.stringify(event, null, 2);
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
  // Avoid a click intended for the page landing on an instantly actionable popup.
  if (keys.length) setTimeout(() => { el('allow').disabled = el('once').disabled = false; }, 600);
  if (!keys.length) el('status').textContent = 'No matching identity in this vault.';
}
el('mute').onclick = e => {
  if (e.isTrusted && document.hasFocus()) port.postMessage({mute:true});
};
el('deny').onclick = e => { if (e.isTrusted) window.close(); };
el('once').onclick = approve;
el('allow').onclick = approve;
function approve(e) {
  if (!e.isTrusted || !navigator.userActivation.isActive || !document.hasFocus() || el('allow').disabled) return;
  const key = document.querySelector('input[name=identity]:checked')?.value;
  const password = el('password').value;
  if (!key || !password && !el('reauth').hidden) {
    el('status').textContent = 'Choose a public identity and enter your master password.';
    return;
  }
  el('allow').disabled = true;
  el('password').value = '';
  el('once').disabled = true;
  port.postMessage({ key, password, remember:!el('pin').hidden && el('remember').checked,
    grant:sharing && e.currentTarget === el('allow') ? 'share' : reading && el('always').checked ? 'read' : '' });
}
