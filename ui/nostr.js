import { html, render } from '/sol.js';
import { act, askPassword, copy, session, state, dialog, hooks } from '/core.js';

// What a website may do again without asking. None of it signs anything.
const RULES = {
  'public key login retries': 'Public key only for the approved page',
  'share public key': 'May read this public key again. It can’t sign with it',
  'read order messages': 'May read order messages to this identity, and no others',
};

export const nostrPanel = () => html`
  <h3 class="group-title">Nostr</h3>
  <div class="group">
    <div class="opt"><span class="opt-text">Signing identities
      <small>Use a separate encrypted backup for each identity. Vault exports exclude them.
      The current browser extension opens a separate SolCrypt approval window. For a bunker or older extension, open Review within 60 seconds.</small></span>
      <button data-n="review">Review</button></div>
    <div class="opt"><button data-n="create">Create Nostr identity</button>
      <button data-n="restore">Restore backup</button>
      <input hidden id="nostr-file" type="file"></div>
    <div id="nostr-review"></div>
  </div>`;

export function wireNostr(root) {
  root.addEventListener('click', e => {
    const button = e.target.closest('[data-n]');
    if (!button || !e.isTrusted) return;
    if (button.dataset.n === 'restore') document.getElementById('nostr-file').click();
    else run(button.dataset.n, button.dataset);
  });
  root.addEventListener('change', e => {
    if (e.target.id !== 'nostr-file') return;
    const file = e.target.files[0];
    e.target.value = '';
    if (file && file.size <= 8192) run('restore', {}, file);
  });
}

export async function showIdentity(hex) {
  const k = state.identities.find(x => x.Hex === hex);
  if (!k || state.edit) return;
  const alive = session.guard();
  const choice = await dialog('Nostr identity', html`
    <div class="nostr-public">
      <p>${k.Npub}</p><button data-public="Npub">Copy npub</button>
      <p>${k.Hex}</p><button data-public="Hex">Copy hex</button>
      <p>Only public keys are shown. Save a separate encrypted backup for recovery.</p>
      <button data-choice="backup">Encrypted backup</button>
      <button data-choice="review">Manage connections</button>
      <button data-choice="done">Done</button>
    </div>`, (d, done) => {
      d.dataset.signer = hex;
      d.addEventListener('click', e => {
        if (!alive() || !state.identities.some(x => x.Hex === hex)) return;
        const field = e.target.dataset.public;
        if (field === 'Npub' || field === 'Hex') copy(k[field], 'Public key', {secret:false});
        if (e.isTrusted && e.target.dataset.choice) done(e.target.dataset.choice);
      });
    });
  if (!alive() || !state.identities.some(x => x.Hex === hex)) return;
  if (choice === 'backup') await run('backup', {key:hex});
  if (choice === 'review') {
    hooks.go({kind:'settings'});
    await run('review', {});
    document.getElementById('nostr-review')?.scrollIntoView({block:'start'});
  }
}

export function createNostr() {
  return run('create', {});
}

async function run(op, { key, client, token }, file) {
  const alive = session.guard();
  const panel = document.getElementById('nostr-review');
  if (!panel && op !== 'backup') return;
  if (op === 'copy') return copy(key, 'Public key', { secret: false });
  let pairing = '', created = '';
  if (op !== 'review') {
    const args = { op, key, token, client };
    if (file) args.backup = await file.text();
    if (!alive()) return;
    if (op === 'backup' || op === 'restore') {
      args.passphrase = await askPassword('Encrypted Nostr backup',
        op === 'backup' ? 'Anyone with the file and passphrase can sign as you. Use a distinct passphrase of at least 12 characters.' :
        'Enter the backup passphrase.', 'Continue', { confirm: op === 'backup' });
      if (!alive() || !args.passphrase) return;
    }
    if (op !== 'deny') {
      args.password = await askPassword('Confirm Nostr ' + op, 'Enter your vault master password.', 'Confirm');
      if (!alive() || !args.password) return;
    }
    const out = await act('nostr', args);
    if (!alive() || !out) return;
    if (op === 'create' || op === 'restore') hooks.refresh();
    if (op === 'create') created = out.Hex;
    if (op === 'bunker') pairing = out;
    if (op === 'backup') {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([JSON.stringify(out)], { type: 'application/json' }));
      link.download = 'nostr-' + key.slice(0, 12) + '.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      return;
    }
  }
  const r = await act('nostr', { op: 'review' });
  if (!alive() || !r || !panel.isConnected) return;
  if (created) r.Keys?.sort((a, b) => Number(b.Hex === created) - Number(a.Hex === created));
  const p = r.Pending;
  render(panel, html`
    ${pairing ? html`<p>Private pairing link · use once and keep secret<br>${pairing}</p>` : ''}
    ${r.Listening ? html`<p>Bunker · ${r.Remote || 'Waiting for client'}</p>
      <button data-n="stop">Stop session</button>
      ${r.Remote ? html`<button data-n="revoke" data-client="${r.Remote}">Block remote client</button>` : ''}` :
      html`<p>Start a 10-minute connection to relay.nip46.com. Approving a connection shares the chosen public key.</p>
      <button data-n="bunker">Start bunker</button>`}
    ${p ? html`<section class="opt-text">
      <strong>${p.Client}</strong><p>${p.Method} · one request only</p>
      ${p.Event?.kind === 0 ? html`<strong>Replace your public profile</strong>
        <p>Omitted fields may disappear. Links and NIP-05 are unverified.</p>
        ${JSON.parse(p.Event.content).lud16 ? html`<p>Public Lightning address (lud16). Unverified. No payment is authorized.</p>` : ''}
        <pre dir="ltr">${JSON.stringify(JSON.parse(p.Event.content), null, 2)}</pre>` : ''}
      <pre dir="ltr">${JSON.stringify(p.Event, null, 2)}</pre>
      <button data-n="deny" data-token="${p.Token}">Deny</button>
      <button data-n="revoke" data-client="${p.Client}">Block client</button>
    </section>` : html`<p>No pending request</p>`}
    ${(r.Keys || []).map(k => html`<section class="opt-text">
      ${created === k.Hex ? html`<p><strong>Nostr identity created</strong></p><p>Already encrypted in your vault. Save a separate passphrase-encrypted backup below for portable recovery. In Amethyst on the same profile as your unlocked Android vault, choose local signer and select SolCrypt.</p>` : ''}
      <p>${k.Npub}</p><button data-n="copy" data-key="${k.Npub}">Copy npub</button>
      <p>${k.Hex}</p><button data-n="copy" data-key="${k.Hex}">Copy hex</button>
      <button data-n="backup" data-key="${k.Hex}">Encrypted backup</button>
      ${p ? html`<button data-n="approve" data-token="${p.Token}" data-key="${k.Hex}">Approve once with this key</button>` : ''}
    </section>`)}
    ${(r.Rules || []).map(rule => html`<section class="opt-text">
      <strong>${rule.Client}</strong><p>${rule.Scope} · ${RULES[rule.Scope] ? RULES[rule.Scope] + ' · ' + rule.Preferred : rule.Muted ? 'Denied for all identities' : 'Confirm every time with pinned identity ' + rule.Preferred}</p>
      <p>Until lock or ${new Date(rule.Until).toLocaleTimeString()}</p>
      <button data-n="forget" data-client="${rule.Client}" data-key="${rule.Scope}">Reset to ask</button>
    </section>`)}
    ${(r.Recent || []).map(c => html`<p>Recently approved once · ${c}</p>
      <button data-n="revoke" data-client="${c}">Block future requests</button>`)}
    ${(r.Blocked || []).map(c => html`<p>Blocked · ${c}</p>`)}
  `);
  if (created) panel.scrollIntoView({ block: 'start' });
}
