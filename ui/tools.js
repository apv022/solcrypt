import { nostrPanel, wireNostr, createNostr } from '/nostr.js';
// The generator, health report and settings screens. Each control calls an action
// (solcrypt.generate, health, settings, change_password, import, export, lock); the generator's
// options are a UI preference kept in localStorage, its output is kept only in memory.
import { html, render, raw } from '/sol.js';
import { healthLabel, durationLabel, isEncryptedExport, isBinaryImport, bytesToBase64, importSummary, exportName, typeOf, scoreOf } from '/lib.js';
import { svg } from '/icons.js';
import { state, hooks, rp, act, fail, copy, confirmBox, askPassword, prefs, lockNow, session } from '/core.js';
import { meterHtml, meter, pwField, wireReveal } from '/gate.js';
import { runsHtml, tileHtml } from '/detail.js';
import { genOptions } from '/edit.js';

const $ = (id) => document.getElementById(id);

const toolBar = (title) => html`<header class="bar t-bar">
  <button class="plain back" type="button" data-t="back" aria-label="Back to the vault"><sol-icon name="back"></sol-icon><span>Vault</span></button>
  <h1 class="tool-title">${title}</h1></header>`;

// ---------- generator ----------

let genSeq = 0;
async function generate() {
  const seq = ++genSeq, alive = session.guard();
  try {
    const g = await rp('generate', genOptions());
    if (!alive() || seq !== genSeq || state.view.kind !== 'generator') return;
    state.gen = g;
    paintGen();
  } catch (e) { if (alive()) fail(e); }
}

function paintGen() {
  const out = $('gen-out');
  if (!out || !state.gen) return;
  render(out, runsHtml(state.gen.password));
  out.classList.remove('pop'); void out.offsetWidth; out.classList.add('pop');
  meter($('gen-meter'), null, state.gen.entropy_bits);
}

function drawGenerator() {
  const o = genOptions();
  const chars = o.mode !== 'words';
  const sw = (k, label, sub = '') => html`<label class="opt"><span class="opt-text">${label}${sub ? html`<small>${sub}</small>` : ''}</span><input type="checkbox" role="switch" data-opt="${k}" ${o[k] ? raw('checked') : ''}></label>`;
  render($('tool'), html`${toolBar('Generator')}
    <div class="t-scroll"><div class="t-col">
      <div class="gen-card">
        <div class="gen-out mono" id="gen-out" aria-live="polite" aria-label="Generated password"></div>
        <div class="meter-wrap">${raw(String(meterHtml()).replace('class="meter"', 'class="meter" id="gen-meter"'))}</div>
        <div class="gen-acts">
          <button type="button" class="primary large" data-t="copy"><sol-icon name="copy"></sol-icon>Copy</button>
          <button type="button" class="large" data-t="regen"><sol-icon name="refresh"></sol-icon>Regenerate</button>
        </div>
      </div>
      <div class="segmented gen-mode" role="group" aria-label="Kind">
        <button type="button" data-mode="chars" aria-pressed="${chars}">Password</button>
        <button type="button" data-mode="words" aria-pressed="${!chars}">Passphrase</button>
      </div>
      <div class="group opts">
        ${chars ? html`
          <div class="opt slider"><span class="opt-text">Length</span><input type="range" min="4" max="128" value="${o.length}" data-opt="length" aria-label="Length"><output class="mono">${o.length}</output></div>
          ${sw('upper', 'Capital letters', 'A–Z')}${sw('lower', 'Small letters', 'a–z')}${sw('digits', 'Digits', '0–9')}${sw('symbols', 'Symbols', '!@#$%^&*')}
          ${sw('avoid_ambiguous', 'Avoid look-alikes', 'No 0 O o 1 l I |')}`
    : html`
          <div class="opt slider"><span class="opt-text">Words</span><input type="range" min="3" max="20" value="${o.words}" data-opt="words" aria-label="Words"><output class="mono">${o.words}</output></div>
          <label class="opt"><span class="opt-text">Separator</span><input class="sep mono" data-opt="separator" value="${o.separator}" maxlength="3" aria-label="Separator" spellcheck="false"></label>
          ${sw('capitalize', 'Capitalize words')}${sw('number', 'Add a number')}`}
      </div>
      <p class="group-footer">${chars ? 'Generated on this device with a cryptographic random source, without modulo bias.' : 'Words from the EFF large wordlist: each adds about 12.9 bits.'} Nothing you generate is saved unless you put it in an item.</p>
    </div></div>`);
  if (state.gen) paintGen(); else generate();
}

function setOpt(k, v) {
  const o = genOptions();
  o[k] = v;
  if (o.mode === 'chars' && !(o.upper || o.lower || o.digits || o.symbols)) { o.lower = true; }
  prefs.set('gen', o);
}

function wireGenerator(root) {
  let slideT = 0;
  root.addEventListener('input', (e) => {
    if (state.view.kind !== 'generator') return;
    const k = e.target.dataset.opt;
    if (!k) return;
    if (e.target.type === 'range') {
      e.target.nextElementSibling.textContent = e.target.value;
      setOpt(k, +e.target.value);
      clearTimeout(slideT); slideT = setTimeout(generate, 60);
    } else if (e.target.type === 'checkbox') {
      setOpt(k, e.target.checked);
      if (!e.target.checked && !['upper', 'lower', 'digits', 'symbols'].some((x) => genOptions()[x])) drawGenerator();
      generate();
    } else { setOpt(k, e.target.value); clearTimeout(slideT); slideT = setTimeout(generate, 150); }
  });
  root.addEventListener('click', (e) => {
    if (state.view.kind !== 'generator') return;
    const m = e.target.closest('[data-mode]');
    if (m) { setOpt('mode', m.dataset.mode); state.gen = null; drawGenerator(); return; }
    const t = e.target.closest('[data-t]');
    if (t?.dataset.t === 'copy' && state.gen) copy(state.gen.password, 'Password');
    if (t?.dataset.t === 'regen') generate();
  });
}

// ---------- health ----------

async function loadHealth() {
  const alive = session.guard();
  let h = null;
  try { h = await rp('health', {}); } catch (e) { if (alive()) fail(e); }
  // Locked or switched meanwhile: the report belongs to another session (and drawing it again
  // would ask again, forever, while locked).
  if (!alive()) return;
  state.health = h;
  if (h && state.view.kind === 'health') drawHealth();
}

function drawHealth() {
  const h = state.health;
  if (!h) {
    render($('tool'), html`${toolBar('Password health')}<div class="t-scroll"><div class="t-col"></div></div>`);
    loadHealth();
    return;
  }
  const rowOf = (id) => state.rows.find((r) => r.id === id);
  const itemRow = (id, sub) => { const r = rowOf(id); return r ? html`<button type="button" class="hrow" data-open="${r.id}">${tileHtml(r, 's')}<span class="hrow-text"><span class="row-title">${r.name}</span><span class="row-sub">${sub || r.user || typeOf(r.type).label}</span></span><sol-icon name="chevron"></sol-icon></button>` : ''; };
  const weak = h.weak || [], reused = h.reused || [], old = h.old || [];
  const score = Math.max(0, Math.min(100, Math.round(h.score ?? 100)));
  const issues = new Set([...weak, ...reused.flat(), ...old]).size;
  render($('tool'), html`${toolBar('Password health')}
    <div class="t-scroll"><div class="t-col">
      <div class="health-hero" data-tone="${score >= 75 ? 'ok' : score >= 50 ? 'warn' : 'bad'}">
        <span class="big-ring" data-var-p="${score}"><svg viewBox="0 0 120 120" aria-hidden="true"><circle class="track" cx="60" cy="60" r="52"/><circle class="prog" cx="60" cy="60" r="52"/></svg><span class="big-n">${score}</span></span>
        <div><h2>${healthLabel(score)}</h2><p>${issues ? `${issues === 1 ? 'One login needs' : issues + ' logins need'} your attention. Change those passwords to make your vault stronger.` : 'No weak, reused or old passwords. Nice.'}</p></div>
      </div>
      <div class="health-tiles">
        <div class="htile" data-tone="${weak.length ? 'bad' : 'ok'}"><span class="htile-n">${weak.length}</span><span>Weak</span></div>
        <div class="htile" data-tone="${reused.length ? 'bad' : 'ok'}"><span class="htile-n">${reused.length}</span><span>Reused</span></div>
        <div class="htile" data-tone="${old.length ? 'warn' : 'ok'}"><span class="htile-n">${old.length}</span><span>Old</span></div>
      </div>
      ${weak.length ? html`<h3 class="group-title">Weak passwords</h3><div class="group hlist">${weak.map((id) => itemRow(id))}</div><p class="group-footer">Easy to guess. Replace them with generated passwords.</p>` : ''}
      ${reused.map((g, i) => html`<h3 class="group-title">${i === 0 ? 'Reused passwords' : ''}</h3><div class="group hlist">${g.map((id) => itemRow(id, `Same password as ${g.length - 1 === 1 ? 'one other item' : g.length - 1 + ' other items'}`))}</div>`)}
      ${reused.length ? html`<p class="group-footer">If one of these sites leaks, the others are open too.</p>` : ''}
      ${old.length ? html`<h3 class="group-title">Old passwords</h3><div class="group hlist">${old.map((id) => itemRow(id, 'Not changed for over a year'))}</div>` : ''}
    </div></div>`);
}

// ---------- settings ----------

const AUTO_LOCK = [1, 5, 15, 30, 60, 240, 0];
const CLIP = [10, 20, 30, 60, 90, 0];

function drawSettings(focus) {
  const st = state.status || {};
  const opt = (vals, cur, unit) => html`${[...new Set([...vals, cur ?? vals[0]])].sort((a, b) => (a || 1e9) - (b || 1e9)).map((v) => html`<option value="${v}" ${v === cur ? raw('selected') : ''}>${durationLabel(v, unit)}</option>`)}`;
  render($('tool'), html`${toolBar('Settings')}
    <div class="t-scroll"><div class="t-col">
      ${st.orphaned ? html`<div class="banner warn-banner">${svg('shield', 18)}<span>${st.orphaned} entries from another vault (set up on another device while offline) can't be read with this vault's key. They are kept, not deleted.</span></div>` : ''}
      ${st.orphaned_keyrings?.length ? html`<h3 class="group-title">Another vault</h3>
      <div class="group">
        <div class="opt"><span class="opt-text">Recover items from another vault<small>With that vault's master password. Its items are copied into this vault; ones already here are skipped.</small></span><button type="button" data-s="recover"><sol-icon name="download"></sol-icon>Recover…</button></div>
      </div>` : ''}
      <h3 class="group-title">Security</h3>
      <div class="group">
        <label class="opt"><span class="opt-text">Lock after<small>Without any use, on every device</small></span><select data-set="auto_lock">${opt(AUTO_LOCK, st.auto_lock ?? 15, 'min')}</select></label>
        <label class="opt"><span class="opt-text">Clear copied secrets<small>Only if the clipboard still holds them</small></span><select data-set="clip_clear">${opt(CLIP, st.clip_clear ?? 30, 's')}</select></label>
        <div class="opt"><span class="opt-text">Lock now<small>Ctrl+L</small></span><button type="button" data-s="lock"><sol-icon name="lock"></sol-icon>Lock</button></div>
      </div>
      ${nostrPanel()}
      <h3 class="group-title">Browser extension</h3>
      <div class="group browser-setup">
        <div class="opt col">
          <label>Browser <select id="ext-browser"><option value="brave">Brave</option><option value="chromium">Chromium</option><option value="chrome">Chrome</option></select></label>
          <label><input type="checkbox" id="desktop-auto"> Automatically refresh the managed folder when the signed Linux app starts after an upgrade</label>
          <small>Choose once for the shared folder. To turn off refresh, clear the box and confirm setup again. Reload the extension or restart Brave or Chromium to activate new files.</small>
          <button type="button" class="primary large" data-s="desktop">Install or update extension</button>
          <small id="desktop-status" role="status"></small>
          <div id="extension-options" hidden>
            <p><b>Already loaded the managed extension?</b> Right-click the SolCrypt toolbar icon and choose Options, or paste this address in a new browser tab.</p>
            <code id="options-address">chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html</code>
            <button type="button" data-s="copy-options">Copy Extension options address</button>
            <p>Choose <b>Test connection</b> there. If the old helper refuses Nostr, click <b>Connect signed helper</b> in Extension options. The switch is available only inside the extension.</p>
          </div>
          <div id="desktop-result" hidden>
            <p>Open <code id="desktop-page"></code> and enable Developer mode if your browser allows it.</p>
            <p><b>First setup or moving an existing copy</b> · Keep it installed. Choose Load unpacked and select this folder. In Home, press Ctrl+H to show hidden folders. Open .solcrypt-extension, select current and click Open.</p>
            <code id="desktop-path"></code>
            <button type="button" data-s="copy-folder">Copy folder path</button>
            <p><b>Already using this folder?</b> Click Reload on the SolCrypt extension card. Check the version and use Extension options → Test connection.</p>
          </div>
          <small>On this Linux desktop, confirm your password here. Then approve the separate local prompt or private SolCrypt document. The document never asks for a password. In KDialog select Approve once, then OK.</small>
        </div>
        <details class="manual-setup">
        <summary>Connection and update help</summary>
        <div class="opt col">
          <strong>Brave and Chromium on Linux</strong>
          <span>Open the browser on this computer. Use <b>Install or update extension</b> above to prepare the managed folder and register the local helper. No terminal or ZIP required.</span>
          <span>For first setup or an older unpacked copy, use <b>Load unpacked</b> once in Developer mode if permitted. Choose <code>~/.solcrypt-extension/current</code>. Keep the existing extension installed.</span>
          <span>When automatic refresh is on, signed app upgrades refresh the files. In <b>Extension options → Check installed app</b>, choose <b>Reload to activate</b> if offered. With refresh off, use the button above after upgrading.</span>
          <span>Use <b>Extension options → Test connection</b>. If an older helper refuses Nostr, finish setup above and choose <b>Connect signed helper</b> in Extension options.</span>
          <small>Remote access cannot register a browser. Open your local SolCrypt app on the browser desktop and confirm the existing vault is paired. Firefox requires a signed XPI for permanent installation.</small>
        </div>
        <details>
        <summary>Advanced manual downloads for other installations</summary>
        <div class="opt col">
          <strong>Manual ZIP alternative</strong>
          <button type="button" data-s="extension" class="tinted"><sol-icon name="download"></sol-icon>Download extension ZIP</button>
          <small id="ext-status" role="status">From this SolCrypt build. Already installed? Skip to Test connection.</small>
          <span>Unzip into a permanent folder. Open <code id="ext-page">brave://extensions</code>, turn on Developer mode, choose <b>Load unpacked</b> and select the folder containing manifest.json. Review the permissions before accepting.</span>
        </div>
        <div class="opt col">
          <details>
            <summary>Standalone Linux helper for developers</summary>
            <span>Skip this if you use the signed SolCrypt app. For a custom build with Go 1.27.5 or newer, extract into a permanent folder and run the displayed command there on the browser desktop only.</span>
            <button type="button" data-s="helper">Download helper source</button>
            <small id="helper-status" role="status"></small>
            <code id="helper-build"></code>
          </details>
          <span>Restart the browser and test again. If Sol is unavailable, start it locally. If the vault is locked, unlock it in SolCrypt.</span>
        </div>
        <div class="opt col">
          <strong>Check save and fill</strong>
          <span>Sign in to a trusted HTTPS test site with a test account. Choose <b>Save</b> in the SolCrypt prompt and check the new item in your vault. Sign out, return to the login form and choose the saved login from the SolCrypt field icon.</span>
        </div>
        </details>
        </details>
      </div>
      <h3 class="group-title">Master password</h3>
      <form class="group pwchange" id="pwchange" autocomplete="off">
        <div class="opt col">${pwField('old', 'Current master password')}</div>
        <div class="opt col">${pwField('new', 'New master password', { auto: 'new-password' })}${meterHtml()}</div>
        <div class="opt col">${pwField('new2', 'Confirm new master password', { auto: 'new-password' })}</div>
        <div class="opt"><p class="form-err" role="alert"></p><button type="submit" class="tinted">Change password</button></div>
      </form>
      <p class="group-footer">Your items are not re-encrypted: the vault key is wrapped again with the new password, on every device. Anyone who knew the old password and copied your data before can still read what it held then.</p>
      <h3 class="group-title" id="import-title">Import</h3>
      <div class="group">
        <label class="opt"><span class="opt-text">From</span><select id="imp-format">
          <option value="auto">Detect automatically</option><option value="bitwarden_json">Bitwarden (JSON)</option><option value="bitwarden_csv">Bitwarden (CSV)</option>
          <option value="chrome_csv">Chrome, Edge, Brave (CSV)</option><option value="firefox_csv">Firefox (CSV)</option><option value="1password_csv">1Password (CSV)</option>
          <option value="keepass_csv">KeePass, KeePassXC (CSV)</option><option value="lastpass_csv">LastPass (CSV)</option><option value="protonpass_json">Proton Pass (.zip or .csv)</option><option value="raypass_json">SolCrypt (JSON)</option><option value="raypass_encrypted">SolCrypt (encrypted)</option></select></label>
        <div class="opt"><span class="opt-text">File<small id="imp-name">JSON, CSV or zip exported from your old password manager</small></span><button type="button" data-s="pick"><sol-icon name="upload"></sol-icon>Choose file…</button></div>
        <input type="file" id="imp-file" accept=".json,.csv,.txt,.zip,application/json,text/csv,application/zip" hidden>
      </div>
      <h3 class="group-title">Export</h3>
      <div class="group">
        <div class="opt"><span class="opt-text">Format</span><div class="segmented" role="group" aria-label="Export format">
          <button type="button" data-exp="encrypted" aria-pressed="true">Encrypted</button><button type="button" data-exp="json" aria-pressed="false">JSON</button><button type="button" data-exp="csv" aria-pressed="false">CSV</button></div></div>
        <div class="opt"><span class="opt-text" id="exp-note">Protected with a password you choose. Import it into SolCrypt on any device.</span><button type="button" data-s="export"><sol-icon name="download"></sol-icon>Export…</button></div>
      </div>
      <h3 class="group-title">Keyboard</h3>
      <div class="group keys">
        ${[['/', 'Search'], ['↑ ↓', 'Move through the list'], ['Ctrl C', 'Copy the password'], ['Ctrl Shift C', 'Copy the username'], ['Ctrl Alt C', 'Copy the one-time code'], ['N', 'New item'], ['E', 'Edit the item'], ['Ctrl L', 'Lock']].map(([k, d]) => html`<div class="opt"><span class="opt-text">${d}</span><span class="kbd">${k.split(' ').map((x) => html`<kbd>${x}</kbd>`)}</span></div>`)}
      </div>
      <h3 class="group-title">Vault</h3>
      <div class="group">
        <div class="opt"><span class="opt-text">Items</span><span id="settings-items" class="row-value">${state.loaded ? state.rows.length : "…"}</span></div>
        <div class="opt"><span class="opt-text">In Trash</span><span id="settings-trash" class="row-value">${state.loaded ? state.trash.length : "…"}</span></div>
        <div class="opt"><span class="opt-text">Key derivation</span><span class="row-value">PBKDF2-SHA256, ${Number(st.kdf_iter || 600000).toLocaleString('en')} rounds</span></div>
        <div class="opt"><span class="opt-text">Encryption</span><span class="row-value">AES-256-GCM</span></div>
      </div>
    </div></div>`);
  const f = $('pwchange');
  updateBrowserGuide();
  wireReveal(f);
  const m = f.querySelector('.meter');
  f.elements.new.addEventListener('input', () => meter(m, f.elements.new.value));
  if (focus === 'nostr-create') createNostr();
  if (focus === 'import') queueMicrotask(() => $('import-title').scrollIntoView({ block: 'start' }));
}

let expFormat = 'encrypted';
const EXP_NOTES = {
  encrypted: 'Protected with a password you choose. Import it into SolCrypt on any device.',
  json: 'Not encrypted: everything, passwords included, in plain text. Delete the file when you are done.',
  csv: 'Not encrypted: logins as a spreadsheet other password managers can import. Delete the file when you are done.',
};

async function doExport() {
  const alive = session.guard();
  let password;
  if (expFormat === 'encrypted') {
    password = await askPassword('Export password', 'Choose a password for the export file. You need it to import the file again.', 'Export', { confirm: true });
    if (password === null) return;
    if (!password) { hooks.toast('Choose a password for the export', 'error'); return; }
  } else if (!await confirmBox('Export without encryption?', 'The file will hold all your passwords in plain text. Anyone who gets it can read them.', 'Export', { danger: true })) return;
  if (!alive()) return;
  try {
    const r = await rp('export', expFormat === 'encrypted' ? { format: expFormat, password } : { format: expFormat });
    if (!alive()) return; // locked meanwhile: no file of a closed vault
    const blob = new Blob([r.data], { type: expFormat === 'csv' ? 'text/csv' : 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = r.filename || exportName(expFormat); a.className = 'offscreen';
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    hooks.toast('Exported');
  } catch (e) { if (alive()) fail(e); }
}

async function doImport(file) {
  // Binary files (Proton Pass's zip) go as base64; text formats as text.
  const bytes = new Uint8Array(await file.arrayBuffer());
  const binary = isBinaryImport(bytes);
  const data = binary ? bytesToBase64(bytes) : new TextDecoder().decode(bytes);
  let format = $('imp-format').value;
  // One picker entry for both Proton Pass files: a text file that isn't JSON or PGP is the CSV.
  if (format === 'protonpass_json' && !binary && !data.trimStart().startsWith('{') && !data.trimStart().startsWith('-----BEGIN PGP')) format = 'protonpass_csv';
  const args = binary ? { format, data, encoding: 'base64' } : { format, data };
  if (format === 'raypass_encrypted' || (format === 'auto' && isEncryptedExport(data))) {
    const pw = await askPassword('Encrypted export', `Enter the password of ${file.name}.`, 'Import');
    if (pw === null) return;
    args.password = pw;
  }
  try {
    const r = await rp('import', args);
    hooks.toast(importSummary(r));
    await hooks.refresh();
  } catch (e) { fail(e); }
}

/** solcrypt.recover: the orphaned vault's items into this one, with that vault's password. */
async function doRecover() {
  const pw = await askPassword('Recover items from another vault',
    'Enter the master password of the other vault: the one set up on another device while it was offline.', 'Recover');
  if (pw === null) return;
  try {
    const r = await rp('recover', { password: pw });
    hooks.toast(r.recovered ? `Recovered ${r.recovered} item${r.recovered === 1 ? '' : 's'}${r.skipped ? `, ${r.skipped} already here` : ''}` : 'Nothing new to recover');
    await hooks.refresh();
  } catch (e) {
    if (e?.code === 'unauthorized') hooks.toast('That is not the other vault\'s password.', 'error'); else fail(e);
  }
}

async function changePassword(f) {
  const err = f.querySelector('.form-err');
  err.textContent = '';
  const old = f.elements.old.value, nw = f.elements.new.value;
  if (!old) { f.elements.old.focus(); return; }
  if (nw.length < 8 || scoreOf(meter(f.querySelector('.meter'), nw).bits) < 2) { err.textContent = 'Choose a stronger new password.'; f.elements.new.focus(); return; }
  if (nw !== f.elements.new2.value) { err.textContent = 'The new passwords do not match.'; f.elements.new2.focus(); return; }
  const btn = f.querySelector('[type=submit]');
  btn.disabled = true; btn.textContent = 'Changing…';
  try {
    await rp('change_password', { old, new: nw });
    for (const n of ['old', 'new', 'new2']) f.elements[n].value = '';
    meter(f.querySelector('.meter'), '');
    hooks.toast('Master password changed');
  } catch (e) {
    err.textContent = e?.code === 'unauthorized' ? 'The current password is wrong.' : e?.message || String(e);
  } finally { btn.disabled = false; btn.textContent = 'Change password'; }
}

function localDesktop() {
  return window.top === window && location.protocol === 'http:' &&
    location.hostname === 'solcrypt.localhost' && !!location.port && /Linux/.test(navigator.platform) && !/Android/.test(navigator.userAgent);
}

async function desktopSetup(button) {
  const alive = session.guard(), select = $('ext-browser'), browser = select.value;
  const status = $('desktop-status');
  if (!localDesktop() || !['brave','chromium'].includes(browser)) return;
  button.disabled = select.disabled = $('desktop-auto').disabled = true;
  $('desktop-result').hidden = true;
  const help = {
    desktop_session: 'Open the unlocked app on the same Linux desktop. Check that Sol is running in your graphical session with the standard configuration folder.',
    desktop_app: 'Check that Sol and the signed SolCrypt app are installed locally with safe ownership and permissions.',
    desktop_profile: 'Open the selected browser once. Its standard profile folder must belong to you and must not be linked or writable by others.',
    desktop_bundle: 'The embedded extension failed validation. Update the signed SolCrypt app.',
    desktop_consent: 'Desktop confirmation was cancelled or timed out. Check that local HTML files open in a browser and retry. Approve the separate window within 45 seconds.',
    desktop_helper: 'Automatic refresh requires the signed Sol Apps installation without a separate bundled helper. Check your installation or retry with automatic refresh off.',
    desktop_updater: 'Could not register the update helper. Check write access to the selected browser profile. A conflicting update registration must be reviewed separately and was preserved.',
    desktop_registration: 'Could not register the helpers. Check the local Sol connection and use Test connection in extension options. Conflicting registrations are never overwritten.',
    desktop_permission: 'Could not write to the private extension folder. Check permissions, free space and other updates in progress.',
    desktop_validation: 'The managed folder failed validation or contains a newer version. Existing files were preserved.',
    unauthorized: 'Check your master password and try again.',
    forbidden: 'Setup expired or the local owner check failed. Reopen Settings on this computer and retry.',
    dialog: 'No local confirmation tool found. Use your graphical package manager to install xdg-utils if needed, then retry. KDialog and Zenity are optional.',
  };
  const request = async mode => {
    const response = await fetch('/desktop-ticket', {method:'POST', mode:'same-origin', credentials:'omit',
      redirect:'error', cache:'no-store', headers:{'X-SolCrypt-Desktop':mode}});
    if (!response.ok) throw new Error(response.status === 503 ? 'dialog' : 'forbidden');
    return response;
  };
  status.textContent = 'Checking desktop confirmation…';
  try {
    await request('check');
    if (!alive() || !button.isConnected) return;
    status.textContent = '';
    const automatic = $('desktop-auto').checked;
    const password = await askPassword('Prepare extension for ' + (browser === 'brave' ? 'Brave' : 'Chromium'),
      'Automatic refresh will be ' + (automatic ? 'on' : 'off') + '. Confirm your master password, then approve the separate desktop prompt.', 'Continue');
    if (!password || !alive() || !button.isConnected) return;
    status.textContent = 'Waiting for desktop confirmation…';
    const response = await request('prepare');
    if (!alive() || !button.isConnected) return;
    const result = await rp('desktop_extension', {browser, automatic, password, ticket:await response.text()});
    if (!alive() || !button.isConnected) return;
    $('desktop-path').textContent = result.path;
    $('desktop-page').textContent = $('ext-page').textContent;
    $('desktop-result').hidden = false;
    status.textContent = result.version + ' ready on disk. Automatic refresh ' + (automatic ? 'on' : 'off') + '. Activate in Brave or Chromium by reloading SolCrypt. For a legacy helper, choose Connect signed helper in Extension options.';
  } catch (e) {
    if (alive()) status.textContent = Object.hasOwn(help,e?.message) ? help[e.message] :
      Object.hasOwn(help,e?.code) ? help[e.code] : 'Could not reach desktop setup. Check the local Sol app and reopen Settings.';
  } finally {
    button.disabled = select.disabled = false;
    if (button.isConnected) $('desktop-auto').disabled = false;
  }
}
function updateBrowserGuide() {
  const browser = $('ext-browser').value;
  $('desktop-result').hidden = true;
  document.querySelector('[data-s=desktop]').disabled = !localDesktop() || browser === 'chrome';
  $('desktop-status').textContent = !localDesktop() ? 'Open the local SolCrypt app on your Linux browser desktop. Remote setup is unavailable.' :
    browser === 'chrome' ? 'Use your approved Chrome distribution.' : 'Use this installed SolCrypt version. Your browser settings stay in your profile.';
  const box = $('desktop-auto'), output = $('desktop-status');
  box.disabled = !localDesktop() || browser === 'chrome';
  $('extension-options').hidden = box.disabled;
  if (!box.disabled) {
    const alive = session.guard(), initial = output.textContent;
    let changed = false;
    box.onchange = () => { changed = true; };
    fetch('/desktop-ticket', {method:'POST', mode:'same-origin', credentials:'omit', redirect:'error',
      cache:'no-store', headers:{'X-SolCrypt-Desktop':'check'}}).then(r=>{
      if (!alive() || !box.isConnected || changed || output.textContent !== initial || browser !== $('ext-browser').value) return;
      const info = r.headers.get('X-SolCrypt-Folder');
      if (info === 'invalid') output.textContent = 'Managed folder validation failed. Existing files were preserved.';
      const m = /^(\d+\.\d+\.\d+) (on|off)$/.exec(info || '');
      if (!m) return;
      box.checked = m[2] === 'on';
      output.textContent = 'Managed folder ' + m[1] + ' on disk. Automatic refresh ' + m[2] + '. Check the active version in Extension options.';
    }).catch(()=>{});
  }
  const build = $('helper-build');
  if (build.dataset.version) build.textContent = 'GOWORK=off go build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=' + build.dataset.version + '" -o solcrypt-native . && ./solcrypt-native register ' + browser;
  $('ext-page').textContent = browser === 'brave' ? 'brave://extensions' : 'chrome://extensions';

}

async function downloadExtension(button) {
  const helper = button.dataset.s === 'helper';
  const status = $(helper ? 'helper-status' : 'ext-status');
  button.disabled = true;
  status.textContent = 'Checking the ZIP…';
  try {
    if (!globalThis.crypto?.subtle) {
      status.textContent = 'Open SolCrypt over HTTPS or on localhost to verify the download.';
      return;
    }
    const r = await rp('browser_extension', helper ? { helper_source: true } : {});
    const bytes = Uint8Array.from(atob(r.data), (c) => c.charCodeAt(0));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    const hex = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
    if (!button.isConnected) return;
    if (!bytes.length || hex !== r.sha256 || !/^\d+\.\d+\.\d+$/.test(r.version)) {
      status.textContent = 'Verification failed. No file was downloaded.';
      return;
    }
    const a = document.createElement('a');
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/zip' }));
    a.href = url;
    a.download = helper ? 'solcrypt-native-' + r.version + '-source.zip' : 'solcrypt-extension-' + r.version + '-chrome.zip';
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (helper) {
      $('helper-build').dataset.version = r.version;
      updateBrowserGuide();
    }
    status.textContent = 'Version ' + r.version + ' · SHA-256 checked · ' + hex;
  } catch {
    status.textContent = 'Could not verify the matching ZIP. Check your Sol connection and try again.';
  } finally {
    button.disabled = false;
  }
}

function wireSettings(root) {
  wireNostr(root);
  root.addEventListener('change', async (e) => {
    if (state.view.kind !== 'settings') return;
    if (e.target.id === 'ext-browser') updateBrowserGuide();
    const k = e.target.dataset.set;
    if (k) {
      const r = await act('settings', { [k]: +e.target.value });
      if (r) { state.status = { ...state.status, ...r }; hooks.toast('Saved'); }
      return;
    }
    if (e.target.id === 'imp-file' && e.target.files[0]) {
      const file = e.target.files[0];
      $('imp-name').textContent = file.name;
      await doImport(file);
      e.target.value = '';
    }
  });
  root.addEventListener('click', (e) => {
    if (state.view.kind !== 'settings') return;
    const x = e.target.closest('[data-exp]');
    if (x) {
      expFormat = x.dataset.exp;
      for (const b of root.querySelectorAll('[data-exp]')) b.setAttribute('aria-pressed', String(b === x));
      $('exp-note').textContent = EXP_NOTES[expFormat];
      return;
    }
    const s = e.target.closest('[data-s]');
    if (!s) return;
    if (s.dataset.s === 'desktop' && e.isTrusted && document.hasFocus() && navigator.userActivation?.isActive) desktopSetup(s);
    if (s.dataset.s === 'copy-options' && e.isTrusted && localDesktop() && !$('extension-options').hidden) {
      copy('chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html', 'Extension options address', {secret:false});
    }
    if (s.dataset.s === 'copy-folder') copy($('desktop-path').textContent, 'Folder path', {secret:false});
    if (s.dataset.s === 'extension' || s.dataset.s === 'helper') downloadExtension(s);
    if (s.dataset.s === 'lock') lockNow();
    if (s.dataset.s === 'pick') $('imp-file').click();
    if (s.dataset.s === 'export') doExport();
    if (s.dataset.s === 'recover') doRecover();
  });
  root.addEventListener('submit', (e) => { if (e.target.id === 'pwchange') { e.preventDefault(); changePassword(e.target); } });
}

// ---------- entry points ----------

/** Paints the tool for state.view (generator, health, settings). */
export function drawTool(focus) {
  const k = state.view.kind;
  if (k === 'generator') drawGenerator();
  else if (k === 'health') drawHealth();
  else if (k === 'settings') { expFormat = 'encrypted'; drawSettings(focus); }
}

/** Reloads the health report (after a change) and repaints if it is on screen. */
export const refreshHealth = loadHealth;

/** Wires the tool pane once. */
export function wireTools() {
  const root = $('tool');
  wireGenerator(root);
  wireSettings(root);
  root.addEventListener('click', (e) => {
    const o = e.target.closest('[data-open]');
    if (o) hooks.openItem(o.dataset.open);
    if (e.target.closest('[data-t="back"]')) hooks.back();
  });
}
