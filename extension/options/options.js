import { lastRequest } from '../lib/signer-status.js';
// Test the connection from the extension itself. Registration stays local
// and uses the helper’s built-in extension allowlist.
const $ = (id) => document.getElementById(id);
$('cmd').textContent = 'solcrypt-native install';

function setStatus(kind, text) {
  $('dot').className = 'dot ' + kind;
  $('status-text').textContent = text;
}

lastRequest($('last-request'));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'session' && changes.nostrLast) lastRequest($('last-request'));
});

async function test() {
  setStatus('', 'Testing…');
  $('signer-capability').textContent = 'Nostr helper support unconfirmed.';
  $('facts').classList.add('hidden');
  let r;
  try {
    r = await chrome.runtime.sendMessage({ type: 'ext.ping' });
  } catch (e) {
    setStatus('bad', String(e?.message || e));
    return;
  }
  if (!r?.ok) {
    const missing = r?.error?.code === 'host_missing';
    setStatus('bad', missing ? 'The native host is not installed for this browser (see below).' : r?.error?.message || 'failed');
    return;
  }
  $('facts').classList.remove('hidden');
  $('f-host').textContent = `${r.host.host} ${r.host.version}`;
  $('signer-capability').textContent = r.host.nostr_popup === true ?
    'The connected helper accepts Nostr approval requests. A matching identity and an unlocked local vault are still required.' :
    'This helper does not report Nostr support. Older helpers can connect for passwords and still refuse login. If requests fail, prepare the managed folder in local Settings and choose Connect signed helper below.';
  if (!$('signed-helper').hidden) {
    const connected = r.signedChannel && r.host.nostr_popup === true && r.host.version === chrome.runtime.getManifest().version;
    $('channel').hidden = connected;
    $('channel-status').textContent = connected ?
      'Signed helper active · ' + r.host.version + '. The old registration was preserved. Reload your Nostr site and retry login.' :
      r.signedChannel ? 'The signed helper is selected but its version or capabilities differ. Check installed app below.' :
      'Using the original registration. If it refuses Nostr, connect the signed helper below. Options will close during reload. Reopen Options if it stays closed.';
  }
  $('f-sol').textContent = r.host.sol || 'not found';
  if (r.error) {
    $('f-vault').textContent = r.error.message;
    setStatus('warn', r.error.code === 'unavailable' ? 'Host installed, but Sol is not running.' : 'Host installed, SolCrypt answered with an error.');
    return;
  }
  const st = r.status || {};
  $('f-vault').textContent = !st.initialized ? 'not set up yet' : st.locked ? `locked · ${st.items ?? '?'} items` : `unlocked · ${st.items ?? '?'} items`;
  setStatus('ok', st.locked ? 'Connected. Unlock SolCrypt before Nostr login.' :
    'Connected to SolCrypt. Check Nostr sign-in below for requests.');
}

$('test').addEventListener('click', test);
$('web').addEventListener('click', () => chrome.tabs.create({ url: 'http://solcrypt.localhost:7777/' }));

// A fresh one-shot process resolves the current signed desktop installation.
// No runtime message handler, content script, page or vault action proxies this.
if (location.href === 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html' &&
    window === top && navigator.platform.startsWith('Linux')) {
  $('updates').hidden = false;
  $('signed-helper').hidden = false;
  const every=$('every');
  chrome.storage.local.get('passwordEveryTime').then(x=>{
    every.checked=x.passwordEveryTime === true;
    every.disabled=false;
  });
  every.onchange=async e=>{
    if (!e.isTrusted || !document.hasFocus()) return;
    every.disabled=true;
    try { await chrome.storage.local.set({passwordEveryTime:every.checked}); }
    catch { every.checked=!every.checked; }
    every.disabled=false;
  };
  chrome.storage.local.get('signedChannel').then(x => { if (x.signedChannel === true) test(); });
  const version = chrome.runtime.getManifest().version;
  const status = $('update-status');
  const check = $('check-update');
  const apply = $('apply-update');
  $('channel').onclick = async e => {
    if (!e.isTrusted || !navigator.userActivation.isActive || !document.hasFocus()) return;
    const button = $('channel'), feedback = $('channel-status');
    if (button.disabled) return;
    button.disabled = true;
    feedback.textContent = 'Checking the managed folder…';
    let failure = 'This copy is not running from the managed folder. In brave://extensions or chrome://extensions choose Load unpacked once and select ~/.solcrypt-extension/current. Keep the existing extension installed.';
    try {
      const receipt = await (await fetch(chrome.runtime.getURL('solcrypt-managed.json'), {cache:'no-store'})).json();
      if (!/^[a-f0-9]{64}$/.test(receipt.Token)) throw Error();
      failure = 'Running and managed versions differ. Choose Check installed app below and reload the extension.';
      if (receipt.Version !== version) throw Error();
      failure = 'Managed folder not verified. On this computer use SolCrypt Settings → Browser extension → Install or update extension, then reload the extension.';
      const check = await chrome.runtime.sendNativeMessage('app.solcrypt.update',
        {request:['check',receipt.Token,version,'']});
      if (check?.version !== version || check.status !== 'current') throw Error();
      failure = 'No matching parallel helper. Test connection above. If the original helper already supports Nostr, no switch is needed. Otherwise check registration in local SolCrypt Settings.';
      const ping = await chrome.runtime.sendNativeMessage('app.solcrypt.channel',{id:1, action:'ping'});
      if (!ping?.ok || ping.result?.host !== 'solcrypt-native' || ping.result.version !== version || ping.result.nostr_popup !== true) throw Error();
      failure = 'Could not finish switching. Reload the extension and test the connection.';
      await chrome.storage.local.set({signedChannel:true, helperReturnAt:Date.now()});
      feedback.textContent = 'Signed helper verified. Reloading the extension…';
      chrome.runtime.reload();
    } catch {
      feedback.textContent = failure;
      button.disabled = false;
    }
  };
  const activate=$('activate');
  activate.onclick=e=>{
    if(e.isTrusted && document.hasFocus() && navigator.userActivation.isActive && !activate.hidden) chrome.runtime.reload();
  };
  let available = '';
  status.textContent = 'Running ' + version + '. Choose Check installed app first. Update is enabled only for a newer verified package.';
  async function update(e) {
    if (!e.isTrusted || !navigator.userActivation.isActive || !document.hasFocus()) return;
    const install = e.currentTarget === apply;
    if (check.disabled || (install && !available)) return;
    const target = install ? available : '';
    available = '';
    activate.hidden = true;
    check.disabled = apply.disabled = true;
    status.textContent = install ? 'Waiting for desktop approval…' : 'Checking local installation…';
    try {
      const response = await fetch(chrome.runtime.getURL('solcrypt-managed.json'), { cache: 'no-store' });
      if (!response.ok) throw new Error();
      const { Token, Version } = await response.json();
      if (!/^[0-9a-f]{64}$/.test(Token) || !/^\d+\.\d+\.\d+$/.test(Version) || (install && Version !== version)) throw new Error();
      const result = await chrome.runtime.sendNativeMessage('app.solcrypt.update',
        { request: [install ? 'apply' : 'check', Token, Version, target] });
      if (!/^\d+\.\d+\.\d+$/.test(result?.version)) throw new Error();
      if (!install && result.status === 'current' && result.version === Version && Version !== version) {
        status.textContent = 'Running ' + version + '. Verified on disk ' + Version + '. Reload to activate it, then reopen your sites.';
        activate.hidden = false;
      } else if (!install && result.status === 'available' && Version === version) {
        available = result.version;
        status.textContent = 'Running ' + version + '. Installed app offers ' + available + '.';
        apply.disabled = false;
      } else if (!install && result.status === 'current' && result.version === version) {
        status.textContent = 'Up to date with the installed app · ' + version + '. Automatic refresh ' + (result.automatic === 'true' ? 'on.' : 'off.');
      } else if (install && result.status === 'installed' && result.version === target) {
        status.textContent = 'Installed ' + target + '. Reloading…';
        chrome.runtime.reload();
      } else if (install && result.status === 'cancelled') {
        status.textContent = 'No change. Approval was declined or the desktop prompt is unavailable.';
      } else throw new Error();
    } catch {
      status.textContent = 'Could not verify this installation. Check local setup in SolCrypt Settings → Browser extension. If an update was interrupted, reload the extension and check again.';
    } finally {
      check.disabled = false;
    }
  }
  check.addEventListener('click', update);
  apply.addEventListener('click', update);
}
