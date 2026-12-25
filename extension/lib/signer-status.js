// Trusted UI only. Fixed vocabulary keeps page data and native errors out of diagnostics.
const messages = {
  received: 'Checking the request with the local vault.',
  opening: 'Opening a separate approval window.',
  review: 'Check the separate SolCrypt approval window.',
  late: 'Public key returned after 3 seconds. The site may have stopped waiting. If needed, sign in again.',
  remembered: 'Answered under something you already allowed this site.',
  returned: 'Answer returned to the tab. If login failed, the site may have timed out.',
  origin: 'The browser could not confirm a matching top-level HTTPS page. Retry after loading finishes.',
  focus: 'Use the active tab in a focused, regular browser window.',
  cooldown: 'Too many requests from this site, or three noes in a row. Wait two minutes and retry.',
  busy: 'Finish the other pending approval first.',
  locked: 'Unlock this computer’s SolCrypt vault, then retry.',
  identity: 'No matching Nostr identity. Check Identities in this computer’s unlocked vault.',
  pin: 'Identity mismatch. Reset the pinned identity in SolCrypt Settings → Nostr → Review.',
  muted: 'Temporarily denied. Reset in SolCrypt Settings → Nostr → Review.',
  blocked: 'This site is blocked in the vault. No approval window will open.',
  unsupported: 'SolCrypt doesn’t sign this kind of request, or part of it couldn’t be shown to you. Nothing was signed.',
  signin: 'This site asked about a private message before you shared your public key with it, or since the vault was locked. Do something on the site that needs signing, and choose Share and remember.',
  notorder: 'A site asked to open a private message that isn’t about an order. It got nothing.',
  refused: 'The request was refused. Check the requested method and the local owner session.',
  legacy: 'The connected helper refused Nostr. In local SolCrypt Settings → Browser extension, prepare the extension. Then use Extension options → Connect signed helper.',
  app: 'Sol could not find the signer action. Check the installed app and helper location in Extension options.',
  ticket: 'The app did not return a matching approval ticket. Check the local app and host versions in Extension options.',
  native: 'The local signer did not answer. Open Extension options and test the connection.',
  bridge: 'The extension could not start the request. Reload this tab.',
  window: 'The browser could not open the approval window. Check window restrictions.',
  navigation: 'The requesting page changed. Retry from a stable tab.',
  decision: 'Approval failed. Check vault lock, focus and matching managed versions. If prompted, check your password.',
  cancelled: 'The approval was denied or closed.',
  expired: 'The approval expired. Start a fresh request.',
};

export async function lastRequest(element, tabId) {
  const { nostrLast, nostrLogin } = await chrome.storage.session.get(['nostrLast','nostrLogin']);
  const lines = [];
  function show(last, label) {
    if (!last || (tabId !== undefined && last.tabId !== tabId) ||
        Date.now() - last.at > 600000 || !Object.hasOwn(messages, last.code)) return;
    lines.push(label + ' · ' + new Date(last.at).toLocaleTimeString() + ' · ' + messages[last.code]);
  }
  show(nostrLogin, 'Public key');
  if (nostrLast?.at !== nostrLogin?.at || nostrLast?.code !== nostrLogin?.code ||
      nostrLast?.tabId !== nostrLogin?.tabId) show(nostrLast, 'Latest request');
  if (lines.length) element.textContent = lines.join(' ');
}

export async function provider(tab) {
  if (tab.incognito || !tab.url?.startsWith('https://')) return 'Use a regular HTTPS tab.';
  try {
    const r = await chrome.tabs.sendMessage(tab.id, {type:'bg.nostrProbe'}, {frameId:0});
    if (r?.provider === 'ours') return 'SolCrypt provides window.nostr on this page.';
    if (r?.provider === 'other') return 'Another provider controls window.nostr. Check other Nostr extensions and reload this site.';
    return 'SolCrypt provider missing. Reload and check this site’s extension permissions.';
  } catch {
    // A tab left open across runtime.reload can keep a dead isolated world
    // even with host access. Probe only the current HTTPS host, never its path.
    const target = new URL(tab.url);
    try {
      const granted = await chrome.permissions.contains({origins:['https://' + target.hostname + '/*']});
      if (!granted) return 'Bridge missing. Allow SolCrypt on this site in the browser, then reload the page.';
    } catch { return 'Bridge missing. Check this site’s extension access and reopen it in a new tab.'; }
    return 'Bridge missing despite reported site access. Open this site in a new tab after updating. Check browser restrictions if it persists.';
  }
}
