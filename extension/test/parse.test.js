// The scripts that need the extension's APIs to run (background, content script, popup,
// options) are not run here, but each must at least compile: a syntax error in one of them
// would otherwise only show up once the extension is loaded in a browser.
import { test, assert } from './testing.js';

for (const path of ['../popup/approval.js', '../background.js', '../nostr-bridge.js', '../nostr-provider.js', '../content.js', '../popup/popup.js', '../options/options.js']) {
  test(`parse: ${path.slice(3)} compiles`, async () => {
    const res = await fetch(path);
    assert.ok(res.ok, `fetch ${path}`);
    // Static imports are only valid in a module; the rest compiles as a function body.
    const src = (await res.text()).replace(/^import\s+(?:\{[\w, ]+\} from )?['"][^'"]+['"];$/gm, '');
    new Function(src); // throws SyntaxError, never runs the code
  });
}

test('Nostr diagnostics stay in trusted UI and use fixed messages', async () => {
  const {provider, lastRequest} = await import('../lib/signer-status.js');
  assert.ok((await provider({url:'http://localhost/'})).includes('HTTPS'));
  const node = document.createElement('p');
  await chrome.storage.session.set({nostrLast:{tabId:4, at:Date.now(), code:'locked'}});
  await lastRequest(node, 5);
  assert.equal(node.textContent, '');
  await lastRequest(node, 4);
  assert.ok(node.textContent.includes('Unlock'));
  await chrome.storage.session.set({nostrLast:{tabId:4,at:Date.now(),code:'<fixture>'}});
  await lastRequest(node, 4);
  assert.ok(!node.textContent.includes('fixture'));
  node.textContent = '';
  await chrome.storage.session.set({nostrLast:{tabId:4,at:Date.now()-601000,code:'origin'}});
  await lastRequest(node, 4);
  assert.equal(node.textContent, '');
  await chrome.storage.session.set({nostrLogin:{tabId:4,at:Date.now(),code:'returned'},
    nostrLast:{tabId:4,at:Date.now(),code:'cooldown'}});
  await lastRequest(node, 4);
  assert.ok(node.textContent.includes('Answer returned') && node.textContent.includes('Too many'));
});
