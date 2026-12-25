// What any website can and can't get from SolCrypt's packaged extension in a real, installed Brave, with its Linux helper
// and a real Sol daemon: several requests at once, repeats, noes, leaving, locking, limits. One machine, made-up identity.
//   node pages.mjs <solcrypt app folder> <sol> <brave>      (needs a display with a window manager, and not root)
import { Browser, Computer, PASSWORD, serve, sleep, steps, until } from './stage.mjs';

const [, , app, sol, brave] = process.argv;
const assert = (ok, why) => { if (!ok) throw new Error(why); };
const computer = new Computer(sol);
let step = { bad: 1 };
try {
  await computer.start(app);
  const me = computer.identity();
  computer.setup();
  const b = await Browser.open(computer, brave);
  await serve(b.context, { 'elsewhere.example': '', 'noisy.example': '', 'front.example': '' });
  const open = async (url) => { const p = await b.context.newPage(); await p.goto(url); await p.bringToFront(); await p.waitForFunction('!!window.nostr'); return p; };
  const asked = async (fn, n, ms = 1500) => { // exactly this many questions, and none after
    const before = b.questions.length;
    await fn();
    await sleep(ms);
    assert(b.questions.length - before === n, `${b.questions.length - before} questions, not ${n}: ${b.log(before)}`);
  };
  step = steps(b);
  const front = await open('https://front.example/');
  const page = await open('https://elsewhere.example/');
  const now = () => Math.floor(Date.now() / 1000);
  const ask = (list) => page.evaluate((all) => { window.got = all.map(() => null); window.all = Promise.all(all.map(([how, ...a], i) => (how === 'key' ? nostr.getPublicKey() : how === 'sign' ? nostr.signEvent(...a) : nostr.nip44[how](...a)).then((v) => { got[i] = v; }, (e) => { got[i] = { no: e.code, said: e.message }; }))); }, list);
  const got = () => page.evaluate(async () => { await window.all; return got; });
  const words = (content, at = now()) => ['sign', { kind: 1, created_at: at, tags: [], content }];

  await step('six requests at once are asked one by one, and each answer goes to its own', async () => {
    await page.bringToFront();
    await ask([['key'], ...['one', 'two', 'three', 'four', 'five'].map((w) => words(w))]);
    const share = await b.question('Share your public key?');
    assert(/5 more/.test(share.waiting), `it says how many wait: ${share.waiting}`);
    await b.answer(share, 'once');
    for (const w of ['one', 'two', 'three', 'four', 'five']) {
      const q = await b.question('Sign a public note?');
      assert(JSON.parse(q.raw).content === w, 'out of order');
      await b.answer(q);
    }
    const r = await got();
    assert(r[0] === me && ['one', 'two', 'three', 'four', 'five'].every((w, i) => r[i + 1].content === w && r[i + 1].pubkey === me), JSON.stringify(r));
    assert(!computer.review().Rules?.some((x) => x.Client === 'https://elsewhere.example'), '"once" was remembered');
  });

  await step('the same request three times is one question and one signature', async () => {
    const w = words('the same');
    await asked(async () => {
      await ask([w, w, w]);
      await b.yes('Sign a public note?');
      const r = await got();
      assert(r[0].sig && r[0].sig === r[1].sig && r[0].sig === r[2].sig, 'different answers');
    }, 1);
  });

  await step('one no ends what the page still had waiting', async () => {
    await asked(async () => {
      await ask([words('a'), words('b'), words('c')]);
      await b.no('Sign a public note?');
      assert((await got()).every((x) => x.no === 'denied'), 'not all refused');
    }, 1);
  });

  await step('what SolCrypt never signs is refused without a question', async () => {
    await asked(async () => {
      await ask([['sign', { kind: 22242, created_at: now(), tags: [['relay', 'wss://a.example'], ['challenge', 'x']], content: '' }], ['sign', { kind: 4, created_at: now(), tags: [], content: 'x' }],
        ['sign', { kind: 30402, created_at: now(), tags: [['d', 'x'], ['title', 'x'], ['title', 'y']], content: '' }], ['sign', { kind: 5, created_at: now(), tags: [['a', `30402:${'ab'.repeat(32)}:x`]], content: '' }],
        ['encrypt', 'ab'.repeat(32), 'hello'], ['decrypt', 'ab'.repeat(32), 'A'.repeat(200)]]);
      const r = await got();
      assert(r.slice(0, 4).every((x) => x.no === 'unsupported') && r[4].no === 'unavailable' && r[5].no === 'unavailable', JSON.stringify(r));
    }, 0, 300);
  });

  await step('leaving the page ends its question, and the answer can’t reach the next page', async () => {
    await ask([words('leaving')]);
    const q = await b.question('Sign a public note?');
    q.said = 'left';
    await page.reload();
    await until(() => q.page.isClosed(), 'the window to close');
    assert(await b.why() === 'navigation', await b.why());
    assert(await page.evaluate('window.got') === undefined, 'something survived the reload');
    await page.waitForFunction('!!window.nostr');
  });

  await step('closing the window is a no', async () => {
    await sleep(1500);
    await ask([words('closed')]);
    await b.answer(await b.question('Sign a public note?'), 'close');
    assert((await got())[0].no === 'denied', 'closed');
  });

  await step('a page behind another can’t ask', async () => {
    await front.bringToFront();
    await ask([['key'], words('behind')]);
    assert((await got()).every((x) => x.no === 'away'), 'it was served');
    await page.bringToFront();
  });

  await step('a page that keeps asking after three noes has to wait, and others don’t', async () => {
    const noisy = await open('https://noisy.example/');
    const nag = () => noisy.evaluate(() => { window.r = nostr.getPublicKey().then(() => 'yes', (e) => e.code); });
    for (let i = 0; i < 3; i++) { await nag(); await b.no('Share your public key?'); assert(await noisy.evaluate('window.r') === 'denied', 'denied'); }
    await asked(async () => { await nag(); assert(await noisy.evaluate('window.r') === 'busy', 'it could go on'); }, 0, 300);
    await noisy.close();
    await page.bringToFront();
    await asked(async () => { await ask([['key']]); await b.yes('Share your public key?'); assert((await got())[0] === me, 'another site was held up'); }, 1, 300);
  });

  await step('the permission for the key covers the key only, in every tab of the site, until the lock', async () => {
    const second = await open('https://elsewhere.example/again');
    await asked(async () => { assert(await second.evaluate('nostr.getPublicKey()') === me, 'key'); }, 0, 300);
    await second.close();
    await page.bringToFront();
    await asked(async () => { await ask([['key'], words('still asked')]); await b.yes('Sign a public note?'); assert((await got())[1].sig, 'signed'); }, 1, 300);
    computer.lock();
    await ask([['key']]);
    assert((await got())[0].no === 'unavailable' && await b.why() === 'locked', 'answered while locked');
    computer.unlock();
    await asked(async () => { await ask([['key']]); await b.yes('Share your public key?', {}); await got(); }, 1, 300);
  });

  await step('a lock while a question is open: the answer is worth nothing', async () => {
    await ask([words('locked meanwhile')]);
    const q = await b.question('Sign a public note?');
    computer.lock();
    computer.unlock();
    await b.answer(q);
    assert((await got())[0].no === 'unavailable', 'signed after a lock');
  });

  await step('a click meant for the page can’t approve, and neither can the page', async () => {
    await ask([words('no trick')]);
    const q = await b.question('Sign a public note?');
    assert(await q.page.evaluate(() => { document.getElementById('allow').click(); return !document.getElementById('allow').disabled; }), 'a scripted click counted');
    assert(!q.page.isClosed(), 'closed');
    await b.answer(q, 'no');
  });

  await step('blocked: nothing more, with no question', async () => {
    computer.do('nostr', { op: 'revoke', client: 'https://elsewhere.example', password: PASSWORD });
    await asked(async () => { await ask([['key'], words('x')]); assert((await got()).every((x) => x.no) && await b.why() === 'blocked', 'served'); }, 0, 300);
  });

  console.log(`${b.questions.length} questions in all, ${step.bad} failed`);
} catch (err) {
  step.bad = 1;
  console.log(`FAIL ${err.stack}`);
} finally {
  await computer.stop();
}
process.exit(step.bad ? 1 : 0);
