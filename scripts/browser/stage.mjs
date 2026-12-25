// A real Brave (or Chromium) with SolCrypt's extension, its Linux helper and a real Sol daemon behind it, in a home
// directory that is thrown away. Everything stays on this machine. Used by market.mjs and upgrade.mjs.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';

const { chromium } = createRequire(process.env.PLAYWRIGHT || import.meta.url)('playwright-core');
export const ID = 'nophamhaahdfdhocbagichcklnlnngdi';
export const PASSWORD = 'only a test password 1';
const REVIEW = `chrome-extension://${ID}/popup/approval.html`;
export const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
export async function until(fn, why, ms = 10000) {
  for (const end = Date.now() + ms; ;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`waited for ${typeof why === 'function' ? why() : why}`);
    await sleep(50);
  }
}

/** One computer: a home, a Sol daemon with SolCrypt installed, an unlocked vault. */
export class Computer {
  constructor(sol) {
    this.sol = path.resolve(sol);
    this.home = fs.mkdtempSync(path.join(os.tmpdir(), 'solcrypt-browser.'));
    this.profile = path.join(this.home, '.config/BraveSoftware/Brave-Browser');
    fs.mkdirSync(this.profile, { recursive: true });
    const { PATH, DISPLAY, XAUTHORITY, LANG } = process.env;
    this.env = { PATH, DISPLAY, XAUTHORITY, LANG, HOME: this.home, SOL_DIR: path.join(this.home, 'node'), SOL_BIN: this.sol, SOL_NO_BROWSER: '1', SOL_NOTIFY: 'off' };
  }

  run(...args) { return execFileSync(this.sol, args, { env: this.env, stdio: ['ignore', 'pipe', 'pipe'] }).toString(); }

  /** One action, the way `sol do` runs it. */
  do(action, args = {}) {
    return JSON.parse(execFileSync(this.sol, ['do', `solcrypt.${action}`, '--args', '-', '--json'], { env: this.env, input: JSON.stringify(args), stdio: ['pipe', 'pipe', 'pipe'] }).toString() || 'null');
  }

  async start(app) {
    const port = this.port = 21000 + Math.floor(Math.random() * 8000);
    this.run('init', '--name', 'Test', '--device', 'laptop', '--transport', 'direct', '--listen', '127.0.0.1:0', '--ui', `127.0.0.1:${port}`, '--files', path.join(this.home, 'drive'));
    this.daemon = spawn(this.sol, ['run'], { env: this.env, stdio: 'ignore' });
    await until(() => { try { this.run('status'); return true; } catch { return false; } }, 'the Sol daemon');
    await this.install(app);
    this.do('setup', { password: PASSWORD });
    this.do('settings', { auto_lock: 0 });
  }

  async install(app) {
    this.run('app', 'install', path.resolve(app));
    await until(() => { try { this.do('status'); return true; } catch { return false; } }, 'SolCrypt to run', 20000);
  }

  lock() { this.do('lock'); }
  unlock() { this.do('unlock', { password: PASSWORD }); }
  identity() { return this.do('nostr', { op: 'create', password: PASSWORD }).Hex; }
  review() { return this.do('nostr', { op: 'review' }); }

  /** Prepares the extension folder and registers the helper, answering the one question it asks in a terminal. */
  setup() {
    const exe = path.join(this.env.SOL_DIR, 'apps/solcrypt/solcrypt');
    execFileSync('script', ['-qec', `"${exe}" browser-setup brave`, '/dev/null'], { env: this.env, input: 'SETUP\n', stdio: ['pipe', 'pipe', 'pipe'] });
    this.extension = path.join(this.home, '.solcrypt-extension/current');
    const real = path.join(this.home, '.config/solcrypt/solcrypt-native');
    if (!fs.existsSync(path.join(this.profile, 'NativeMessagingHosts/app.solcrypt.native.json'))) { // the same registration Settings makes
      fs.mkdirSync(path.dirname(real), { recursive: true });
      fs.symlinkSync(exe, real);
      fs.mkdirSync(path.join(this.profile, 'NativeMessagingHosts'), { recursive: true });
      fs.writeFileSync(path.join(this.profile, 'NativeMessagingHosts/app.solcrypt.native.json'), JSON.stringify({ name: 'app.solcrypt.native', description: 'SolCrypt', path: real, type: 'stdio', allowed_origins: [`chrome-extension://${ID}/`] }));
    }
    return this.extension;
  }

  /** Settings → Browser extension → Install or update, the way a person does it, with its desktop question. */
  async fromSettings(browser) {
    const ui = await browser.context.newPage();
    await ui.goto(`http://solcrypt.localhost:${this.port}/`);
    await ui.bringToFront();
    await ui.locator('[data-view="settings"]').first().click();
    await ui.locator('[data-s=desktop]').scrollIntoViewIfNeeded();
    if (!await ui.isChecked('#desktop-auto')) await ui.check('#desktop-auto');
    await ui.click('[data-s=desktop]');
    await ui.fill('.dlg-form input[name=p1]', PASSWORD);
    await ui.click('.dlg-form button[type=submit]');
    const tool = (...a) => execFileSync('xdotool', a, { env: this.env, timeout: 15000 }).toString().trim();
    const w = tool('search', '--sync', '--onlyvisible', '--name', '^SolCrypt extension$').split('\n')[0];
    await sleep(700);
    tool('windowfocus', w, 'key', 'Down', 'space', 'Return');
    await ui.locator('[data-s=desktop]:enabled').waitFor();
    const said = await ui.locator('#desktop-status').innerText();
    await ui.close();
    this.extension = path.join(this.home, '.solcrypt-extension/current');
    return said;
  }

  async stop() {
    await this.browser?.context.close().catch(() => {});
    if (this.daemon) {
      try { this.run('stop'); } catch { this.daemon.kill(); }
      await Promise.race([new Promise((r) => { this.daemon.once('exit', r); }), sleep(4000)]);
    }
    if (!process.env.KEEP) fs.rmSync(this.home, { recursive: true, force: true });
  }
}

/** The browser, and the person at it: `questions` is every approval window so far, in words. */
export class Browser {
  /** folder is the unpacked extension, or null for a browser that has none yet. */
  static async open(computer, executablePath, folder = computer.extension) {
    const b = new Browser();
    b.computer = computer;
    b.context = await chromium.launchPersistentContext(computer.profile, {
      executablePath, headless: false, serviceWorkers: 'block', env: computer.env, viewport: null,
      ignoreDefaultArgs: ['--disable-extensions'],
      args: ['--no-sandbox', ...(folder ? [`--load-extension=${folder}`] : []), '--disable-features=DisableLoadExtensionCommandLineSwitch,LocalNetworkAccessChecks', '--disable-brave-update', '--disable-background-networking',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE *.localhost, EXCLUDE 127.0.0.1', '--window-size=1100,900'],
    });
    computer.browser = b;
    b.context.setDefaultTimeout(12000);
    b.questions = [];
    b.auto = null;
    b.context.on('page', (p) => b.watch(p));
    if (folder) await b.settle();
    return b;
  }

  /** Opens the extension's Options once it runs, and leaves them open. */
  async settle() {
    await until(async () => {
      try {
        if (!this.options || this.options.isClosed()) this.options = await this.context.newPage();
        await this.options.goto(`chrome-extension://${ID}/options/options.html`);
        this.version = await this.inside('chrome.runtime.getManifest().version');
        return true;
      } catch { return false; }
    }, 'the extension');
    // The fixed words the extension kept about each request, in order, for when a step fails.
    await this.inside("globalThis.kept = [], chrome.storage.session.onChanged.addListener((c) => { if (c.nostrLast?.newValue) kept.push(c.nostrLast.newValue); })");
  }

  watch(page) {
    page.on('load', () => { if (page.url() === REVIEW) this.meet(page).catch(() => {}); });
  }

  async meet(page) {
    const q = { page, at: Date.now() };
    q.answered = new Promise((r) => { q.settle = r; });
    await page.locator('#allow:enabled').waitFor({ timeout: 5000 });
    Object.assign(q, await page.evaluate(() => {
      const text = (id) => { const e = document.getElementById(id); return e && !e.closest('[hidden]') ? e.innerText.trim() : ''; };
      return { title: text('operation'), origin: text('origin'), method: text('method'), words: text('words'), waiting: text('waiting'), raw: document.getElementById('event').textContent, password: !document.getElementById('reauth').hidden };
    }));
    this.questions.push(q);
    if (this.auto) await this.answer(q, this.auto(q));
  }

  /** The next question nobody has answered yet. */
  question(title = '', ms = 10000) {
    return until(() => this.questions.find((q) => !q.said && q.title.includes(title)), () => `the question "${title}"; so far: ${this.log()}`, ms);
  }

  async answer(q, how = 'yes', { tick = null, untick = null } = {}) {
    q.said = how;
    const p = q.page;
    await p.bringToFront();
    if (tick) await p.check(tick);
    if (untick) await p.uncheck(untick);
    if (q.password) await p.fill('#password', PASSWORD);
    if (!await p.locator('input[name=identity]:checked').count()) await p.locator('input[name=identity]').first().check();
    const gone = how === 'close' ? p.close() : p.click({ yes: '#allow', no: '#deny', once: '#once', mute: '#mute' }[how], { noWaitAfter: true }).catch((e) => { if (!/closed/.test(e.message)) throw e; });
    await gone;
    if (how !== 'close' && how !== 'yes' && how !== 'once' && !p.isClosed()) await p.waitForEvent('close', { timeout: 3000 });
  }

  async yes(title, opts) { const q = await this.question(title); await this.answer(q, 'yes', opts); return q; }
  async no(title) { const q = await this.question(title); await this.answer(q, 'no'); return q; }
  log(from = 0) { return this.questions.slice(from).map((q) => `${q.said || 'waiting'}: ${[q.title, ...q.words.split('\n')].filter(Boolean).join(' | ').slice(0, 260)}`).join('\n       '); }

  /** Something asked of the extension itself, from one of its own pages. */
  async inside(expression) {
    const s = await this.context.newCDPSession(this.options);
    try {
      const r = await s.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    } finally { await s.detach().catch(() => {}); }
  }

  /** The reason the extension keeps for the person, as a fixed code. */
  async why() { return (await this.inside("chrome.storage.session.get('nostrLast')")).nostrLast?.code; }
  async trace() { const all = await this.inside('kept'); return all.slice(-40).map((x) => `${((x.at - all.at(-1).at) / 1000).toFixed(1)} ${x.code}`).join(', '); }
}

/**
 * Serves folders as https sites inside the browser, { host: folder }, and refuses every other address outside this
 * machine. Relays go by name: { host: address of one on this machine }.
 */
export async function serve(context, sites, relays = {}) {
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.webp': 'image/webp', '.svg': 'image/svg+xml' };
  await context.route((url) => /^https?:$/.test(url.protocol) && !/(^|\.)localhost$|^127\.0\.0\.1$/.test(url.hostname), (route) => {
    const url = new URL(route.request().url());
    const dist = sites[url.hostname];
    if (dist === '') return route.fulfill({ body: `<!doctype html><title>${url.hostname}</title><p>A page`, contentType: 'text/html' });
    const file = dist && path.join(dist, path.normalize(url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname)));
    if (!file || !file.startsWith(dist) || !fs.existsSync(file)) return route.abort();
    return route.fulfill({ body: fs.readFileSync(file), contentType: types[path.extname(file)] || 'application/octet-stream' });
  });
  await context.routeWebSocket((url) => url.hostname !== '127.0.0.1', (ws) => {
    const local = relays[new URL(ws.url()).hostname];
    if (!local) { ws.close(); return; }
    const real = new WebSocket(local), early = [];
    real.onopen = () => { for (const m of early.splice(0)) real.send(m); };
    real.onmessage = (e) => ws.send(e.data);
    real.onclose = () => ws.close();
    ws.onMessage((m) => { if (real.readyState === 1) real.send(m); else early.push(m); });
    ws.onClose(() => real.close());
  });
}

/** Runs steps in order and prints what a person was asked in each. */
export function steps(browser, onFail = async () => {}) {
  const run = async (name, fn, always = false) => {
    if (run.bad && !always) return;
    const from = browser.questions.length;
    const t = Date.now();
    try {
      await fn();
      console.log(`ok   ${name} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
    } catch (err) {
      run.bad += 1;
      console.log(`FAIL ${name}: ${err.message.split('\n').slice(0, 6).join(' ')}`);
      console.log(`     the extension says: ${await (browser.trace ? browser.trace() : browser.why()).catch(() => '?')}`);
      await onFail(run.bad).catch(() => {});
    }
    if (browser.questions.length > from) console.log(`       ${browser.log(from).replace(/\n\n/g, '\n')}`);
  };
  run.bad = 0;
  return run;
}
