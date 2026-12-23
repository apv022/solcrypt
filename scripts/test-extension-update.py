"""Run only in the two-home CI fixture, under Xvfb, with disposable credentials."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from playwright.sync_api import sync_playwright

home = Path.home()
assert home.name == 'homeA' and home.parent.name.startswith('solcrypt-e2e.')
profile = home / '.config/chromium'
profile.mkdir(parents=True, exist_ok=True)
app = home / 'apps/solcrypt/solcrypt'
app.parent.mkdir(parents=True)
shutil.copy2(sys.argv[1], app)
ext = home / '.solcrypt-extension/current'
url = 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html'
subprocess.run(['script', '-qec', '"$HOME/apps/solcrypt/solcrypt" browser-setup chromium', '/dev/null'],
               input=b'SETUP\n', check=True)
subprocess.run([str(home.parent / 'solcrypt-native'), 'register', 'chromium'], check=True)
assert ext.is_dir()
# Chrome for Testing may resolve host registrations relative to its product folder.
for product in ('google-chrome-for-testing', 'google-chrome'):
    shutil.copytree(profile / 'NativeMessagingHosts', home / '.config' / product / 'NativeMessagingHosts')

def owner(op, **kwargs):
    result = subprocess.run([os.environ['SOL_BIN'], 'do', 'solcrypt.nostr', '--args', '-', '--json'],
                            input=json.dumps(dict(op=op,password='e2e master password 2',**kwargs)).encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    return json.loads(result.stdout)

def observe(page, expression):
    # The extension CSP rejects Playwright's wait_for_function eval helper.
    # Observe test storage through DevTools without changing the page CSP.
    session = browser.new_cdp_session(page)
    try:
        response = session.send('Runtime.evaluate', dict(expression=expression, awaitPromise=True, returnByValue=True))
        assert 'exceptionDetails' not in response
        return response['result'].get('value')
    finally:
        session.detach()

def options():
    page = browser.new_page()
    for _ in range(12):
        try:
            page.goto(url)
            break
        except Exception as err:
            if 'ERR_BLOCKED_BY_CLIENT' not in str(err):
                raise
            page.wait_for_timeout(500)
    else:
        print('Extension state',manager.locator('extensions-item').all_inner_texts(),flush=True)
        raise AssertionError('Browser did not activate extension')
    page.bring_to_front()
    page.click('#test')
    page.locator('#dot.ok, #dot.bad, #dot.warn').wait_for()
    print(page.inner_text('#status-text'), flush=True)
    assert page.locator('#dot.ok').count()
    return page

def check(page, expected):
    page.click('#check-update')
    page.locator('#check-update:enabled').wait_for()
    status = page.inner_text('#update-status')
    print(status, flush=True)
    if expected not in status:
        import struct
        meta=json.loads((ext/'solcrypt-managed.json').read_text())
        print('Extra entries', [x.name for x in ext.rglob('*') if x.is_file() and
              str(x.relative_to(ext)) not in meta['Hashes'] and x.name!='solcrypt-managed.json'])
        print('Browser probe',observe(page, """(async()=>{
          try {
            const m=await (await fetch(chrome.runtime.getURL('solcrypt-managed.json'))).json();
            const v=chrome.runtime.getManifest().version;
            if(m.Version!==v) return 'version mismatch';
            return (await chrome.runtime.sendNativeMessage('app.solcrypt.update',{request:['check',m.Token,v,'']})).status;
          } catch(e) {return e.message.slice(0,90)}
        })()"""))
        data=json.dumps({'request':['check',meta['Token'],meta['Version'],'']},separators=(',',':')).encode()
        result=subprocess.run([str(app),url.split('options/')[0]], input=struct.pack('<I',len(data))+data,stdout=subprocess.PIPE)
        print('Direct status',result.returncode,len(result.stdout))
        raise AssertionError('Unexpected update status')

def answer(page, keys):
    page.click('#apply-update')
    cmd = ['xdotool','search','--sync','--onlyvisible','--name','^SolCrypt update$']
    win = subprocess.check_output(cmd,timeout=15).decode().splitlines()[0]
    time.sleep(.6)
    subprocess.run(['xdotool','windowfocus',win,'key',*keys], check=True)
    time.sleep(2)

# Give GTK dialogs a window manager on the isolated X server.
assert os.environ.get('GITHUB_ACTIONS')=='true'
wm=subprocess.Popen(['openbox'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
with sync_playwright() as pw:
    browser = pw.chromium.launch_persistent_context(str(profile),
        executable_path=os.environ['UPDATE_CHROME'], headless=False,
        ignore_default_args=['--disable-extensions'])
    browser.set_default_timeout(15000)
    # Exercise the real Load unpacked UI in this empty profile. An extension
    # injected with --load-extension has different browser reload semantics.
    manager=browser.new_page()
    manager.goto('chrome://extensions/')
    dev=manager.locator('extensions-toolbar #devMode')
    if dev.get_attribute('aria-pressed') != 'true' and dev.get_attribute('aria-checked') != 'true':
        dev.click()
    manager.locator('extensions-toolbar #loadUnpacked').click(no_wait_after=True)
    manager.wait_for_timeout(1600)
    def dialog():
        title = subprocess.check_output(['xdotool','getactivewindow','getwindowname']).decode().strip()
        print('Active window',title[:80],flush=True)
        return title
    dialog()
    def key(*keys):
        subprocess.run(['xdotool','key',*keys],check=True)
        manager.wait_for_timeout(500)
    # Start on Home, not Recent, and explicitly show hidden directories.
    key('alt+Home')
    key('ctrl+h')
    buttons={}
    def choose(label,clicks=1):
        active=subprocess.check_output(['xdotool','getactivewindow']).decode().strip()
        image=subprocess.check_output(['import','-window',active,'png:-'])
        words=subprocess.check_output(['tesseract','stdin','stdout','--psm','6','tsv'],input=image).decode().splitlines()
        labels=[line.split('\t') for line in words if len(line.split('\t'))==12 and line.split('\t')[11].strip()]
        # Record the location of Open before the selection highlight hides it.
        for r in labels:
            for name in ('extension','current','open'):
                if name in r[11].lower():
                    buttons[name]=tuple(map(int,r[6:10]))
        if label not in buttons:
            return False
        x,y,w,h=buttons[label]
        print('Select',label,x,y,flush=True)
        subprocess.run(['xdotool','mousemove','--window',active,str(x+w//2),str(y+h//2),'click','--repeat',str(clicks),'1'],check=True)
        manager.wait_for_timeout(800)
        return True
    if not choose('extension',2):
        key('ctrl+h')
        if not choose('extension',2):
            raise RuntimeError('Managed folder missing')
    assert choose('current')
    assert choose('open')
    if 'Select the extension directory' in dialog():
        key('alt+o')
    manager.wait_for_timeout(1100)
    if not manager.locator('extensions-item').count():
        print('Picker state',manager.locator('extensions-load-error').all_inner_texts(),flush=True)
        dialog()
    print('Load unpacked',manager.locator('extensions-item').all_inner_texts(),flush=True)
    # Intercept the synthetic form locally. No test credential may leave the fixture.
    browser.route('https://**/*', lambda route: route.fulfill(content_type='text/html',
        body='<form><input autocomplete="username"><input type="password" autocomplete="current-password"></form>')
        if route.request.url == 'https://github.com/login' else route.abort())
    p = options()
    check(p,'Up to date')
    observe(p, "chrome.storage.local.set({updateFixture:'retained'})")
    shutil.copy2(sys.argv[2], app.with_suffix('.new'))
    app.with_suffix('.new').replace(app)
    check(p,'offers 0.3.1')
    observe(p, "document.querySelector('#apply-update').click()")
    assert p.is_enabled('#apply-update')
    answer(p,['Escape'])
    assert 'No change' in p.inner_text('#update-status')
    p.bring_to_front()
    check(p,'offers 0.3.1')
    answer(p,['Right','Return'])
    manager.wait_for_timeout(1200)
    print('After approval',manager.locator('extensions-item').all_inner_texts(),flush=True)
    assert json.loads((ext/'manifest.json').read_text())['version']=='0.3.1'
    p=options()
    check(p,'Up to date')
    assert observe(p, 'chrome.runtime.getManifest().version')=='0.3.1'
    assert observe(p, "chrome.storage.local.get('updateFixture')")=={'updateFixture':'retained'}
    site=browser.new_page()
    site.goto('https://github.com/login')
    site.wait_for_function("!!window.nostr")
    site.evaluate("window.resultKey = window.nostr.getPublicKey(); undefined")
    for _ in range(30):
        pending=owner('review')['Pending']
        if pending:
            break
        time.sleep(.2)
    assert pending and pending['Client']=='https://github.com'
    key=owner('create')['Hex']
    owner('approve',token=pending['Token'],key=key)
    assert site.evaluate('window.resultKey')==key
    result=observe(p, """(async id => {
      const tab=(await chrome.tabs.query({url:'https://github.com/login'}))[0];
      return chrome.runtime.sendMessage({type:'ext.fillTab',tabId:tab.id,id});
    })(""" + json.dumps(sys.argv[3]) + ")")
    assert result['ok']
    assert site.locator('input[type=password]').input_value()=='E2E-pass-2'
    browser.close()
subprocess.run(['script','-qec','"$HOME/apps/solcrypt/solcrypt" browser-rollback','/dev/null'],
               input=b'ROLLBACK\n',check=True)
assert json.loads((ext/'manifest.json').read_text())['version']=='0.3.0'
print('PASS installed extension, approval, reload, storage, native host, NIP-07, autofill and rollback')
