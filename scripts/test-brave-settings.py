"""Only run against disposable device B under CI's private X server."""
import json, os, shutil, subprocess, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright, Error as PlaywrightError

home = Path.home()
assert os.environ.get('GITHUB_ACTIONS') == 'true' and home.name == 'homeB' and home.parent.name.startswith('solcrypt-e2e.')
profile = home / '.config/BraveSoftware/Brave-Browser'
profile.mkdir(parents=True, exist_ok=True)
managed = home / '.solcrypt-extension/current'
app = 'http://solcrypt.localhost:' + sys.argv[1]
extension = 'chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html'
password = 'e2e master password 2'

def reload_click(page,selector):
    # runtime.reload can destroy this exact target before CDP acknowledges
    # mouse-up. The caller must verify version, storage and host in a new tab.
    try:
        page.click(selector,no_wait_after=True)
    except PlaywrightError as error:
        if 'Target page, context or browser has been closed' not in str(error) or not page.is_closed():
            raise

def setup(browser, version, deny=False, legacy=False):
    ui = browser.new_page()
    ui.goto(app)
    if deny:
        ui.locator('[data-signer-key]').first.wait_for()
        ui.locator('[data-view="identity"]').first.click()
        ui.locator('[data-signer-key]').first.click()
        detail=ui.locator('sol-dialog[data-signer]')
        assert 'npub1' in detail.inner_text() and not detail.locator('[data-act]').count()
        detail.locator('[data-choice=backup]').click()
        ui.locator('.dlg-form input[name=p1]').fill('portable fixture passphrase')
        ui.locator('.dlg-form input[name=p2]').fill('portable fixture passphrase')
        ui.click('.dlg-form button[type=submit]')
        ui.fill('.dlg-form input[name=p1]',password)
        with ui.expect_download() as download:
            ui.click('.dlg-form button[type=submit]')
        assert download.value.suggested_filename.startswith('nostr-')
        print('PASS synced Brave public identity and encrypted backup',flush=True)
    ui.locator('[data-view="settings"]').first.click()
    button = ui.locator('[data-s=desktop]')
    assert button.is_enabled()
    if legacy and not ui.locator('#desktop-auto').count():
        print('Older Settings still visible after upgrade. Trying a hard reload.',flush=True)
        ui.bring_to_front()
        with ui.expect_navigation():
            browser.new_cdp_session(ui).send('Page.reload',dict(ignoreCache=True))
        if not ui.locator('[data-s=desktop]').count():
            ui.locator('[data-view="settings"]').first.click()
    if version!='0.3.12':
        if version!='0.3.13': assert ui.is_visible('[data-s=copy-options]') and ui.inner_text('#options-address')==extension
        if deny:
            ui.set_viewport_size(dict(width=740,height=630))
            assert not ui.is_checked('#desktop-auto')
            assert not ui.locator('.manual-setup').evaluate('e=>e.open')
        button.scroll_into_view_if_needed()
        assert button.is_visible() and button.inner_text()=='Install or update extension'
        if version!='0.3.13': assert button.evaluate('e=>{const r=e.getBoundingClientRect();return r.width>100 && r.height>=36 && e.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2))}')
        ui.check('#desktop-auto')
    button.evaluate('b=>b.click()')
    assert not ui.locator('.dlg-form').count()
    if deny:
        ui.route('**/desktop-ticket',lambda route: route.fulfill(status=503))
        button.click()
        button.locator('xpath=self::*[not(@disabled)]').wait_for()
        assert 'No local confirmation tool' in ui.inner_text('#desktop-status') and not ui.locator('.dlg-form').count()
        ui.unroute('**/desktop-ticket')
        button.click()
        ui.fill('.dlg-form input[name=p1]','incorrect fixture')
        ui.click('.dlg-form button[type=submit]')
        ui.locator('[data-s=desktop]:enabled').wait_for()
        assert 'Check your master password' in ui.inner_text('#desktop-status')
    button.click()
    ui.fill('.dlg-form input[name=p1]',password)
    ui.click('.dlg-form button[type=submit]')
    try:
        win = subprocess.check_output(['xdotool','search','--sync','--onlyvisible','--name','^SolCrypt extension$'],timeout=12).decode().splitlines()[0]
    except subprocess.TimeoutExpired:
        print(ui.inner_text('#desktop-status'),flush=True)
        raise
    time.sleep(.6)
    keys=['Escape'] if deny else ['Down','space','Return']
    subprocess.run(['xdotool','windowfocus',win,'key',*keys],check=True)
    ui.locator('[data-s=desktop]:enabled').wait_for()
    print('Settings',ui.inner_text('#desktop-status'),flush=True)
    if deny:
        assert 'Desktop confirmation' in ui.inner_text('#desktop-status')
        assert not managed.exists() and not (profile/'NativeMessagingHosts/app.solcrypt.native.json').exists()
    else:
        assert ui.inner_text('#desktop-path')==str(managed)
        assert json.loads((managed/'manifest.json').read_text())['version']==version
        manifest=json.loads((profile/'NativeMessagingHosts'/('app.solcrypt.channel.json' if legacy else 'app.solcrypt.native.json')).read_text())
        alias=home/'.config/solcrypt/solcrypt-native'
        assert manifest['path']==str(alias)
        assert alias.is_symlink() and alias.resolve()==Path(os.environ['SOL_DIR'])/'apps/solcrypt/solcrypt'
        assert not (alias.resolve().parent/'solcrypt-native').exists()
    ui.close()

def load(manager, folder):
    manager.bring_to_front()
    if manager.url=='about:blank': manager.goto('brave://extensions/')
    dev=manager.locator('extensions-toolbar #devMode')
    dev.wait_for()
    if not manager.locator('extensions-toolbar #loadUnpacked').is_visible():
        dev.click()
    from extension_picker import pick
    pick(manager, 'extension' if folder == managed else 'legacy')
    assert manager.locator('extensions-item').filter(has_text='SolCrypt').count()==1

def verify(browser, version, seed=False, signed=False):
    p=browser.new_page()
    p.goto(extension)
    p.click('#test')
    p.locator('#dot.ok, #dot.bad, #dot.warn').wait_for()
    print('Native',p.inner_text('#status-text'),flush=True)
    assert p.locator('#dot.ok').count()
    session=browser.new_cdp_session(p)
    def observe(js):
        return session.send('Runtime.evaluate',dict(expression=js,awaitPromise=True,returnByValue=True))['result'].get('value')
    assert observe('chrome.runtime.getManifest().version')==version
    if signed:
        assert observe("chrome.storage.local.get('signedChannel')")=={'signedChannel':True}
        assert p.inner_text('#f-host')=='solcrypt-native '+version
        assert 'Signed helper active' in p.inner_text('#channel-status')
        print('PASS same adopted profile reopened with signed helper',flush=True)
    if seed: observe('chrome.storage.local.set({fixture:"retained"})')
    assert observe("chrome.storage.local.get('fixture')")=={'fixture':'retained'}
    p.close()

wm=subprocess.Popen(['openbox'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
with sync_playwright() as pw:
    def launch(path):
        b=pw.chromium.launch_persistent_context(str(path),executable_path=os.environ['UPDATE_BRAVE'],
            headless=False,service_workers='block',ignore_default_args=['--disable-extensions'],args=['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE *.localhost','--disable-brave-update','--disable-background-networking'])
        b.set_default_timeout(20000)
        return b
    b=launch(profile)
    setup(b,'0.3.0',True)
    setup(b,'0.3.0')
    load(b.new_page(),managed)
    verify(b,'0.3.0',True)
    print('PASS Brave Settings first install and denial',flush=True)
    b.close()
    old=home/'Legacy/current'
    shutil.copytree(managed,old,ignore=shutil.ignore_patterns('solcrypt-managed.json'))
    adopted=home/'adopt-profile'
    b=launch(adopted)
    manager=b.new_page()
    load(manager,old)
    verify(b,'0.3.0',True)
    setup(b,'0.3.0')
    load(manager,managed)
    verify(b,'0.3.0')
    print('PASS Brave same-ID adoption and storage',flush=True)
    def upgrade(folder):
        subprocess.run([os.environ['SOL_BIN'],'app','install',str(folder)],check=True)
        for _ in range(25):
            if subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.unlock','--args','-','--json'],
                input=json.dumps(dict(password=password)).encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0: break
            time.sleep(1)
        else: raise AssertionError('app upgrade')
    upgrade(sys.argv[2])
    assert json.loads((managed/'manifest.json').read_text())['version']=='0.3.1'
    activate=b.new_page()
    activate.goto(extension)
    activate.click('#check-update')
    activate.locator('#activate:visible').wait_for()
    reload_click(activate,'#activate')
    manager.wait_for_timeout(1800)
    verify(b,'0.3.1')
    print('PASS opted-in folder advanced before opening Settings and activated from Options',flush=True)
    upgrade(home.parent/'solcrypt-app')
    setup(b,'0.3.12')
    manager.bring_to_front()
    manager.locator('extensions-item').filter(has_text='SolCrypt').locator('#dev-reload-button').click()
    manager.wait_for_timeout(1500)
    verify(b,'0.3.12')
    print('PASS installed digest-pinned signed v0.3.12 and managed folder',flush=True)
    # A real pre-Nostr helper can ping and fetch status. Leave the old
    # standalone registration and binary in place throughout repair.
    import hashlib,tarfile,io
    package=subprocess.check_output(['curl','-fsSL','--retry','3','https://github.com/apv022/solcrypt/releases/download/v0.3.6/solcrypt-0.3.6-linux-amd64.tar.gz'])
    assert hashlib.sha256(package).hexdigest()=='52fd78e091aee4a7377d2250d6291ce33fdccbb105cb062294384e84815c622a'
    old_host=home/'Legacy/solcrypt-native'
    with tarfile.open(fileobj=io.BytesIO(package)) as tar:
        member=next(m for m in tar.getmembers() if m.isfile() and m.name.endswith('/solcrypt-native'))
        old_host.write_bytes(tar.extractfile(member).read())
    old_host.chmod(0o700)
    registration=profile/'NativeMessagingHosts/app.solcrypt.native.json'
    original=registration.read_bytes().replace(str(home/'.config/solcrypt/solcrypt-native').encode(),str(old_host).encode())
    registration.write_bytes(original)
    upgrade(home.parent/'signed313/solcrypt-app')
    setup(b,'0.3.13',legacy=True)
    assert registration.read_bytes()==original
    manager.bring_to_front()
    manager.locator('extensions-item').filter(has_text='SolCrypt').locator('#dev-reload-button').click()
    manager.wait_for_timeout(1500)
    verify(b,'0.3.13')
    # In the published build reload can leave the user looking at the
    # previous Settings tab. Exercise it in a separate disposable profile.
    before=launch(home/'old-handoff')
    load(before.new_page(),managed)
    def settings_tab(browser):
        page=browser.new_page()
        page.goto(app)
        page.locator('[data-view="settings"]').first.click()
        page.locator('[data-s=desktop]').scroll_into_view_if_needed()
        return page
    prior=settings_tab(before)
    prior_url=prior.url
    oldopts=before.new_page()
    oldopts.goto(extension)
    oldopts.click('#test')
    oldopts.locator('#dot.ok').wait_for()
    assert oldopts.inner_text('#f-host')=='solcrypt-native dev'
    reload_click(oldopts,'#channel')
    prior.wait_for_timeout(1800)
    assert prior.url==prior_url
    print('Signed 0.3.13 after helper switch: Options closed',oldopts.is_closed(),'previous Settings focused',prior.evaluate('document.hasFocus()'),flush=True)
    oldcheck=before.new_page()
    oldcheck.goto(extension)
    oldcheck.click('#test')
    oldcheck.locator('#signer-capability').filter(has_text='accepts Nostr').wait_for()
    before.close()
    assert registration.read_bytes()==original
    upgrade(home.parent/'after-base')
    assert json.loads((managed/'manifest.json').read_text())['version']=='0.3.15'
    manager.bring_to_front()
    manager.locator('extensions-item').filter(has_text='SolCrypt').locator('#dev-reload-button').click()
    manager.wait_for_timeout(1800)
    verify(b,'0.3.15')
    print('PASS Brave Settings update and browser reload',flush=True)
    from nip07_fixture import prompts, public_actions, deny_popup, review
    fixture=b.new_page()
    fixture.route('https://signer.example.org/**',lambda route: route.fulfill(content_type='text/html',body='<title>Local fixture</title>'))
    fixture.goto('https://signer.example.org/login')
    fixture.bring_to_front()
    assert fixture.evaluate('nostr.getPublicKey().then(()=>false,()=>true)')
    prior=settings_tab(b)
    prior_url=prior.url
    assert prior.inner_text('#options-address')==extension
    opts=b.new_page()
    opts.goto(extension)
    opts.click('#test')
    opts.locator('#dot.ok').wait_for()
    assert 'does not report' in opts.inner_text('#signer-capability')
    assert opts.inner_text('#f-host')=='solcrypt-native dev'  # digest-pinned 0.3.6 shipped this version label
    opts.locator('#last-request').filter(has_text='helper refused').wait_for()
    print('PASS connected legacy helper reproduced missing approval',flush=True)
    assert 'original registration' in opts.inner_text('#channel-status')
    with b.expect_page() as returned:
        reload_click(opts,'#channel')
    connected=returned.value
    connected.wait_for_url(extension)
    connected.locator('#channel-status').filter(has_text='Signed helper active').wait_for()
    assert connected.is_hidden('#channel')
    assert connected.evaluate('document.hasFocus()')
    assert connected.evaluate('async () => (await chrome.tabs.getCurrent()).active')
    assert prior.url.split('#')[0]==prior_url.split('#')[0]
    print('PASS signed helper returned to focused verified Options',flush=True)
    connected.locator('#signer-capability').filter(has_text='accepts Nostr').wait_for()
    assert connected.inner_text('#f-host')=='solcrypt-native 0.3.15'
    connected.close()
    verify(b,'0.3.15')
    assert registration.read_bytes()==original
    fixture.reload()
    original_note=prompts(b,fixture,password)
    print('PASS side-by-side signed helper with original registration preserved',flush=True)
    # A replacement document at the very same URL must lose the request.
    fixture.bring_to_front()
    note='nostr.signEvent({kind:1,tags:[],created_at:Math.floor(Date.now()/1000),content:"fixture"})'
    fixture.evaluate(note+'.catch(()=>{}); undefined')
    stale=review(b)
    fixture.reload()
    if not stale.is_closed(): stale.wait_for_event('close',timeout=5000)
    fixture.wait_for_function('!!window.nostr')
    fixture.evaluate('window.again='+note+'.catch(()=>null); undefined')
    review(b).click('#allow') # a yes, so the noes so far don't make the site wait
    assert fixture.evaluate('window.again')['pubkey']==original_note['pubkey']
    print('PASS Brave full reload cancels stale approval, and the new page can ask',flush=True)
    # Real timeout with the installed extension. Closing or failing to decide
    # must return no key and leave the signer available for a fresh request.
    fixture.bring_to_front()
    fixture.evaluate('window.expired='+note+'.then(()=>false,()=>true); undefined')
    approval=review(b)
    approval.wait_for_event('close',timeout=71000)
    assert fixture.evaluate('window.expired')
    print('PASS Brave expiry rejected with no signature',flush=True)
    # Ask the top-frame bridge from the real toolbar document, including
    # a competing provider and an absent bridge. This probe can never sign.
    toolbar=b.new_page()
    toolbar.goto(extension.replace('options/options','popup/popup'))
    session=b.new_cdp_session(toolbar)
    def last():
        return session.send('Runtime.evaluate',dict(expression="chrome.storage.session.get('nostrLast').then(x=>x.nostrLast.code)",awaitPromise=True,returnByValue=True))['result'].get('value')
    assert last()=='expired'
    fixture.bring_to_front()
    subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.lock','--json'],check=True,stdout=subprocess.DEVNULL)
    assert fixture.evaluate('nostr.getPublicKey().then(()=>false,()=>true)')
    assert last()=='locked'
    subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.unlock','--args','-','--json'],
        input=json.dumps(dict(password=password)).encode(),check=True,stdout=subprocess.DEVNULL)
    print('PASS Brave locked diagnostic with generic site refusal',flush=True)
    public_actions(b,fixture,password,original_note)
    fixture.bring_to_front()
    fixture.evaluate('window.pair=Promise.all([nostr.getPublicKey(),nostr.getPublicKey()]); undefined')
    login=review(b)
    key=original_note['pubkey']
    login.locator('input[type=radio][value="'+key+'"]').check()
    login.wait_for_timeout(3800)
    assert login.is_hidden('#password')
    login.click('#allow')
    assert fixture.evaluate('window.pair')==[key,key]
    fixture.bring_to_front()
    assert fixture.evaluate('nostr.getPublicKey()')==key
    assert last()=='remembered'
    # The permission is the vault's: it outlives the page and ends with the lock.
    fixture.reload()
    fixture.wait_for_function('!!window.nostr')
    assert fixture.evaluate('nostr.getPublicKey()')==key
    subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.lock','--json'],check=True,stdout=subprocess.DEVNULL)
    subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.unlock','--args','-','--json'],
        input=json.dumps(dict(password=password)).encode(),check=True,stdout=subprocess.DEVNULL)
    fixture.evaluate('window.fresh=nostr.getPublicKey().catch(()=>null);undefined')
    deny_popup(review(b))
    assert fixture.evaluate('window.fresh') is None
    print('PASS delayed public login, remembered public key until lock, and denial',flush=True)
    def probe():
        expression="""(async()=>{
          const [tab]=await chrome.tabs.query({url:'https://signer.example.org/login'});
          return (await chrome.tabs.sendMessage(tab.id,{type:'bg.nostrProbe'},{frameId:0})).provider;
        })()"""
        return session.send('Runtime.evaluate',dict(expression=expression,awaitPromise=True,returnByValue=True))['result'].get('value')
    assert probe()=='ours'
    fixture.evaluate("window.nostr = {getPublicKey:()=>null}; undefined")
    assert probe()=='other'
    fixture.evaluate('delete window.nostr')
    assert probe()=='missing'
    print('PASS Brave provider detection, competing provider and absent provider',flush=True)
    # Open the real toolbar action against the focused HTTPS tab. Inspect
    # the UI in the extension target, never in the page's JS world.
    fixture.reload()
    fixture.bring_to_front()
    fixture.wait_for_function('!!window.nostr')
    opened=session.send('Runtime.evaluate',dict(expression="chrome.action.openPopup()",awaitPromise=True,userGesture=True))
    assert 'exceptionDetails' not in opened, 'Brave rejected openPopup'
    def popup_text():
        for _ in range(30):
            view=session.send('Runtime.evaluate',dict(
                expression="chrome.extension.getViews({type:'popup'})[0]?.document.getElementById('provider')?.textContent",
                returnByValue=True))
            value=view['result'].get('value','')
            if value.startswith('https://signer.example.org'): return value
            fixture.wait_for_timeout(150)
        raise AssertionError('Toolbar did not identify the active HTTPS tab')
    status=popup_text()
    assert 'SolCrypt provides' in status, status
    print('PASS real Brave action popup identified the active HTTPS provider',flush=True)
    toolbar.close()
    b.close()
    b=launch(adopted)
    verify(b,'0.3.15',signed=True)
    # External client changes independently of this repository. Keep the
    # installed Brave regression offline by default after the acceptance run.
    if os.environ.get('SOLCRYPT_PRIMAL_SMOKE')=='1':
        from primal_smoke import primal
        primal(b)
    else:
        site=b.new_page()
        site.route('https://signer.example.org/**',lambda r:r.fulfill(content_type='text/html',body='<title>Reopen</title>'))
        site.goto('https://signer.example.org/login')
        with b.expect_page() as opened:
            site.evaluate('window.result=nostr.getPublicKey().catch(()=>null);undefined')
        held=opened.value
        held.locator('#allow:enabled').wait_for()
        assert held.is_hidden('#password')
        held.locator('input[type=radio][value="'+key+'"]').check()
        subprocess.run([os.environ['SOL_BIN'],'do','solcrypt.lock','--json'],check=True,stdout=subprocess.DEVNULL)
        if not held.is_closed(): held.click('#allow')
        assert site.evaluate('window.result') is None
        print('PASS reopened managed Brave, lock during pending review released no identity',flush=True)
    b.close()
wm.terminate()
