"""Temporary PR-only production client check. Use an isolated Brave profile, static resources only."""
import re, time, signal

def primal(b,password):
    signal.alarm(100)
    print('Starting Primal static UI',flush=True)
    # Primal awaits relay hints before it calls the signer. Supply an
    # empty result on this in-process socket. Never connect to a real relay.
    import json
    def cache(ws):
        def message(raw):
            try: req=json.loads(raw)
            except (ValueError,TypeError): return
            if (isinstance(req,list) and len(req)==3 and req[0]=='REQ' and isinstance(req[2],dict)
                and req[2].get('cache',[None])[:1] in (['set_primal_protocol'],['get_user_relays_2'])):
                ws.send(json.dumps(['EOSE',req[1]]))
                print('PASS isolated cache response',req[2]['cache'][0],flush=True)
        ws.on_message(message)
    b.route_web_socket('**/*',cache)
    def assets(route):
        u=route.request.url
        if route.request.method=='GET' and (u in ('https://primal.net/','https://primal.net/home') or re.fullmatch(r'https://primal[.]net/assets/[a-zA-Z0-9._/-]+[.](js|css)',u)):
            return route.fulfill(response=route.fetch(timeout=12000,max_redirects=0))
        route.abort()
    b.route('https://**/*',assets)
    b.route('http://**/*',lambda r:r.abort())
    inspector=b.new_page()
    inspector.goto('chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/options/options.html')
    inspector.on('console',lambda m:print(m.text[:90],flush=True) if m.text.startswith('Status:') else None)
    inspector.evaluate('''() => {
        chrome.storage.onChanged.addListener(c=>{if(c.nostrLast)console.log("Status:"+c.nostrLast.newValue.code)});
        chrome.tabs.onUpdated.addListener((id,c,t)=>{if(t.url?.startsWith("https://primal.net/"))console.log("Status:"+JSON.stringify([c.status,!!c.url,!!t.pendingUrl,t.active]))});
    }''')
    for guest in [True]:
        if not guest:
            b.clear_cookies()
            # Start from the normal fresh installation state.
            previous.evaluate('localStorage.clear()')
            previous.close()
        previous=login(b,password,guest)
        previous.wait_for_timeout(3000)
    signal.alarm(0)

def login(b,password,guest):
    site=b.new_page()
    if guest: site.add_init_script("if(!localStorage.loginType)localStorage.setItem('loginType','guest')")
    print('Starting', 'manual' if guest else 'first-visit',flush=True)
    site.bring_to_front()
    site.on('pageerror',lambda err: print('Client load error', type(err).__name__,flush=True))
    site.on('framenavigated',lambda f:print('Site route',f.url.split('?')[0][:49],flush=True) if f==site.main_frame else None)
    site.on('console',lambda m:print('Observed public key request',flush=True) if m.text=='fixture:public_key' else print(m.text,flush=True) if re.fullmatch('fixture:kind [0-9]{1,5}',m.text) else None)
    site.add_init_script("""window.addEventListener('message',e=>{
        if(e.source===window && e.data?.solcryptRequest && e.data.method==='get_public_key') console.log('fixture:public_key');
        if(e.source===window && e.data?.solcryptRequest && e.data.method==='sign_event') {
            const kind=JSON.parse(e.data.event).kind;
            if(Number.isInteger(kind)) console.log('fixture:kind '+kind);
        }
    });""")
    if guest:
        site.goto('https://primal.net/',wait_until='domcontentloaded')
        site.get_by_text('Get Started',exact=True).first.click()
        site.get_by_text('Advanced login options',exact=True).first.click()
        site.get_by_text('Browser Extension',exact=True).first.click()
    start=time.monotonic()
    with b.expect_page(timeout=25000) as handle:
        if guest: site.get_by_text('Login Now',exact=True).first.click()
        else: site.goto('https://primal.net/',wait_until='domcontentloaded')
        print('Provider',site.evaluate('typeof window.nostr?.getPublicKey'),flush=True)
    page=handle.value
    page.wait_for_url('chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/popup/approval.html')
    page.locator('#allow:enabled').wait_for()
    assert page.inner_text('#origin')=='https://primal.net'
    assert 'get_public_key' in page.inner_text('#method')
    print('Production Primal popup ms',round(1000*(time.monotonic()-start)),flush=True)
    key=page.locator('input[type=radio]').first.input_value()
    page.locator('input[type=radio]').first.check()
    page.wait_for_timeout(11500)
    assert page.is_hidden('#password')
    page.click('#retry')
    site.wait_for_function('k=>localStorage.pubkey===k',arg=key,timeout=10000)
    assert site.evaluate("localStorage.loginType==='extension'")
    site.wait_for_timeout(5000)
    print('Delayed production login',site.evaluate('k=>localStorage.pubkey===k',key),'extra prompts',len([x for x in b.pages if '/popup/approval.html' in x.url]),flush=True)
    # NIP-19 nprofile TLV (first 272 bits encode type 0, length 32, public key).
    def visible_account():
        assert site.evaluate("k=>localStorage.pubkey===k && localStorage.loginType==='extension'",key)
        abc='qpzry9x8gf2tvdw0s3jn54khce6mua7l'
        links=site.locator('a[href^="/p/nprofile1"]:visible')
        for href in links.evaluate_all('a=>a.map(x=>x.getAttribute("href"))'):
            data=href.split('nprofile1')[1][:55]
            if len(data)!=55 or any(c not in abc for c in data):continue
            bits=''.join(format(abc.index(c),'05b') for c in data)
            if int(bits[:272],2)==int('0020'+key,16):return True
        return False
    print('Initial rendered matching profile',visible_account(),flush=True)
    assert visible_account()
    print('Rendered profile confirmed. Reopening the home page.',flush=True)
    site.bring_to_front()
    with b.expect_page(timeout=18000) as opened:
        site.reload(wait_until='domcontentloaded')
    fresh=opened.value
    fresh.locator('#allow:enabled').wait_for()
    assert fresh.inner_text('#origin')=='https://primal.net' and 'get_public_key' in fresh.inner_text('#method')
    fresh.locator('input[value="'+key+'"]').check()
    # No typing or extra delay on a normal fresh login.
    assert fresh.is_hidden('#password')
    fresh.click('#allow')
    site.wait_for_timeout(4500)
    assert visible_account()
    print('PASS Primal rendered same identity after fresh-document review',flush=True)
    site.bring_to_front()
    editor=site.locator('textarea[id$="new_note_text_area"]:visible').first
    if not editor.count(): site.get_by_text('New Note',exact=True).first.click(timeout=5000)
    placeholder=site.get_by_text('Say something on nostr...',exact=True).first
    if placeholder.is_visible(): placeholder.click()
    else: editor.click()
    editor.fill('SolCrypt offline composer fixture')
    site.evaluate("""window.addEventListener('message', e=>{
        const r=e.data?.result;
        if(e.source===window && e.data?.solcryptAnswer && r?.kind===1 && r.content==='SolCrypt offline composer fixture' && r.pubkey===localStorage.pubkey && r.sig?.length===128)window.fixtureSigned=true;
    })""")
    with b.expect_page(timeout=12000) as opened:
        site.get_by_role('button',name='Post',exact=True).last.click(timeout=6000)
    review=opened.value
    review.locator('#allow:enabled').wait_for()
    assert review.inner_text('#origin')=='https://primal.net' and 'SolCrypt offline composer fixture' in review.inner_text('#event')
    review.locator('input[value="'+key+'"]').check()
    assert review.is_hidden('#password')
    review.click('#allow')
    site.wait_for_function('()=>window.fixtureSigned===true',timeout=7000)
    print('PASS production Primal composer received reviewed kind 1, all publication disabled',flush=True)
    site.bring_to_front()
    site.wait_for_timeout(3000)
    site.add_init_script("""window.addEventListener('message',e=>{
        if(e.source===window && e.data?.solcryptAnswer && !e.data.result)window.refused=true;
    })""")
    with b.expect_page(timeout=12000) as opened: site.reload(wait_until='domcontentloaded')
    cancel=opened.value
    cancel.locator('#allow:enabled').wait_for()
    assert cancel.inner_text('#origin')=='https://primal.net' and 'get_public_key' in cancel.inner_text('#method')
    from nip07_fixture import deny_popup
    deny_popup(cancel)
    site.wait_for_function("()=>window.refused && localStorage.loginType==='guest' && !localStorage.pubkey",timeout=8000)
    print('PASS Primal refused on explicit denial, guest restored',flush=True)
    return site
