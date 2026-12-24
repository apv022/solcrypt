"""Only for the disposable, locally intercepted HTTPS pages in the two-browser CI test."""
def deny_popup(page):
    # The real Deny handler closes its own target during Playwright mouse-up.
    # Require closure and let the caller verify the rejection in the page.
    from playwright.sync_api import Error
    try:
        page.click('#deny',no_wait_after=True)
    except Error as err:
        if not page.is_closed() or 'Target page, context or browser has been closed' not in str(err): raise
    if not page.is_closed(): page.wait_for_event('close',timeout=3000)

def prompts(browser,site,password,expected=None):
    site.bring_to_front()
    site.wait_for_function("!!window.nostr")
    def ask(operation):
        with browser.expect_page() as opened:
            site.evaluate("window.resultKey = ("+operation+").catch(()=>null); undefined")
        popup=opened.value
        popup.wait_for_url("chrome-extension://nophamhaahdfdhocbagichcklnlnngdi/popup/approval.html")
        popup.locator('#allow:enabled').wait_for()
        assert popup.inner_text('#origin') == site.evaluate('location.origin')
        popup.bring_to_front()
        return popup
    def approve(popup):
        if expected: popup.fill('#password',password)
        else: assert popup.is_hidden('#password')
        popup.click('#allow')
        return site.evaluate('window.resultKey')
    # Record how long the full login takes under automation. Human typing
    # varies and Primal may retry even while the signer window is still open.
    import time
    start=time.monotonic()
    p=ask('(()=>{const key=nostr.getPublicKey();setTimeout(()=>{history.replaceState({}, "", "/home");history.replaceState({}, "", "/home")},20);return key})()')
    key=p.locator('input[type=radio]').first.input_value()
    if expected:
        assert p.locator('input[type=radio]').evaluate_all('(xs,k)=>xs.some(x=>x.value===k)',expected)
        key=expected
    p.locator('input[type=radio][value="'+key+'"]').check()
    p.check('#remember')
    assert approve(p)==key
    site.evaluate('history.replaceState({}, "", "/login")')
    print('PASS same-document login route retained',flush=True)
    print('Automated public key login in ms',round(1000*(time.monotonic()-start)),flush=True)
    site.bring_to_front()
    site.wait_for_timeout(2800)
    p=ask('nostr.getPublicKey()')
    assert p.locator('input[type=radio]:checked').input_value()==key
    assert not p.is_checked('#remember')
    deny_popup(p)
    assert site.evaluate('window.resultKey') is None
    site.bring_to_front()
    site.wait_for_timeout(2800)
    p=ask('nostr.signEvent({kind:1,tags:[],created_at:Math.floor(Date.now()/1000),content:"<b>fixture</b>"})')
    assert '<b>fixture</b>' in p.inner_text('#event') and not p.locator('#event b').count()
    p.locator('input[type=radio][value="'+key+'"]').check()
    event=approve(p)
    assert event['pubkey']==key and event['content']=='<b>fixture</b>' and len(event['sig'])==128
    site.bring_to_front()
    site.wait_for_timeout(2800)
    assert site.evaluate('nostr.signEvent({kind:23194,tags:[],created_at:Math.floor(Date.now()/1000),content:"wallet"}).then(()=>false,()=>true)')
    p=ask('nostr.getPublicKey()')
    p.close()
    assert site.evaluate('window.resultKey') is None
    print('PASS installed NIP-07 popup, origin, public key, denial, signed note, wallet rejection and close',flush=True)

    site.bring_to_front()
    site.wait_for_timeout(2800)
    reaction='nostr.signEvent({kind:7,tags:[["e","a".repeat(64)],["p","b".repeat(64)]],created_at:Math.floor(Date.now()/1000),content:"+"})'
    p=ask(reaction)
    assert 'reaction' in p.inner_text('#operation')
    p.click('#mute')
    assert site.evaluate('window.resultKey') is None
    site.bring_to_front()
    site.wait_for_timeout(2800)
    assert site.evaluate(reaction+'.then(()=>false,()=>true)')
    print('PASS per-origin identity pin still prompts and reaction denial persists within session',flush=True)
    return event

def public_actions(browser,site,password,note):
    import json,time
    relay='wss://relay.example.org'
    key=note['pubkey']
    for kind,title,tags,content in [
            (3,'follow list',[['p',key,'','Alias']],'{}'),
            (10002,'relay list',[['r',relay,'read']],''),
            (6,'Repost',[['e',note['id'],relay,key],['p',key],['k','1']],json.dumps(note))]:
        tags.append(['client','Primal Web'])
        if kind==6: tags[0]=tags[0][:2]
        site.bring_to_front()
        site.wait_for_timeout(2800)
        original=dict(kind=kind,tags=tags,content=content,pubkey=key,created_at=int(time.time()))
        with browser.expect_page() as opened:
            site.evaluate('e=>{window.approved=nostr.signEvent(e).catch(()=>null)}',original)
        p=opened.value
        p.locator('#allow:enabled').wait_for()
        assert title in p.inner_text('#operation') and p.inner_text('#origin')==site.evaluate('location.origin')
        assert ('Omitted entries' if kind!=6 else key) in p.inner_text('#warning')
        if kind==6: assert 'Missing NIP-18' in p.inner_text('#warning')
        p.bring_to_front()
        assert p.is_hidden('#password')
        p.click('#allow')
        signed=site.evaluate('window.approved')
        assert signed and all(signed[k]==v for k,v in original.items()) and len(signed['sig'])==128
    print('PASS installed follow and relay list replacements and verified public repost',flush=True)
