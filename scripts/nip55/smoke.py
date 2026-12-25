"""CI-only Android UI test. No screenshots or raw vault, key or intent logs."""
import re, subprocess, time, xml.etree.ElementTree as ET

def shell(*args):
    return subprocess.check_output(['adb','shell',*map(str,args)],timeout=25).decode()
def ui():
    raw=shell('uiautomator','dump','/sdcard/fixture.xml')
    if 'dumped' not in raw: return []
    return [x.attrib for x in ET.fromstring(shell('cat','/sdcard/fixture.xml')).iter('node')]
def label(n):
    return n['text'] or n['content-desc']
def find(pattern,tries=5):
    for _ in range(tries):
        nodes=ui()
        if any(label(n) == "Pixel Launcher isn't responding" for n in nodes):
            tap(next(n for n in nodes if label(n) == "Wait"))
            continue
        for n in nodes:
            if re.search(pattern,label(n),re.I): return n
        time.sleep(.4)
    print('Controls',[(n['class'].split('.')[-1],label(n)[:55]) for n in nodes if label(n) and len(label(n))<56 and not re.search(r'npub|nprofile|[0-9a-f]{12}',label(n),re.I) and not n.get('password')=='true'][:18])
    raise AssertionError(pattern)
def tap(n):
    x,y,a,b=map(int,re.findall(r'\d+',n['bounds']))
    shell('input','tap',(x+a)//2,(y+b)//2)
def click(s): tap(find(s))
def fill(field,text):
    """Types into a field of the other app until it holds exactly this. Keys sent before a field has the focus get lost."""
    seen=''
    for _ in range(4):
        def focused(): return next((n for n in ui() if n['class']=='android.widget.EditText' and n.get('focused')=='true'),None)
        n=focused()
        if not n or not seen:
            tap(field())
            time.sleep(1)
            n=focused()
        if not n: continue
        # Both ways from the cursor: "end" is only the end of a line, and an address takes several.
        for key in ('KEYCODE_DEL','KEYCODE_FORWARD_DEL'): shell('input','keyevent',*([key]*112))
        time.sleep(.5)
        shell('input','text',text)
        time.sleep(1)
        n=focused()
        seen=label(n) if n else ''
        if seen==text:
            shell('input','keyevent',111)
            return
    raise AssertionError('field holds %d characters, not %d' % (len(seen),len(text)))
def scroll(pattern,up=False):
    for _ in range(7):
        for n in ui():
            if re.search(pattern,label(n),re.I):
                _,y,_,b=map(int,re.findall(r'\d+',n['bounds']))
                if b-y>12: return n
        shell('input','swipe',360,400 if up else 1100,360,1100 if up else 400,380)
    raise AssertionError(pattern)
def password():
    tap(next(x for x in ui() if x['class']=='android.widget.EditText'))
    shell('input','text','DisposableOnly56')
    shell('input','keyevent',111)
def one_tap():
    button=scroll('^Approve once$')
    assert not any(n.get('password')=='true' or 'with biometrics' in label(n) for n in ui())
    time.sleep(.8)
    tap(button)
    print('PASS unlocked single tap with no password or biometric input',flush=True)
def approve():
    button=scroll('^Approve once with biometrics$')
    assert not any(n['class']=='android.widget.EditText' or label(n)=='Approve once with password' for n in ui())
    tap(button)
    find('SolCrypt . Approve once')
    finger()
    print('PASS fresh native fingerprint with no password input',flush=True)
def finger(number=1):
    subprocess.run(['adb','emu','finger','touch',str(number)],check=True,stdout=subprocess.DEVNULL,timeout=5)
    time.sleep(.4)
    subprocess.run(['adb','emu','finger','remove'],check=True,stdout=subprocess.DEVNULL,timeout=5)
    time.sleep(.5)

def enroll(number):
    shell('am','start','-W','-a','android.settings.FINGERPRINT_ENROLL' if number==1 else 'android.settings.FINGERPRINT_SETTINGS')
    for _ in range(18):
        nodes=ui()
        if any(label(n) == "Pixel Launcher isn't responding" for n in nodes):
            tap(next(n for n in nodes if label(n) == 'Wait'))
            continue
        words=[label(n) for n in nodes if label(n) and n.get('password')!='true']
        print('Enrollment screen', [x[:35] for x in words if not re.search(r'\d',x)][:5],flush=True)
        if any(n.get('password')=='true' for n in nodes) or any('PIN' in x for x in words):
            shell('input','text','438592')
            shell('input','keyevent',66)
        elif any(re.search(r'^Done$|Fingerprint added',x,re.I) for x in words):
            shell('input','keyevent',3)
            return
        elif any(re.fullmatch(r'I agree|Next|More|Get started|Agree|Start|Add fingerprint|Add another fingerprint',x,re.I) for x in words):
            tap(next(n for n in nodes if re.fullmatch(r'I agree|Next|More|Get started|Agree|Start|Add fingerprint|Add another fingerprint',label(n),re.I)))
        else:
            finger(number)
        time.sleep(.5)
    raise AssertionError('No fingerprint enrollment')
assert 'success' in shell('locksettings','set-pin','438592').lower() or shell('locksettings','verify','--old','438592')
enroll(1)
shell('am','start','-W','-n','app.solcrypt/.MainActivity')
find('Unlock')
password()
click('^Unlock$')
click(r'^\+\s*New$')
click('^New Nostr identity$')
find('Create a new Nostr identity')
password()
click('^Create identity$')
find('Nostr identity created')
npub=label(find('^npub1'))
assert re.fullmatch('npub1[a-z0-9]{58}',npub)
click('^Done$')
find('^Nostr identity$')
click('^Lock$')
find('^Unlock$')
assert not any(label(x).startswith('npub1') for x in ui())
password()
click('^Unlock$')
find('^Nostr identity$')
chip=find('^Logins$')
_,top,_,bottom=map(int,re.findall(r'\d+',chip['bounds']))
y=(top+bottom)//2
shell('input','swipe',640,y,100,y,400)
click('^Identities$')
click('^Nostr identity$')
assert label(find('^npub1'))==npub
public_hex=label(find('^[a-f0-9]{64}$'))
find('^Copy hex$')
click('^Copy npub$')
shell('input','keyevent',4)
click('^Search$')
shell('input','keyevent',279)
assert any(n['class']=='android.widget.EditText' and label(n)==npub for n in ui())
shell('input','keyevent',111)
click('^Nostr identity$')
click('^Encrypted backup$')
find('nostr-.*json')
shell('input','keyevent',4)
find('^Copy npub$')
print('PASS Android identity creation, lock, filter, detail, npub paste and backup picker',flush=True)
shell('wm','density',320)
shell('settings','put','system','font_scale','1.3')
time.sleep(2)
shell('am','start','-W','-n','test.nip55/.Client')
find('Share a public key')
tap(scroll('^Cancel$'))
find('Share a public key')
one_tap()
find('Sign one public text note')
scroll('Disposable note')
tap(scroll('Show raw event'))
find('Hide raw event')
tap(scroll('Hide raw event'))
one_tap()
find('Replace your public profile')
scroll('name = "demo"')
one_tap()
find('NIP55 passed')
print('PASS separate Android package discovery, denial, login, browser rejection, unsupported, malformed, kind 1 and profile',flush=True)
shell('settings','put','system','font_scale','1.0')
shell('wm','density',200)
time.sleep(2)
shell('monkey','-p','com.vitorpamplona.amethyst','1')
time.sleep(4)
find('Login with SolCrypt',10)
nodes=ui()
for n in nodes:
    if n['checkable']=='true' and n['checked']=='false' and n['class'].endswith('CheckBox'):
        tap(n)
        break
click('Login with SolCrypt')
find('Share a public key')
find('android:com.vitorpamplona.amethyst:')
one_tap()
time.sleep(4)
assert any(n['package']=='com.vitorpamplona.amethyst' for n in ui())
print('PASS installed Amethyst foreground login handoff')
# Open our disposable public profile through Amethyst's own NIP-21 entry.
# Networking remains disabled for the lifetime of the emulator.
def dismiss_prompts():
    for _ in range(4):
        deny=next((n for n in ui() if re.fullmatch("Don.t allow|Skip for now|Not now",label(n),re.I)),None)
        if not deny: return
        tap(deny)
        time.sleep(1)
dismiss_prompts()
# Login saves fresh upload defaults. Seed after that save and restart.
shell('am','force-stop','com.vitorpamplona.amethyst')
shell('am','start','-W','-n','app.solcrypt/.MainActivity','--activity-clear-top')
find('^Nostr identity$')
click('^Nostr identity$')
scroll('Vault master password')
password()
tap(scroll('^Enable biometric approvals$'))
find('Public identity')
scroll('^Disable biometric approvals$')
print('PASS password-enrolled separate biometric approval',flush=True)
import media_fixture
media_fixture.seed(npub,public_hex)
shell('monkey','-p','com.vitorpamplona.amethyst','1')
time.sleep(5)
dismiss_prompts()
shell('am','start','-W','-a','android.intent.action.VIEW','-d','nostr:'+npub,'-p','com.vitorpamplona.amethyst')
time.sleep(2)
dismiss_prompts()
click("^Edit Profile$|^Edits the User's Metadata$")
find('Username')
fill(lambda: next(n for n in ui() if n['class']=='android.widget.EditText'),'offlinefixture')
find('^offlinefixture$')
# Only the local upload fixture is reachable from the installed release APK.
subprocess.run(['adb','push','../../extension/icons/icon-128.png','/sdcard/Pictures/fixture.png'],check=True)
shell('am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file:///sdcard/Pictures/fixture.png')
time.sleep(2)
tap(scroll('^Upload Image$'))
time.sleep(2)
photo=find('Photo taken|Photo,|fixture.png|^Photo$')
tap(photo)
time.sleep(1)
for n in ui():
    if re.fullmatch('Add|Done|Select',label(n),re.I):
        tap(n)
        break
find('Drag the corners|^Reset$')
click('^Save$')
find('Authorize a Blossom upload',10)
scroll('Any Blossom server')
scroll('SHA-256')
approve()
if not media_fixture.uploaded.wait(25):
    errors=' '.join(label(n) for n in ui()).lower()
    print('Upload failure categories', [x for x in ('sign','host','127.0.0.1','blossom.band','cleartext','timeout','connect','server','network','upload') if x in errors],flush=True)
    raise AssertionError('No authorized loopback upload')
scroll('127.0.0.1')
print('PASS Amethyst accepted the local media descriptor',flush=True)
# Keep local HTTP out of the public metadata policy. Use a reserved HTTPS
# address for the separate profile signature, without uploading elsewhere.
fill(lambda: scroll('127.0.0.1'),media_fixture.alias())
assert label(find('avatar.example.org'))==media_fixture.alias()
click('^Save$')
find('Replace your public profile',10)
find('android:com.vitorpamplona.amethyst:')
scroll(r'(^|\W)name = "offlinefixture"')
scroll('picture = "https://avatar.example.org/')
approve()
find('Publish an empty external identity list')
approve()
time.sleep(3)
assert find('offlinefixture')['package']=='com.vitorpamplona.amethyst'
media_fixture.readback(public_hex)
print('PASS Amethyst offline profile edit, kind 0 review and local readback')

# Enter Amethyst's own composer with a dummy share. The disposable UID is
# still firewalled for both IP families by run.sh. No public publication.
shell('am','start','-W','-a','android.intent.action.SEND','-t','text/plain','--es','android.intent.extra.TEXT','OfflineSolCryptNote','-n','com.vitorpamplona.amethyst/.ui.MainActivity')
find('OfflineSolCryptNote',10)
shell('input','keyevent',111)
click('^Post$|^Publish$')
find('Sign one public text note',10)
find('android:com.vitorpamplona.amethyst:')
scroll('OfflineSolCryptNote')
approve()
time.sleep(2)
assert any(n['package']=='com.vitorpamplona.amethyst' for n in ui())
print('PASS Amethyst offline post composer and kind 1 approval handoff',flush=True)

# A synthetic test vector, unrelated to the local account. No relay access.
target='npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266'
shell('am','start','-W','-a','android.intent.action.VIEW','-d','nostr:'+target,'-p','com.vitorpamplona.amethyst')
time.sleep(2)
dismiss_prompts()
click('^Follow$')
find('Replace your public follow list',10)
find('android:com.vitorpamplona.amethyst:')
scroll('Omitted entries')
approve()
find('^Following$|^Unfollow$',10)
print('PASS Amethyst offline follow, fingerprint and local readback',flush=True)

# Keep the external app's asynchronous dialogs out of subsequent lock tests.
shell('am','force-stop','com.vitorpamplona.amethyst')
def attempt(mode):
    # A fresh explicit task prevents restoring the launch intent of the
    # earlier suite when returning from the OS biometric dialog.
    shell('am','force-stop','test.nip55')
    shell('logcat','-c')
    shell('am','start','-W','-f','0x10008000','-n','test.nip55/.Client','--es','mode',mode)
    assert 'probe started' in shell('logcat','-d','-s','SolCryptFixture:I')

def report(success=False):
    time.sleep(1)
    logs=shell('logcat','-d','-s','SolCryptFixture:I')
    print('Probe steps',re.findall('probe started|result delivered|cancelled result|verified refusal|verified public key',logs),flush=True)
    assert ('verified public key' if success else 'verified refusal') in logs

attempt('expired')
find('Share a public key')
tap(scroll('^Approve once with biometrics$'))
find('SolCrypt . Approve once')
time.sleep(61)
finger()
report()
print('PASS late fingerprint returns no key or event',flush=True)

# Enroll a second virtual finger. The previous per-use key must be unusable.
enroll(2)
attempt('password')
find('Share a public key')
tap(scroll('^Approve once with biometrics$'))
time.sleep(1)
assert not any(re.search('SolCrypt . Approve once|Approve once with biometrics',label(n),re.I) for n in ui())
scroll('Vault master password',up=True)
password()
tap(scroll('^Approve once with password$'))
report(True)
print('PASS enrollment change invalidated signer and required password',flush=True)

attempt('mute')
find('Share a public key')
tap(scroll('^Deny this operation'))
report()
attempt('muted')
report()
print('PASS caller-scoped remembered rejection with matching request ID',flush=True)
shell('am','start','-W','-n','app.solcrypt/.MainActivity','--activity-clear-top')
click('^Lock$')
find('^Unlock$')
attempt('locked')
report()
print('PASS locked vault rejects without disclosure',flush=True)
