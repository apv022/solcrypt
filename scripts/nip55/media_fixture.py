"""Disposable AVD only. Seed just a nonsecret upload preference on first login.
No real profile is read. The only network exception is an adb reverse loopback port.
"""
import base64, hashlib, json, os, re, subprocess, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

base='http://127.0.0.1:18571'
uploaded=threading.Event()
blob=None
digest=None
mime=None

class Endpoint(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,data,typ,head=False):
        self.send_response(200)
        self.send_header('Content-Type',typ)
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        if not head: self.wfile.write(data)
    def do_HEAD(self): self.do_GET(True)
    def do_GET(self,head=False):
        if not digest or not self.path.startswith('/'+digest):
            self.send_error(404)
            return
        self.reply(blob,mime,head)
    def do_PUT(self):
        global blob,digest,mime
        try:
            assert self.path in ('/upload','/media')
            length=int(self.headers['Content-Length'])
            assert 0<length<=20971520
            data=self.rfile.read(length)
            h=hashlib.sha256(data).hexdigest()
            auth=self.headers['Authorization']
            assert auth.startswith('Nostr ')
            event=json.loads(base64.b64decode(auth[6:]))
            assert event['kind']==24242 and event['pubkey']==self.server.public_hex
            tags=dict(event['tags'])
            assert len(tags)==len(event['tags']) and tags['t']==self.path[1:]
            assert tags['x']==h and tags['size']==str(len(data)) and int(tags['expiration'])>time.time()
            verify_event(event,self.server.public_hex)
            blob,digest,mime=data,h,self.headers['Content-Type'].split(';')[0]
            url=base+'/'+h+'.png'
            self.reply(json.dumps(dict(url=url,sha256=h,size=len(data),type=mime,uploaded=int(time.time()))).encode(),'application/json')
            uploaded.set()
            print('PASS loopback Blossom PUT: received original matching hash, length, expiry and verified BIP340 signature',flush=True)
        except Exception as err:
            print('Loopback upload refused at check',err.__traceback__.tb_lineno,flush=True)
            self.send_error(403)

def seed(npub,public_hex):
    assert os.getenv('GITHUB_ACTIONS')=='true' and re.fullmatch('npub1[a-z0-9]{58}',npub)
    def adb(*args,**kwargs):
        return subprocess.check_output(['adb',*args],timeout=30,**kwargs)
    def shell(*args): return adb('shell',*args).decode().strip()
    assert shell('getprop','ro.kernel.qemu')=='1'
    assert re.fullmatch('[a-f0-9]{64}',public_hex)
    srv=ThreadingHTTPServer(('127.0.0.1',18571),Endpoint)
    srv.public_hex=public_hex
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    serve_relay(public_hex)
    adb('root')
    adb('wait-for-device')
    root='/data/user/0/com.vitorpamplona.amethyst/files'
    uid=shell('stat','-c','%u',root.rsplit('/',1)[0])
    assert uid.isdigit() and int(uid)>=10000
    # DataStore Preferences protobuf. Last map entry wins. Only the freshly generated disposable AVD account.
    def field(i,value):
        n=len(value)
        assert n<16384
        return bytes([8*i+2])+ (bytes([n]) if n<128 else bytes([128+n%128,n//128])) + value
    def entry(name,value):return field(1,field(1,name.encode())+field(2,value))
    server=json.dumps(dict(name='Fixture',baseUrl=base+'/',type='Blossom'),separators=(',',':')).encode()
    data=entry('defaultFileServer',field(5,server))+entry('mirrorUploadsToAllServers',b'\x08\x00')
    data+=entry('localRelayServers',field(6,field(1,relay_url.encode())))
    path=root+'/datastore/'+npub+'.preferences_pb'
    assert shell('stat','-c','%u',path)==uid
    assert shell('test -f '+path+' && test ! -L '+path+' && echo ready')=='ready'
    adb('shell','-T','cat >> '+path,input=data)
    for port in ('18571','18572'):
        shell('iptables','-w','-I','OUTPUT','-m','owner','--uid-owner',uid,'-o','lo','-d','127.0.0.1','-p','tcp','--dport',port,'-j','ACCEPT')
    adb('unroot')
    adb('wait-for-device')
    adb('reverse','tcp:18572','tcp:18572')
    adb('reverse','tcp:18571','tcp:18571')

# A local NIP-01 test relay with a separate WebSocket reader. Never forward.
profile=threading.Event()
metadata=None
relay_url='ws://127.0.0.1:18572'
def verify_event(e,key):
    assert e['pubkey']==key
    preimage=[0]+[e[k] for k in ['pubkey','created_at','kind','tags','content']]
    ident=hashlib.sha256(json.dumps(preimage,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
    assert ident==e['id']
    subprocess.run(['java','-cp','../../android/build/bcprov-jdk15to18-1.87.jar:verify','CheckUpload'],
        input=bytes.fromhex(key+ident+e['sig']),check=True,timeout=12)

def serve_relay(public_hex):
    from websockets.sync.server import serve
    from websockets.exceptions import ConnectionClosedError
    def handle(ws):
        try: session(ws)
        except ConnectionClosedError:
            # The fixture force-stops the Android client before lock tests.
            if not profile.is_set(): raise
    def session(ws):
        global metadata
        for message in ws:
            request=json.loads(message)
            if request[0]=='REQ':
                if metadata and request[2]=={'kinds':[0],'authors':[public_hex]}:
                    ws.send(json.dumps(['EVENT',request[1],metadata]))
                ws.send(json.dumps(['EOSE',request[1]]))
            elif request[0]=='EVENT':
                event=request[1]
                if event['kind'] not in (0,1,3,10011) or event['pubkey']!=public_hex: continue
                verify_event(event,public_hex)
                if event['kind']==0:
                    metadata=event
                    profile.set()
                print('PASS private relay accepted kind',event['kind'],flush=True)
                ws.send(json.dumps(['OK',event['id'],True,'']))
    server=serve(handle,'127.0.0.1',18572,max_size=131072)
    threading.Thread(target=server.serve_forever,daemon=True).start()

def alias():
    return 'https://avatar.example.org/'+digest+'.png'

def readback(key):
    from websockets.sync.client import connect
    assert profile.wait(20),'No signed metadata on test relay'
    with connect(relay_url,proxy=None) as ws:
        ws.send(json.dumps(['REQ','readback',{'kinds':[0],'authors':[key]}]))
        msg=json.loads(ws.recv(timeout=5))
        assert msg[:2]==['EVENT','readback']
        verify_event(msg[2],key)
        fields=json.loads(msg[2]['content'])
        assert fields['name']=='offlinefixture', 'display name mismatch'
        assert fields['picture']==alias(), 'avatar URL mismatch'
    # Android fetched the original over HTTP. Fetch the same object under
    # the independently approved HTTPS name using a test-only local trust root.
    import ssl,tempfile
    with tempfile.TemporaryDirectory() as folder:
        cert=folder+'/cert.pem'
        private=folder+'/key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=avatar.example.org','-addext','subjectAltName=DNS:avatar.example.org',
            '-keyout',private,'-out',cert],stderr=subprocess.DEVNULL,check=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,private)
        with ThreadingHTTPServer(('127.0.0.1',0),Endpoint) as server:
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            data=subprocess.check_output(['curl','--disable','-fsS','--max-time','8','--noproxy','*',
                '--connect-to','avatar.example.org:443:127.0.0.1:'+str(server.server_port),
                '--cacert',cert,fields['picture']])
            assert hashlib.sha256(data).hexdigest()==digest
            server.shutdown()
    print('PASS independent kind 0 readback and local HTTPS alias returned uploaded bytes',flush=True)
