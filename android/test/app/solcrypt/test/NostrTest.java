package app.solcrypt.test;

import app.solcrypt.core.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.math.BigInteger;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.prng.FixedSecureRandom;
import org.bouncycastle.crypto.signers.BIP340Signer;

final class NostrTest {
    static void register(String root) {
        T.test("Signer application choices are scoped and expire", () -> {
            T.check(SignerChoices.requested("[{\"type\":\"sign_event\",\"kind\":22242},{\"type\":\"nip44_decrypt\"}]")
                .contains("sign_event kind 22242"), "display requested scopes");
            T.throwsA(SecurityException.class, () -> SignerChoices.requested("{}"), "invalid permission list");
            SignerChoices c = new SignerChoices();
            c.remember("app:cert","sign_event kind 1",null,0);
            T.check(c.lookup("app:cert","sign_event kind 1",1).denied(), "muted");
            T.check(c.lookup("app:other","sign_event kind 1",1) == null, "certificate");
            T.check(c.lookup("app:cert","sign_event kind 7",1) == null, "kind");
            T.check(c.all(600000).isEmpty(), "expiry");
            c.remember("app:cert","get_public_key","key",610000);
            long generation = c.generation();
            c.reset(c.all(610001).get(0));
            T.check(c.generation() != generation && c.all(610001).isEmpty(), "reset");
        });
        T.test("All official BIP340 signing and verification vectors", () -> {
            List<String> rows = Files.readAllLines(Paths.get(root, "testdata/bip340.csv"));
            T.check(rows.size() == 19, "vector count");
            for (String row : rows) {
                String[] f = row.split(",");
                byte[] msg = Crypto.unhex(f[4]), sig = Crypto.unhex(f[5]);
                BIP340Signer signer = new BIP340Signer();
                if (!f[1].isEmpty()) {
                    ECPrivateKeyParameters k = new ECPrivateKeyParameters(new BigInteger(f[1], 16), BIP340Signer.getDomain());
                    signer.init(true, new ParametersWithRandom(k, new FixedSecureRandom(Crypto.unhex(f[3]))));
                    signer.update(msg, 0, msg.length);
                    T.check(Arrays.equals(sig, signer.generateSignature()), "sign " + f[0]);
                    k.destroy();
                }
                ECPublicKeyParameters pub = BIP340Signer.decodePublicKey(Crypto.unhex(f[2]));
                boolean valid = false;
                if (pub != null) {
                    signer.init(false, pub);
                    signer.update(msg, 0, msg.length);
                    valid = signer.verifySignature(sig);
                }
                T.check(valid == Boolean.parseBoolean(f[6]), "verify " + f[0]);
            }
        });
        T.test("Nostr shared BIP340, NIP-19, encrypted key and Quartz request", () -> {
            Map<String,Object> v = Json.obj(Json.parse(new String(Files.readAllBytes(Paths.get(root, "testdata/nostr.json")), StandardCharsets.UTF_8)));
            byte[] key = new byte[32];
            key[31] = 3;
            String pub = (String) v.get("pub");
            T.check(Nostr.npub(pub).equals(v.get("npub")), "npub");
            T.check(Arrays.equals(key, Crypto.open(new byte[32], new byte[12], Crypto.unb64((String)v.get("sealed")), "solcrypt/nostr/v1/" + pub)), "envelope");
            String raw = Json.write(Json.map("kind", 1, "created_at", 1000, "tags", Arrays.asList(Arrays.asList("t","dummy")),
                "content", "<&> ☀", "id", v.get("id"), "pubkey", pub, "sig", ""));
            Nostr.parse(raw, pub, 1000);
            for (String bad : Arrays.asList(raw.replace("1000","1001"), raw.replace("1000","01000"),
                    raw.replace("dummy","wrong"),raw.replaceFirst("1,", "22242,"),raw.replaceFirst("1,", "1,\"kind\":1,"))) {
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(bad, pub, 1000), "malformed");
            }
        });
        T.test("Nostr creation, refold, signing, block and lock", () -> {
            Session s = new Session(new Clock("synthetic"));
            s.setup("disposable", Crypto.MIN_ITER);
            for (Object b : s.encrypt(Collections.singletonList(Nostr.create(s)))) s.addVaultBody(b);
            String pub = s.vault().nostrKeys().get(0);
            String note = "{\"kind\":1,\"content\":\"#test %25\",\"tags\":[],\"created_at\":1000}";
            String signed = Nostr.sign(s, pub, note, 1000);
            T.check(signed.contains(pub), "signed");
            T.check(!signed.equals(Nostr.sign(s, pub, note, 1000)), "fresh signing randomness");
            T.throwsA(IllegalArgumentException.class, () -> Nostr.backup(s, pub, "🌿🌿🌿🌿🌿🌿"), "short Unicode passphrase");
            String relay = "wss://relay.example.org";
            String noteId = (String)Json.obj(Json.parse(signed)).get("id");
            List<List<String>> targets = Arrays.asList(Arrays.asList("p",pub),Arrays.asList("e",noteId,relay,pub),Arrays.asList("k","1"));
            for (int kind : new int[]{3,6,10002}) {
                Object entries = kind==3 ? Arrays.asList(Arrays.asList("p",pub,"","Alias")) :
                        kind==6 ? targets : Arrays.asList(Arrays.asList("r",relay,"write"));
                String bodyText = kind==3 ? "{}" : kind==6 ? signed : "";
                String request = Json.write(Json.map("kind",kind,"created_at",1000,"content",bodyText,"tags",entries));
                Map<String,Object> result = Json.obj(Json.parse(Nostr.sign(s,pub,request,1000)));
                T.check(Long.valueOf(kind).equals(result.get("kind")) && bodyText.equals(result.get("content")), "public list or repost");
                String invalid = request.replace("Alias","bad\\nlabel").replace("wss://","https://");
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(invalid,pub,1000), "invalid tag");
            }
            for (String tampered : Arrays.asList(signed.replace("#test","changed"),signed.replace((String)Json.obj(Json.parse(signed)).get("sig"),String.join("",Collections.nCopies(128,"0"))))) {
                String invalid = Json.write(Json.map("kind",6,"created_at",1000,"content",tampered,"tags",targets));
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(invalid,pub,1000), "invalid original");
            }
            for (int kind : new int[]{3,10002}) {
                String empty = Json.write(Json.map("kind",kind,"created_at",1000,"content","","tags",Collections.emptyList()));
                if (kind==3) Nostr.parse(empty,pub,1000);
                else T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(empty,pub,1000), "empty relays");
                List<String> ref = kind==3 ? Arrays.asList("p",pub) : Arrays.asList("r",relay);
                String duplicate = Json.write(Json.map("kind",kind,"created_at",1000,"content","","tags",Arrays.asList(ref,ref)));
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(duplicate,pub,1000), "duplicate");
            }
            for (int kind : new int[]{7,1111,30023}) {
                List<List<String>> refs = kind == 7 ? Arrays.asList(Arrays.asList("e",pub), Arrays.asList("p",pub))
                    : kind == 1111 ? Arrays.asList(Arrays.asList("e",pub), Arrays.asList("E",pub), Arrays.asList("k","1"), Arrays.asList("K","1"))
                    : Arrays.asList(Arrays.asList("d","article"));
                String social = Json.write(Json.map("kind",kind,"created_at",1000,"content","+","tags",refs));
                Map<String,Object> result = Json.obj(Json.parse(Nostr.sign(s,pub,social,1000)));
                T.check(Long.valueOf(kind).equals(result.get("kind")), "signed public kind");
                String badSocial = Json.write(Json.map("kind",kind,"created_at",1000,"content","+","tags",Collections.emptyList()));
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(badSocial,pub,1000), "missing target");
            }
            String profile = Json.write(Json.map("name","demo","about","A public bio","displayName","Demo","display_name","Demo",
                "picture","https://example.org/avatar","banner","https://example.org/banner","nip05","demo@example.org","lud16","test.pay@example.org"));
            List<List<String>> tags = Arrays.asList(Arrays.asList("name","demo"));
            String body = Json.write(Json.map("kind",0,"created_at",1000,"content",profile,"tags",tags));
            Map<String,Object> signedProfile = Json.obj(Json.parse(Nostr.sign(s,pub,body,1000)));
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(
                Json.write(Arrays.asList(0,pub,1000,0,tags,profile)).getBytes(StandardCharsets.UTF_8));
            T.check(Crypto.hex(digest).equals(signedProfile.get("id")), "profile kind binding");
            T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(body.replaceFirst("Demo","Other"),pub,1000),"conflicting aliases");
            BIP340Signer verifier = new BIP340Signer();
            verifier.init(false,BIP340Signer.decodePublicKey(Crypto.unhex(pub)));
            verifier.update(digest,0,32);
            T.check(verifier.verifySignature(Crypto.unhex((String)signedProfile.get("sig"))),"signed metadata");
            for (String bad : Arrays.asList("{}", "{\"name\":1}", "{\"name\":\"a\",\"name\":\"b\"}",
                    "{\"wallet\":\"test\"}", "{\"picture\":\"javascript:alert(1)\"}", "{\"picture\":\"https://-bad.example.org/\"}", "{\"nip05\":\"bad\"}", "{\"lud16\": \"a@-bad.org\"}", "{\"lud16\": \"x@host\"}", "{\"lud16\": \"a..b@example.org\"}", "{\"lud16\": \"x@example.org/pay\"}", "{\"lud16\": \"x@example.org:443\"}", "{\"lud16\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.org\"}", "{\"lud16\": \"x@127.0.0.1\"}", "{\"lud16\": \"a@@example.org\"}")) {
                String malformed = Json.write(Json.map("kind",0,"created_at",1000,"content",bad,"tags",Collections.emptyList()));
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(malformed,pub,1000),"unsafe metadata");
            }
            String auth = Json.write(Json.map("kind",24242,"created_at",1000,"content","Upload fixture",
                "tags",Arrays.asList(Arrays.asList("t","upload"),Arrays.asList("size","152"),
                    Arrays.asList("x",pub),Arrays.asList("expiration","4600"))));
            T.check(Nostr.sign(s,pub,auth,1000).contains("24242"),"one file");
            Nostr.parse(auth.replace("upload","media"),pub,1000);
            Nostr.parse(auth.replace("4600","4601"),pub,1001);
            T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(auth.replace("4600","4602"),pub,1002),"overlong lifetime");
            T.check(Nostr.failureReason(auth.replace("24242","27235"),pub,1000).contains("HTTP"),"HTTP diagnostic");
            T.check(Nostr.failureReason(auth.replace("4600","1000"),pub,1000).contains("expired"),"expired upload");
            T.check(Nostr.failureReason(auth.replace("size","bad"),pub,1000).contains("SHA-256"),"upload tags");
            String reply = Json.write(Json.map("kind",1,"created_at",1000,"content","reply",
                    "tags",Arrays.asList(Arrays.asList("e",noteId,"","reply",pub))));
            Nostr.parse(reply,pub,1000);
            T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(reply.replace("\"\"","null"),pub,1000),"null relay");
            T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(reply.replace("reply","bad"),pub,1000),"bad marker");
            for (String bad : Arrays.asList(auth.replace(pub,""),auth.replace("152","0"),auth.replace("152","99999999"),
                    auth.replace("4600","4601"),auth.replace("4600","1000"),auth.replace("size","x"),
                    auth.replace("upload","get"),auth.replace("upload","list"),auth.replace("upload","delete"),
                    auth.replace("24242","27235"),auth.replace("size","wallet"))) {
                T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(bad,pub,1000),"invalid upload");
            }
            String empty = Json.write(Json.map("kind",10011,"created_at",1000,"content","","tags",Collections.emptyList()));
            T.throwsA(IllegalArgumentException.class, () -> Nostr.sign(s,pub,empty,1000),"standalone identity list");
            for (String bad : Arrays.asList(empty.replace("[]","[[\"i\",\"github:fake\"]]"), empty.replace("\"\"", "\"payload\""), empty.replace("10011","10002"))) {
                T.throwsA(IllegalArgumentException.class, () -> Nostr.sign(s,pub,bad,1000,true),"expanded follow-up");
            }
            String tagged = empty.replace("[]","[[\"client\",\"Amethyst\"]]");
            Nostr.parse(tagged,pub,1000,true);
            T.throwsA(IllegalArgumentException.class, () -> Nostr.parse(tagged.replace("Amethyst","other"),pub,1000,true),"client mismatch");
            Map<String,Object> clear = Json.obj(Json.parse(Nostr.sign(s,pub,empty,1000,true)));
            T.check(Long.valueOf(10011).equals(clear.get("kind")), "empty external identities");
            String backup = Nostr.backup(s, pub, "second disposable");
            Session other = new Session(new Clock("secondary"));
            other.setup("other dummy", Crypto.MIN_ITER);
            for (Object b : other.encrypt(Collections.singletonList(Nostr.restore(other, backup, "second disposable")))) other.addVaultBody(b);
            T.check(other.vault().nostrKeys().contains(pub), "restore");
            other.lock();
            String client = "android:dummy:cert";
            for (Object b : s.encrypt(Collections.singletonList(Nostr.block(s.vault(), client)))) s.addVaultBody(b);
            s.lock();
            T.check(s.vault() == null, "locked");
            s.unlock("disposable");
            T.check(s.vault().nostrKeys().contains(pub) && Nostr.blocked(s.vault(), client), "sync");
        });
    }
}
