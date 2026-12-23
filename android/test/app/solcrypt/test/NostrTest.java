package app.solcrypt.test;

import app.solcrypt.core.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static fr.acinq.secp256k1.Secp256k1CFunctions.*;

final class NostrTest {
    static void register(String root) {
        T.test("Nostr shared BIP340, NIP-19, encrypted key and Quartz request", () -> {
            Map<String,Object> v = Json.obj(Json.parse(new String(Files.readAllBytes(Paths.get(root, "testdata/nostr.json")), StandardCharsets.UTF_8)));
            long ctx = secp256k1_context_create(769);
            byte[] key = new byte[32];
            key[31] = 3;
            String pub = (String) v.get("pub");
            T.check(Nostr.npub(pub).equals(v.get("npub")), "npub");
            byte[] sig = secp256k1_schnorrsig_sign(ctx, new byte[32], key, new byte[32]);
            T.check(Crypto.hex(sig).equals(v.get("sig")), "BIP340");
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
            T.throwsA(IllegalArgumentException.class, () -> Nostr.backup(s, pub, "🌿🌿🌿🌿🌿🌿"), "short Unicode passphrase");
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
