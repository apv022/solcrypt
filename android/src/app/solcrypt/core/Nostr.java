package app.solcrypt.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.BIP340Signer;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.util.BigIntegers;

/** NIP-55 foreground operations only. Secret bytes never enter an Item or an Intent. */
public final class Nostr {
    private Nostr() {}

    private static String url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] hash(String text) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
    }

    public static boolean blocked(Vault vault, String client) throws GeneralSecurityException {
        return !vault.signerValue("b." + url(hash(client))).isEmpty();
    }

    public static MapOp block(Vault vault, String client) throws GeneralSecurityException {
        return vault.signerOp("b." + url(hash(client)), client);
    }

    static ECPrivateKeyParameters privateKey(byte[] key) {
        require(key.length == 32);
        return new ECPrivateKeyParameters(new BigInteger(1, key), BIP340Signer.getDomain());
    }

    static byte[] pub(byte[] key) {
        ECPrivateKeyParameters k = privateKey(key);
        try {
            return new FixedPointCombMultiplier().multiply(k.getParameters().getG(), k.getD())
                .normalize().getAffineXCoord().getEncoded();
        } finally {
            k.destroy();
        }
    }

    static byte[] generate() {
        ECKeyPairGenerator generator = new ECKeyPairGenerator();
        generator.init(new ECKeyGenerationParameters(BIP340Signer.getDomain(), new SecureRandom()));
        ECPrivateKeyParameters k = (ECPrivateKeyParameters) generator.generateKeyPair().getPrivate();
        try {
            return BigIntegers.asUnsignedByteArray(32, k.getD());
        } finally {
            k.destroy();
        }
    }

    /** Returns an inner ciphertext for the existing encrypted vault feed. */
    public static MapOp create(Session session) throws GeneralSecurityException {
        byte[] vk = session.keyCopy();
        if (vk == null) throw new GeneralSecurityException();
        byte[] secret = null;
        try {
            secret = generate();
            return wrap(session, vk, secret);
        } finally {
            Crypto.wipe(vk);
            Crypto.wipe(secret);
        }
    }

    private static MapOp wrap(Session session, byte[] vk, byte[] secret) throws GeneralSecurityException {
        byte[] pub = pub(secret);
        byte[] nonce = Crypto.random(12);
        byte[] blob = Crypto.seal(vk, nonce, secret, "solcrypt/nostr/v1/" + Crypto.hex(pub));
        byte[] data = Arrays.copyOf(nonce, 60);
        System.arraycopy(blob, 0, data, 12, blob.length);
        return session.vault().signerOp("k." + url(pub), Crypto.b64(data));
    }

    private static final byte[] MARKER = "solcrypt/nostr/v1\0".getBytes(StandardCharsets.UTF_8);

    /** Dedicated encrypted file compatible with the desktop signer backup. */
    public static String backup(Session session, String hex, String password) throws GeneralSecurityException {
        require(password.codePointCount(0, password.length()) >= 12);
        byte[] salt = Crypto.random(16), nonce = Crypto.random(12);
        byte[] key = Crypto.deriveKey(password, salt, Crypto.DEFAULT_ITER);
        byte[] data = Arrays.copyOf(MARKER, MARKER.length + 32);
        byte[] secret = null;
        try {
            secret = read(session, hex);
            System.arraycopy(secret, 0, data, MARKER.length, 32);
            return Json.write(Json.map("raypass_export", 1,
                "kdf", Json.map("alg", Crypto.KDF_ALG, "iter", Crypto.DEFAULT_ITER, "salt", Crypto.b64(salt)),
                "nonce", Crypto.b64(nonce), "data", Crypto.b64(Crypto.seal(key, nonce, data, Crypto.AAD_EXPORT))));
        } finally {
            Crypto.wipe(key);
            Crypto.wipe(data);
            Crypto.wipe(secret);
        }
    }

    /** Restore key material only. A backup never grants signing access. */
    public static MapOp restore(Session session, String file, String password) throws GeneralSecurityException {
        require(file.length() <= 8192);
        Map<String,Object> f = Json.obj(Json.parse(file, true));
        require(f != null && Long.valueOf(1).equals(f.get("raypass_export")));
        Map<String,Object> kdf = Json.obj(f.get("kdf"));
        require(kdf != null && Crypto.KDF_ALG.equals(kdf.get("alg")));
        long iter = Json.num(kdf, "iter", 0);
        require(iter >= Crypto.MIN_ITER && iter <= Crypto.MAX_ITER);
        byte[] salt = Crypto.unb64(Json.str(kdf, "salt", ""));
        byte[] nonce = Crypto.unb64(Json.str(f, "nonce", ""));
        require(salt.length == 16 && nonce.length == 12);
        byte[] key = Crypto.deriveKey(password, salt, (int) iter);
        byte[] data = null, secret = null, vk = null;
        try {
            data = Crypto.open(key, nonce, Crypto.unb64(Json.str(f, "data", "")), Crypto.AAD_EXPORT);
            require(data.length == MARKER.length + 32 && Arrays.equals(Arrays.copyOf(data, MARKER.length), MARKER));
            secret = Arrays.copyOfRange(data, MARKER.length, data.length);
            vk = session.keyCopy();
            MapOp op = wrap(session, vk, secret);
            require(session.vault().signerValue(op.key.substring(3)).isEmpty());
            return op;
        } finally {
            Crypto.wipe(key);
            Crypto.wipe(vk);
            Crypto.wipe(data);
            Crypto.wipe(secret);
        }
    }

    private static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException("Unsupported signer request");
    }

    private static void visible(Object value, int max) {
        require(value instanceof String);
        String s = (String) value;
        require(!s.isEmpty() && s.getBytes(StandardCharsets.UTF_8).length <= max);
        for (int i = 0; i < s.length();) {
            int c = s.codePointAt(i);
            require(c != 0xfffd && c != 0x2028 && c != 0x2029 && Character.getType(c) != Character.FORMAT
                    && Character.getType(c) != Character.SURROGATE && (!Character.isISOControl(c) || c == '\n'));
            i += Character.charCount(c);
        }
    }

    private static void profile(String content, List<Object> tags) {
        Map<String,Object> m = Json.obj(Json.parse(content, true));
        require(m != null && !m.isEmpty());
        for (Map.Entry<String,Object> entry : m.entrySet()) {
            String key = entry.getKey();
            visible(entry.getValue(), 2048);
            String value = (String) entry.getValue();
            require(key.equals("about") || !value.contains("\n"));
            switch (key) {
                case "picture": case "banner": case "website":
                    java.net.URI uri = java.net.URI.create(value);
                    require(uri.getHost() != null && uri.getHost().length() <= 253 && uri.getUserInfo() == null);
                    require(value.matches("https://[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)+(/[A-Za-z0-9_./?&=%+~:#@!,-]*)?"));
                    break;
                case "lud16":
                    require(value.length() <= 254 && value.indexOf('@') <= 64 &&
                            value.matches("[a-z0-9_-]+([.][a-z0-9_-]+)*@([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?[.])+[a-zA-Z]{2,63}"));
                    break;
                case "nip05":
                    require(value.length() <= 254 && value.matches("[a-z0-9._-]+@[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)+"));
                    break;
                case "about": break;
                case "displayName": require(value.equals(m.get("display_name"))); break;
                case "name": case "display_name": case "pronouns": visible(value, 128); break;
                default: throw new IllegalArgumentException();
            }
        }
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Object tag : tags) {
            List<Object> parts = Json.arr(tag);
            require(parts.size() >= 2);
            String key = (String) parts.get(0);
            if ("client".equals(key)) {
                require(parts.size() <= 3);
            } else if ("imeta".equals(key)) {
                String image = null;
                java.util.Set<String> attrs = new java.util.HashSet<>();
                for (int i = 1; i < parts.size(); i++) {
                    String[] pair = ((String) parts.get(i)).split(" ", 2);
                    require(pair.length == 2 && !pair[1].isEmpty() && attrs.add(pair[0]));
                    require(pair[0].matches("url|m|x|dim|size|blurhash|alt"));
                    if ("url".equals(pair[0])) image = pair[1];
                }
                require(image != null && (image.equals(m.get("picture")) || image.equals(m.get("banner"))));
                key += image;
            } else {
                require(parts.size() == 2 && parts.get(1).equals(m.get(key)));
            }
            require(seen.add(key));
        }
    }

    // Amethyst 1.22.2 AndroidMediaUploader uses BUD-02 or BUD-05.
    // Restrict each authorization to a single original blob, never a bearer
    // token for arbitrary uploads. No network lookup or file access here.
    public static Map<String,String> uploadFields(List<Object> tags) {
        Map<String,String> fields = new java.util.LinkedHashMap<>();
        for (Object tag : tags) {
            List<Object> pair = Json.arr(tag);
            require(pair.size() == 2);
            String name = (String) pair.get(0), value = (String) pair.get(1);
            require(fields.put(name, value) == null);
            switch (name) {
                case "t": require("upload".equals(value) || "media".equals(value)); break;
                case "x": require(value.matches("[a-f0-9]{64}")); break;
                case "size": require(value.matches("[1-9][0-9]{0,7}") && Long.parseLong(value) <= 20971520); break;
                case "expiration": require(value.matches("[1-9][0-9]{0,9}")); break;
                case "server":
                    require(value.length() <= 253 && value.matches("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}"));
                    break;
                case "client": require("Amethyst".equals(value)); break;
                default: throw new IllegalArgumentException();
            }
        }
        require(fields.keySet().containsAll(Arrays.asList("t","x","size","expiration")));
        return fields;
    }

    private static final java.util.regex.Pattern RELAY = java.util.regex.Pattern.compile(
        "^wss://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}(/[a-zA-Z0-9._~/-]*)?$");

    private static void publicList(List<Object> tags, boolean follows) {
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Object tag : tags) {
            List<Object> t = Json.arr(tag);
            require(t.size() >= 2 && seen.add((String)t.get(1)));
            if (t.equals(Arrays.asList("client","Amethyst"))) continue;
            String value = (String)t.get(1);
            if (follows) {
                require("p".equals(t.get(0)) && t.size() <= 4 && value.matches("[a-f0-9]{64}"));
                if (t.size() > 2 && !"".equals(t.get(2))) require(RELAY.matcher((String)t.get(2)).matches());
                if (t.size() == 4) {
                    String alias = (String)t.get(3);
                    require(alias.getBytes(StandardCharsets.UTF_8).length <= 128 && !alias.contains("\n"));
                }
            } else {
                require("r".equals(t.get(0)) && t.size() <= 3 && RELAY.matcher(value).matches());
                if (t.size() == 3) require(Arrays.asList("read","write").contains(t.get(2)));
            }
        }
        require(follows || seen.size() > (seen.contains("Amethyst") ? 1 : 0));
    }

    // Verify the original before attribution. Never recursively parse a repost.
    private static void repost(List<Object> tags, String raw, long created) throws GeneralSecurityException {
        Map<String,Object> post = Json.obj(Json.parse(raw,true));
        require(post != null && post.size()==7 && Long.valueOf(1).equals(post.get("kind")));
        String pub = Json.str(post,"pubkey",""), sig = Json.str(post,"sig","");
        require(pub.matches("[a-f0-9]{64}") && sig.matches("[a-f0-9]{128}"));
        require(post.get("created_at") instanceof Long && (Long)post.get("created_at") > 0 && (Long)post.get("created_at") <= created+30);
        visible(post.get("content"),4096);
        List<Object> inner = Json.arr(post.get("tags"));
        require(inner != null && inner.size() <= 32);
        for (Object tag : inner) {
            List<Object> t = Json.arr(tag);
            require(t != null && !t.isEmpty() && t.size() <= 8 && !"-".equals(t.get(0)));
            for (Object field : t) visible(field,512);
        }
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Object tag : tags) {
            List<Object> t = Json.arr(tag);
            require(t.size() >= 2 && seen.add((String)t.get(0)));
            switch ((String)t.get(0)) {
                case "p":
                    require(t.size() <= 3 && pub.equals(t.get(1)));
                    if (t.size()==3) require(RELAY.matcher((String)t.get(2)).matches());
                    break;
                case "e":
                    require(t.size() >= 3 && t.size() <= 4 && t.get(1).equals(post.get("id")) && RELAY.matcher((String)t.get(2)).matches());
                    if (t.size()==4) require(pub.equals(t.get(3)));
                    break;
                case "k": require(t.equals(Arrays.asList("k","1"))); break;
                case "client": require(t.equals(Arrays.asList("client","Amethyst"))); break;
                default: require(false);
            }
        }
        require(seen.contains("p") && seen.contains("e"));
        byte[] id = digest(post,pub);
        require(Crypto.hex(id).equals(post.get("id")));
        ECPublicKeyParameters key = BIP340Signer.decodePublicKey(Crypto.unhex(pub));
        require(key != null);
        BIP340Signer verifier = new BIP340Signer();
        verifier.init(false,key);
        verifier.update(id,0,id.length);
        require(verifier.verifySignature(Crypto.unhex(sig)));
    }

    /** Validate before preview and again immediately before signing. */
    // NIP-10 positional relay hint. Keep the placeholder in the hash.
    private static boolean relayPlaceholder(List<Object> tag) {
        if (!(tag.get(1) instanceof String) || !((String)tag.get(1)).matches("[a-f0-9]{64}")) return false;
        if ("p".equals(tag.get(0))) return tag.size() == 3;
        if (!"e".equals(tag.get(0))) return false;
        return tag.size() == 3 || (tag.size() == 4 || tag.size() == 5 && tag.get(4) instanceof String &&
                ((String)tag.get(4)).matches("[a-f0-9]{64}")) && Arrays.asList("root","reply","mention").contains(tag.get(3));
    }

    // Quartz samples created_at and oneHourAhead separately. A second
    // can roll over between samples. Never approve more than an hour
    // from review, even for clients whose clock runs ahead of ours.
    private static boolean uploadExpiry(long created, long expires, long now) {
        return expires > created && expires > now && expires <= now + 3600 && expires <= created + 3601;
    }

    // Diagnose after refusal only. Never echo client text or relax the parser.
    public static String failureReason(String raw, String key, long now) {
        if (raw.length() > 16384 || raw.getBytes(StandardCharsets.UTF_8).length > 16384)
            return "Event exceeds the 16 KiB review limit.";
        try {
            Map<String,Object> m = Json.obj(Json.parse(raw, true));
            long kind = (Long)m.get("kind");
            if (m.containsKey("pubkey") && !key.equals(m.get("pubkey"))) return "Event identity differs from the selected account.";
            long created = (Long)m.get("created_at");
            if (created < now - 300 || created > now + 30) return "Event time outside the approval window. Check the clock and retry.";
            if (kind == 27235) return "HTTP authorization (27235) unsupported. Use Blossom or paste an HTTPS image URL.";
            if (kind == 24242) {
                try {
                    long expires = Long.parseLong(uploadFields(Json.arr(m.get("tags"))).get("expiration"));
                    if (expires <= now) return "Blossom upload expired. Select the image again.";
                    if (!uploadExpiry(created,expires,now)) return "Blossom authorization must expire within one hour.";
                    return "Invalid Blossom event ID, fields or content. Paste an HTTPS image URL instead.";
                } catch (RuntimeException badTags) {
                    return "Blossom requires one file up to 20 MiB, SHA-256, size and expiry. Check server tags or paste an HTTPS URL.";
                }
            }
            if (kind == 0) return "Invalid public profile fields or tags. Use HTTPS image URLs.";
            if (kind >= 0 && kind <= 65535) return "Cannot sign kind " + kind + ". Unsupported operation or invalid event fields.";
        } catch (RuntimeException malformed) { /* fixed fallback */ }
        return "Invalid Nostr event. No signature returned.";
    }

    public static Map<String,Object> parse(String raw, String hex, long now) throws GeneralSecurityException {
        return parse(raw, hex, now, false);
    }

    public static Map<String,Object> parse(String raw, String hex, long now, boolean profileFollowup) throws GeneralSecurityException {
        require(raw.length() <= 16384 && raw.getBytes(StandardCharsets.UTF_8).length <= 16384);
        Map<String,Object> event = Json.obj(Json.parse(raw, true));
        boolean emptyList = profileFollowup && event != null && Long.valueOf(10011).equals(event.get("kind"));
        boolean upload = event != null && Long.valueOf(24242).equals(event.get("kind"));
        boolean follows = event != null && Long.valueOf(3).equals(event.get("kind"));
        boolean relays = event != null && Long.valueOf(10002).equals(event.get("kind"));
        boolean repost = event != null && Long.valueOf(6).equals(event.get("kind"));
        boolean social = event != null && Arrays.asList(7L,1111L,30023L).contains(event.get("kind"));
        require(event != null && (follows || relays || repost || social || upload || emptyList || Long.valueOf(0).equals(event.get("kind")) || Long.valueOf(1).equals(event.get("kind"))) && event.get("created_at") instanceof Long);
        long created = (Long) event.get("created_at");
        require(created >= now - 300 && created <= now + 30);
        if (emptyList || relays || follows) require("".equals(event.get("content")) || follows && "{}".equals(event.get("content")));
        else visible(event.get("content"), 4096);
        List<Object> tags = Json.arr(event.get("tags"));
        require(tags != null && tags.size() <= (follows ? 128 : 32));
        if (emptyList) require(tags.isEmpty() || tags.equals(java.util.Collections.singletonList(Arrays.asList("client", "Amethyst"))));
        for (Object tag : tags) {
            List<Object> parts = Json.arr(tag);
            require(parts != null && !parts.isEmpty() && parts.size() <= 8);
            for (int i = 0; i < parts.size(); i++) {
                Object part = parts.get(i);
                if ("".equals(part) && (follows || i == 2 &&
                        (Long.valueOf(1).equals(event.get("kind")) || Long.valueOf(7).equals(event.get("kind"))) &&
                        relayPlaceholder(parts))) continue;
                visible(part, 512);
            }
        }
        if (follows || relays) publicList(tags, follows);
        if (repost) repost(tags, (String)event.get("content"),created);
        if (social) {
            List<String> names = new java.util.ArrayList<>();
            for (Object tag : tags) {
                List<Object> parts = Json.arr(tag);
                String name = (String) parts.get(0);
                names.add(name);
                if (name.matches("[epEP]")) require(parts.size() >= 2 && ((String) parts.get(1)).matches("[a-f0-9]{64}"));
                if (name.matches("[kK]")) require(parts.size() == 2 && ((String) parts.get(1)).matches("[0-9]{1,5}"));
                if (name.equals("d")) require(parts.size() == 2 && ((String) parts.get(1)).getBytes(StandardCharsets.UTF_8).length <= 128);
            }
            long kind = (Long) event.get("kind");
            String[] needed = kind == 7 ? new String[]{"e","p"} : kind == 1111 ? new String[]{"e","E","k","K"} : new String[]{"d"};
            for (String name : needed) require(java.util.Collections.frequency(names, name) == 1);
            if (kind == 7) visible(event.get("content"), 64);
        }
        if (upload) {
            visible(event.get("content"), 512);
            long expires = Long.parseLong(uploadFields(tags).get("expiration"));
            require(uploadExpiry(created,expires,now));
        }
        if (Long.valueOf(0).equals(event.get("kind"))) profile((String) event.get("content"), tags);
        if (event.containsKey("sig")) require("".equals(event.remove("sig")));
        if (event.containsKey("id")) require(Crypto.hex(digest(event, hex)).equals(event.remove("id")));
        require(event.size() == 4 || event.size() == 5 && hex.equals(event.get("pubkey")));
        event.put("pubkey", hex);
        return event;
    }

    /** JSON.stringify for NIP-01 must not apply the vault's HTML escaping. */
    static byte[] digest(Map<String,Object> event, String hex) throws GeneralSecurityException {
        StringBuilder b = new StringBuilder();
        Json.canonical(b, Arrays.asList(0, hex, event.get("created_at"), event.get("kind"), event.get("tags"), event.get("content")));
        return hash(b.toString());
    }

    public static String sign(Session session, String hex, String raw, long now) throws GeneralSecurityException {
        return sign(session, hex, raw, now, false);
    }

    public static String sign(Session session, String hex, String raw, long now, boolean profileFollowup) throws GeneralSecurityException {
        Map<String,Object> event = parse(raw, hex, now, profileFollowup);
        byte[] secret = read(session, hex);
        try {
            return signed(event, hex, secret);
        } finally {
            Crypto.wipe(secret);
        }
    }

    /** Signs an event that was already checked, and verifies the result before returning it. */
    static String signed(Map<String,Object> event, String hex, byte[] secret) throws GeneralSecurityException {
        byte[] id = digest(event, hex);
        BIP340Signer signer = new BIP340Signer();
        ECPrivateKeyParameters k = privateKey(secret);
        byte[] sig;
        try {
            signer.init(true, k);
            signer.update(id, 0, id.length);
            sig = signer.generateSignature();
        } finally {
            k.destroy();
        }
        require(verified(id, hex, sig));
        event.put("pubkey", hex);
        event.put("id", Crypto.hex(id));
        event.put("sig", Crypto.hex(sig));
        return Json.write(event);
    }

    private static boolean verified(byte[] id, String hex, byte[] sig) {
        ECPublicKeyParameters key = BIP340Signer.decodePublicKey(Crypto.unhex(hex));
        if (key == null) return false;
        BIP340Signer verifier = new BIP340Signer();
        verifier.init(false, key);
        verifier.update(id, 0, id.length);
        return verifier.verifySignature(sig);
    }

    /** True for a complete event whose id and signature both hold. */
    static boolean verified(Map<String,Object> event) throws GeneralSecurityException {
        String hex = Json.str(event, "pubkey", ""), sig = Json.str(event, "sig", "");
        if (event == null || !hex.matches("[a-f0-9]{64}") || !sig.matches("[a-f0-9]{128}")) return false;
        byte[] id = digest(event, hex);
        return Crypto.hex(id).equals(event.get("id")) && verified(id, hex, Crypto.unhex(sig));
    }

    static byte[] read(Session session, String hex) throws GeneralSecurityException {
        byte[] data = Crypto.unb64(session.vault().signerValue("k." + url(Crypto.unhex(hex))));
        require(data.length == 60);
        byte[] vk = session.keyCopy();
        byte[] secret = null;
        try {
            secret = Crypto.open(vk, Arrays.copyOf(data, 12), Arrays.copyOfRange(data, 12, 60), "solcrypt/nostr/v1/" + hex);
            require(secret.length == 32 && hex.equals(Crypto.hex(pub(secret))));
            byte[] out = secret;
            secret = null;
            return out;
        } finally {
            Crypto.wipe(secret);
            Crypto.wipe(vk);
        }
    }

    // BIP-173 Bech32 encoding specialized to the NIP-19 npub prefix and 32-byte payload.
    public static String npub(String hex) {
        require(hex.matches("[0-9a-f]{64}"));
        String alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        StringBuilder out = new StringBuilder("npub1");
        int check = 1;
        for (int v : new int[]{3,3,3,3,0,14,16,21,2}) check = step(check, v);
        int bits = 0, acc = 0;
        for (byte v : Crypto.unhex(hex)) {
            acc = (acc << 8) | (v & 255);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                int word = (acc >>> bits) & 31;
                out.append(alphabet.charAt(word));
                check = step(check, word);
            }
        }
        int last = (acc << (5 - bits)) & 31;
        out.append(alphabet.charAt(last));
        check = step(check, last);
        for (int i = 0; i < 6; i++) check = step(check, 0);
        check ^= 1;
        for (int i = 5; i >= 0; i--) out.append(alphabet.charAt((check >>> (5 * i)) & 31));
        return out.toString();
    }

    private static int step(int check, int v) {
        int[] gen = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        int top = check >>> 25;
        int next = ((check & 0x1ffffff) << 5) ^ v;
        for (int j = 0; j < 5; j++) if (((top >>> j) & 1) != 0) next ^= gen[j];
        return next;
    }
}
