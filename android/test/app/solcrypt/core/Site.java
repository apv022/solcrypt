package app.solcrypt.core;

import java.util.*;

/** A website on the other end of a pairing, written from the protocol and not from RemoteSession. Test only. */
public final class Site {
    public final byte[] key = Nostr.generate();
    public final String pub = Crypto.hex(Nostr.pub(key)), secret = "0123456789abcdef01234567";
    public String signer;
    private int n;

    public String link(String extra) {
        return "nostrconnect://" + pub + "?relay=wss%3A%2F%2Frelay.example&relay=wss%3A%2F%2Fnos.example&secret=" + secret
                + "&perms=nip44_decrypt%2Csign_event%3A22242&name=Freeman+Market&url=https%3A%2F%2Ffreeman.solarae.io" + extra;
    }

    public static RemoteLink local(String uri) { return RemoteLink.parse(uri, true); }

    public static Map<String,Object> event(byte[] key, long kind, long at, Object tags, String content) throws Exception {
        Map<String,Object> e = Json.map("kind", kind, "created_at", at, "tags", tags, "content", content);
        return Json.obj(Json.parse(Nostr.signed(e, Crypto.hex(Nostr.pub(key)), key)));
    }

    public String wire(byte[] from, String to, String plain, long at) throws Exception {
        return "[\"EVENT\",\"solcrypt\"," + Json.write(event(from, 24133, at, Arrays.asList(Arrays.asList("p", to)), Nip44.encrypt(plain, Nip44.key(from, to)))) + "]";
    }

    /** A request, the way Freeman writes one. */
    public String ask(long at, String method, String... params) throws Exception {
        return wire(key, signer, Json.write(Json.map("id", "r" + (++n), "method", method, "params", Arrays.<Object>asList((Object[]) params))), at);
    }

    /** Opens an answer and checks everything a site has to check. */
    public Map<String,Object> read(String message) throws Exception {
        List<Object> m = Json.arr(Json.parse(message));
        Map<String,Object> e = Json.obj(m.get(1));
        if (!"EVENT".equals(m.get(0)) || !Nostr.verified(e) || !Long.valueOf(24133).equals(e.get("kind")) || !Json.write(e.get("tags")).equals("[[\"p\",\"" + pub + "\"]]"))
            throw new AssertionError("envelope");
        if (signer == null) signer = (String) e.get("pubkey");
        if (!signer.equals(e.get("pubkey"))) throw new AssertionError("signer changed");
        return Json.obj(Json.parse(Nip44.decrypt((String) e.get("content"), Nip44.key(key, signer))));
    }

    public static String unsigned(long kind, long at, String tags, String content) {
        return "{\"kind\":" + kind + ",\"created_at\":" + at + ",\"tags\":" + tags + ",\"content\":" + Json.write(content) + "}";
    }

    /** The unsigned inner message of NIP-17, with its id last, as Freeman writes it. */
    public static String letter(String from, long kind, long at, String tags, String content) throws Exception {
        Map<String,Object> m = Json.map("kind", kind, "pubkey", from, "created_at", at, "tags", Json.parse(tags), "content", content);
        m.put("id", Crypto.hex(Nostr.digest(m, from)));
        return Json.write(m);
    }

    public static String[] wrap(byte[] from, String to, String letter, long at) throws Exception {
        Map<String,Object> seal = event(from, 13, at, new ArrayList<Object>(), Nip44.encrypt(letter, Nip44.key(from, to)));
        byte[] once = Nostr.generate();
        return new String[]{Crypto.hex(Nostr.pub(once)), Nip44.encrypt(Json.write(seal), Nip44.key(once, to)), (String) seal.get("pubkey"), (String) seal.get("content"), Json.write(seal)};
    }

    public static byte[] person() { return Nostr.generate(); }
    public static String pub(byte[] k) { return Crypto.hex(Nostr.pub(k)); }
    public static boolean verified(String event) throws Exception { return Nostr.verified(Json.obj(Json.parse(event))); }
    public static String decrypt(byte[] key, String from, String text) throws Exception { return Nip44.decrypt(text, Nip44.key(key, from)); }
    public static byte[] own(Session s, String hex) throws Exception { return Nostr.read(s, hex); }
    /** One case of testdata/market.json as SolCrypt would show it, or "refused". */
    public static String words(Map<String,Object> c, String me, long now) throws Exception {
        String raw = (String) c.get("raw");
        Market.Review r;
        try {
            if ("event".equals(c.get("type"))) {
                Map<String,String> titles = new HashMap<>();
                if (c.containsKey("titles")) for (Map.Entry<String,Object> t : Json.obj(c.get("titles")).entrySet()) titles.put(t.getKey(), (String) t.getValue());
                r = Market.review(Market.parse(raw, me, now), titles);
            } else {
                Map<String,Object> m = Market.letter(raw);
                if (Market.order(m) != (Boolean) c.get("order") || Market.trivial(m) != (Boolean) c.get("trivial")) return "not the same kind of message";
                r = Market.letter(m, me, (String) c.get("peer"), (Boolean) c.get("sending"));
            }
        } catch (IllegalArgumentException e) {
            return "refused";
        }
        return r.title + "\n" + String.join("\n", r.lines);
    }

    public static long msats(String s) { return Market.msats(s); }
    public static String encrypt(String text, byte[] key, byte[] nonce) throws Exception { return Nip44.encrypt(text, key, nonce); }
}
