package app.solcrypt.test;

import app.solcrypt.core.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.*;

/** Website sign-in (NIP-46): the encryption, the link, and above all what is never answered without a person. */
final class RemoteTest {
    private static final long NOW = 1_798_000_000L;

    /** An unlocked vault with one identity, paired with one website. */
    static final class Pair {
        final Session vault = new Session(new Clock("test"));
        final Site site = new Site();
        final String me;
        final RemoteSession s;
        long now = NOW;

        Pair() throws Exception {
            vault.setup("only a test vault", 100000);
            for (Map<String,Object> b : vault.encrypt(Collections.singletonList(Nostr.create(vault)))) vault.addVaultBody(b);
            me = vault.vault().nostrKeys().get(0);
            s = RemoteSession.pair(RemoteLink.parse(site.link("")), me, now);
            T.eq(site.secret, site.read(s.hello(now)).get("result"), "the link's secret comes back");
        }

        List<String> send(String method, String... p) throws Exception { return s.hear(site.ask(now, method, p), vault, now); }

        /** One request that must be answered at once, without a person. */
        Object direct(String method, String... p) throws Exception {
            int before = s.asks(now).size();
            List<String> out = send(method, p);
            T.eq(1, out.size(), method + " answered at once");
            T.eq(before, s.asks(now).size(), method + " asked nobody");
            Map<String,Object> m = site.read(out.get(0));
            return m.containsKey("error") ? "error: " + m.get("error") : m.get("result");
        }

        RemoteSession.Ask asked(String method, String... p) throws Exception {
            int before = s.asks(now).size();
            T.eq(0, send(method, p).size(), method + " must not be answered by itself");
            List<RemoteSession.Ask> asks = s.asks(now);
            T.eq(before + 1, asks.size(), method + " asks a person");
            return asks.get(before);
        }

        String yes(RemoteSession.Ask a) throws Exception { return (String) site.read(s.approve(a, vault, now)).get("result"); }
    }

    private static String listing(long at, String more, String content) {
        return Site.unsigned(30402, at, "[[\"d\",\"fm-abc\"],[\"title\",\"Pen\"],[\"price\",\"500\",\"SATS\"],[\"stock\",\"3\"],[\"quantity\",\"3\"],[\"status\",\"active\"],"
                + "[\"visibility\",\"on-sale\"],[\"type\",\"simple\",\"physical\"],[\"location\",\"Surrey, BC\"],[\"shipping\",\"Added Cost\",\"200\",\"SATS\"],[\"spec\",\"accepts\",\"lightning\"]" + more + "]", content);
    }

    private static String words(RemoteSession.Ask a) { return a.review.title + "\n" + String.join("\n", a.review.lines); }

    private static void says(RemoteSession.Ask a, String... parts) {
        for (String p : parts) T.check(words(a).contains(p), "the review says \"" + p + "\", not:\n" + words(a));
    }

    static void register(String root) {
        T.test("NIP-44: every vector go-nostr runs, both ways", () -> {
            Map<String,Object> v = Json.obj(Json.parse(new String(Files.readAllBytes(Paths.get(root, "testdata/nip44.json")), StandardCharsets.UTF_8)));
            int n = 0;
            for (Object o : Json.arr(v.get("crypt"))) {
                List<Object> r = Json.arr(o);
                byte[] key = Nip44.key(Crypto.unhex((String) r.get(0)), Site.pub(Crypto.unhex((String) r.get(1))));
                T.eq(r.get(2), Crypto.hex(key), "key");
                T.eq(r.get(5), Site.encrypt((String) r.get(4), key, Crypto.unhex((String) r.get(3))), "encrypt");
                T.eq(r.get(4), Nip44.decrypt((String) r.get(5), key), "decrypt");
                n++;
            }
            for (Object o : Json.arr(v.get("long"))) {
                List<Object> r = Json.arr(o);
                StringBuilder b = new StringBuilder();
                for (long i = (Long) r.get(3); i > 0; i--) b.append(r.get(2));
                byte[] key = Crypto.unhex((String) r.get(0));
                String c = Site.encrypt(b.toString(), key, Crypto.unhex((String) r.get(1)));
                T.eq(r.get(5), Crypto.hex(MessageDigest.getInstance("SHA-256").digest(c.getBytes(StandardCharsets.UTF_8))), "long");
                T.eq(b.toString(), Nip44.decrypt(c, key), "long back");
                n++;
            }
            for (Object o : Json.arr(v.get("keys"))) {
                List<Object> r = Json.arr(o);
                T.eq(r.get(2), Crypto.hex(Nip44.key(Crypto.unhex((String) r.get(0)), (String) r.get(1))), "conversation key");
                n++;
            }
            for (Object o : Json.arr(v.get("keyfail"))) {
                List<Object> r = Json.arr(o);
                T.throwsA(Exception.class, () -> Nip44.key(Crypto.unhex((String) r.get(0)), (String) r.get(1)), "bad key " + r.get(1));
                n++;
            }
            for (Object o : Json.arr(v.get("decryptfail"))) {
                List<Object> r = Json.arr(o);
                T.throwsA(GeneralSecurityException.class, () -> Nip44.decrypt((String) r.get(1), Crypto.unhex((String) r.get(0))), "bad payload");
                n++;
            }
            T.eq(69, n, "vectors");
        });
        T.test("Shop events and order messages: the same refusals and the same words as the computer (testdata/market.json)", () -> {
            Map<String,Object> v = Json.obj(Json.parse(new String(Files.readAllBytes(Paths.get(root, "testdata/market.json")), StandardCharsets.UTF_8)));
            int n = 0;
            for (Map<String,Object> c : Json.objects(v.get("cases"))) {
                T.eq(Site.words(c, (String) v.get("me"), (Long) v.get("now")), c.containsKey("title") ? c.get("title") + "\n" + String.join("\n", Json.strings(c.get("lines"))) : "refused", (String) c.get("name"));
                n++;
            }
            T.check(n > 100, "vectors");
        });
        T.test("Sign-in link: only named wss relays, one secret, and claims kept as claims", () -> {
            Site site = new Site();
            RemoteLink l = RemoteLink.parse(site.link("&image=x&metadata=%7B%7D"));
            T.eq(Arrays.asList("wss://relay.example", "wss://nos.example"), l.relays, "relays");
            T.eq("Freeman Market", l.name, "name");
            T.eq("freeman.solarae.io", l.site, "site");
            String ok = "nostrconnect://" + site.pub + "?relay=wss://a.example&secret=12345678";
            T.eq("A website", RemoteLink.parse(ok).name, "no name");
            for (String bad : new String[]{null, "", "nostrconnect://" + site.pub, ok.replace("secret=12345678", ""), ok.replace("12345678", "short"), ok + "&secret=abcdefgh", ok + "&name=a&name=b",
                    ok.replace("nostrconnect", "bunker"), ok.replace(site.pub, site.pub.substring(1)), ok + "#x", ok + "&name=" + String.join("", Collections.nCopies(4100, "a")),
                    ok.replace("wss://a.example", "ws://a.example"), ok.replace("wss://a.example", "wss://127.0.0.1"), ok.replace("wss://a.example", "wss://localhost"),
                    ok.replace("wss://a.example", "wss://192.168.1.1/x"), ok.replace("wss://a.example", "wss://me:pw@a.example"), ok.replace("wss://a.example", "wss://a.example:8443"),
                    ok.replace("wss://a.example", "ws://127.0.0.1:7777"), ok.replace("wss://a.example", "wss://[::1]")})
                T.throwsA(IllegalArgumentException.class, () -> RemoteLink.parse(bad), "refused: " + bad);
            T.eq("", RemoteLink.parse(ok + "&url=http://plain.example").site, "a site needs https");
            T.eq("", RemoteLink.parse(ok + "&url=https://good.example%40evil.example").site, "no user info in a site");
            T.check(!RemoteLink.parse(ok + "&name=a%E2%80%AEb").name.contains("\u202e"), "no reordering characters in a name");
            T.check(RemoteLink.parse(ok + "&name=" + String.join("", Collections.nCopies(300, "x"))).name.length() < 90, "long name cut");
        });
        T.test("Pairing hands over the public key and nothing else", () -> {
            Pair p = new Pair();
            T.eq(p.me, p.direct("get_public_key"), "public key");
            T.eq("pong", p.direct("ping"), "ping");
            T.eq(null, p.direct("switch_relays"), "relays stay");
            T.check(p.s.hello(p.now) == null, "the greeting stops once the site has spoken");
            for (String m : new String[]{"nip04_encrypt", "nip04_decrypt", "get_relays", "connect", "sign_message", "export"}) T.eq("error: unsupported", p.direct(m, p.me, "x"), m);
            T.check(!p.s.address.equals(p.me), "SolCrypt speaks with a key of its own");
        });
        T.test("Kinds nobody may ask for are refused without asking", () -> {
            Pair p = new Pair();
            for (long kind : new long[]{3, 4, 6, 9734, 10000, 10002, 10050, 10011, 13194, 22242, 23194, 27235, 30078, 30403, 1059, 24133})
                T.eq("error: unsupported", p.direct("sign_event", Site.unsigned(kind, p.now, "[[\"relay\",\"wss://a.example\"],[\"challenge\",\"x\"]]", "")), "kind " + kind);
            T.eq("error: unsupported", p.direct("sign_event", "not json"), "not json");
            T.eq("error: unsupported", p.direct("sign_event", listing(p.now, "", "x"), "extra"), "extra parameter");
        });
        T.test("A listing is reviewed in plain words and signed as reviewed", () -> {
            Pair p = new Pair();
            RemoteSession.Ask a = p.asked("sign_event", listing(p.now, ",[\"x-shop\",\"hidden thing\"]", "Writes \uD83D\uDD8A\uFE0F well"));
            says(a, "List for sale: Pen", "Price: 500 sats", "In stock: 3", "Area: Surrey, BC", "Shipping: 200 sats more", "Accepts: lightning", "Writes", "x-shop · hidden thing", "Everyone can see this");
            String signed = p.yes(a);
            T.check(Site.verified(signed), "signature");
            Map<String,Object> e = Json.obj(Json.parse(signed));
            T.eq(p.me, e.get("pubkey"), "author");
            T.eq(Json.write(Json.obj(Json.parse(a.raw)).get("tags")), Json.write(e.get("tags")), "tags untouched");
            T.throwsA(GeneralSecurityException.class, () -> p.s.approve(a, p.vault, p.now), "once only");
            says(p.asked("sign_event", listing(p.now, "", "x").replace("\"stock\",\"3\"", "\"stock\",\"0\"")), "Mark as sold: Pen");
            RemoteSession.Ask gone = p.asked("sign_event", Site.unsigned(5, p.now, "[[\"a\",\"30402:" + p.me + ":fm-abc\"],[\"e\",\"" + p.me + "\"],[\"k\",\"30402\"]]", "Listing removed by seller"));
            says(gone, "Delete a listing", "Pen (fm-abc)");
            T.eq("denied", p.site.read(p.s.deny(gone, p.now)).get("error"), "no means no");
        });
        T.test("A delete, a review and a report leave nothing out", () -> {
            Pair p = new Pair();
            String post = "ababababababababababababababababababababababababababababababababab".substring(2), them = Site.pub(Site.person());
            says(p.asked("sign_event", Site.unsigned(5, p.now, "[[\"a\",\"30402:" + p.me + ":fm-abc\"],[\"e\",\"" + post + "\"],[\"k\",\"30402\"]]", "")), "Listing: fm-abc", "the post numbered abababab…abababab");
            String about = "[[\"d\",\"a:30402:" + them + ":fm-pen\"],[\"p\",\"" + them + "\"],[\"order\",\"ord-1\"],[\"rating\",\"1\",\"thumb\"]";
            RemoteSession.Ask a = p.asked("sign_event", Site.unsigned(31555, p.now, about + "]", "Quick and kind."));
            says(a, "Rating: good", "Quick and kind.", "For: fm-pen", "Order: ord-1");
            T.check(!words(a).contains("Also says"), "nothing odd in an ordinary review");
            says(p.asked("sign_event", Site.unsigned(31555, p.now, about + ",[\"e\",\"" + post + "\"],[\"x\",\"y\"]]", "Quick and kind.")), "Also says: e · abab", "Also says: x · y");
            says(p.asked("sign_event", Site.unsigned(1984, p.now, "[[\"p\",\"" + them + "\",\"spam\"],[\"e\",\"" + post + "\",\"spam\"]]", "")), "Reported as: spam", "About their post abababab");
        });
        T.test("Listings that would hide something, or aren't theirs, are refused", () -> {
            Pair p = new Pair();
            String other = Site.pub(Site.person());
            for (String raw : new String[]{listing(p.now, "", "nice\u202egnp.exe"), listing(p.now, ",[\"title\",\"Other\"]", "x"), listing(p.now, ",[\"price\",\"1\",\"SATS\"]", "x"),
                    listing(p.now, "", "x").replace("500", "5e2"), listing(p.now - 400, "", "x"), listing(p.now + 90, "", "x"), listing(p.now, ",[\"y\",\"" + String.join("", Collections.nCopies(1100, "a")) + "\"]", "x"),
                    listing(p.now, "", "x").replace("{\"kind\"", "{\"pubkey\":\"" + other + "\",\"kind\""), listing(p.now, "", "x").replace("{\"kind\"", "{\"kind\":30402,\"kind\""),
                    Site.unsigned(5, p.now, "[[\"a\",\"30402:" + other + ":x\"]]", ""), Site.unsigned(5, p.now, "[[\"e\",\"" + other + "\"]]", ""), Site.unsigned(5, p.now, "[[\"a\",\"30023:" + p.me + ":x\"]]", "")})
                T.eq("error: unsupported", p.direct("sign_event", raw), raw);
        });
        T.test("Counter codes: the invoice has to ask for the price", () -> {
            Pair p = new Pair();
            String inv = "lnbc5u1" + String.join("", Collections.nCopies(12, "qpzry9x8gf"));
            T.eq(500_000L, Site.msats(inv), "500 sats");
            T.eq(-1L, Site.msats("lnbc15p1" + inv.substring(7)), "less than a millisat");
            T.eq(1L, Site.msats("lnbc10p1" + inv.substring(7)), "10 pico");
            T.eq(2_000_000_00L, Site.msats("lnbc2m1" + inv.substring(7)), "2 milli");
            T.eq(-1L, Site.msats("lnbc1" + inv.substring(7)), "no amount");
            String tags = "[[\"a\",\"30402:" + p.me + ":fm-abc\"]]", code = "[1,0,\"Pen\",\"500\",\"SATS\",\"APV\",\"" + inv + "\",\"https://cake.example/verify/1\",[]]";
            RemoteSession.Ask a = p.asked("sign_event", Site.unsigned(20402, p.now, tags, code));
            says(a, "Make a code to get paid", "Item: Pen", "Price: 500 sats", "pays 500 sats", "can't tell whose wallet", "cake.example");
            T.check(Site.verified(p.yes(a)), "signed");
            says(p.asked("sign_event", Site.unsigned(20402, p.now, tags, "[1,1,\"Pen\",\"500\",\"SATS\",\"\",\"" + p.me + "\",\"\",[]]")), "Practice only");
            says(p.asked("sign_event", Site.unsigned(20402, p.now, tags, code.replace("SATS", "CAD").replace("\"500\"", "\"4.50\""))), "Price: 4.50 CAD", "pays 500 sats");
            for (String[] bad : new String[][]{{tags, code.replace("\"500\"", "\"5\"")}, {tags, code.replace("lnbc5u1", "lnbc1")}, {tags.replace(p.me, Site.pub(Site.person())), code}, {tags, code.replace(",[]]", ",[],1]")}, {"[]", code}})
                T.eq("error: unsupported", p.direct("sign_event", Site.unsigned(20402, p.now, bad[0], bad[1])), "refused");
        });
        T.test("Uploads: one file, named servers, an hour at most", () -> {
            Pair p = new Pair();
            String x = p.me, exp = String.valueOf(p.now + 600), t = "[[\"t\",\"upload\"],[\"x\",\"" + x + "\"],[\"expiration\",\"" + exp + "\"],[\"server\",\"blossom.primal.net\"]]";
            says(p.asked("sign_event", Site.unsigned(24242, p.now, t, "Upload listing photo")), "Upload a photo or video", "blossom.primal.net", x);
            for (String bad : new String[]{t.replace("upload", "delete"), t.replace(exp, String.valueOf(p.now + 4000)), t.replace(",[\"server\",\"blossom.primal.net\"]", ""), t.replace("[\"x\",\"" + x + "\"],", ""),
                    t.replace("[\"t\"", "[\"x\",\"" + Site.pub(Site.person()) + "\"],[\"t\""), t.replace("blossom.primal.net", "127.0.0.1")})
                T.eq("error: unsupported", p.direct("sign_event", Site.unsigned(24242, p.now, bad, "Upload listing photo")), bad);
        });
        T.test("Sending an order message: one question covers that text, to that person, once", () -> {
            Pair p = new Pair();
            byte[] buyer = Site.person();
            String to = Site.pub(buyer), tags = "[[\"p\",\"" + to + "\"],[\"subject\",\"order-info\"],[\"type\",\"3\"],[\"order\",\"ord-0123456789ab\"],[\"fm_action\",\"accept\"],[\"pay_to\",\"me@cake.example\"]]";
            String text = Site.letter(p.me, 16, p.now, tags, "See you soon");
            T.eq("error: unsupported", p.direct("nip44_encrypt", p.me, text), "no copy before the question");
            RemoteSession.Ask a = p.asked("nip44_encrypt", to, text);
            says(a, "Accept an order", "Paid to: me@cake.example", "See you soon", "ord-0123456789ab");
            String sealed = p.yes(a);
            T.eq(text, Site.decrypt(buyer, p.me, sealed), "the buyer reads what was reviewed");
            T.eq("error: unsupported", p.direct("sign_event", Site.unsigned(13, p.now, "[]", sealed + "x")), "another ciphertext");
            T.eq("error: unsupported", p.direct("sign_event", Site.unsigned(13, p.now, "[[\"p\",\"" + to + "\"]]", sealed)), "tags on an envelope");
            String seal = (String) p.direct("sign_event", Site.unsigned(13, p.now - 100000, "[]", sealed));
            T.check(Site.verified(seal), "envelope signed");
            T.eq("error: unsupported", p.direct("sign_event", Site.unsigned(13, p.now, "[]", sealed)), "one envelope each");
            String mine = (String) p.direct("nip44_encrypt", p.me, text);
            T.check(Site.verified((String) p.direct("sign_event", Site.unsigned(13, p.now, "[]", mine))), "own copy");
            T.eq("error: unsupported", p.direct("nip44_encrypt", p.me, text), "one copy");
            p.asked("nip44_encrypt", to, text); // the same words again are a new question
        });
        T.test("Sending anything that isn't an order message is refused", () -> {
            Pair p = new Pair();
            String to = Site.pub(Site.person()), order = "[[\"p\",\"" + to + "\"],[\"order\",\"ord-0123456789ab\"]]";
            for (String text : new String[]{"hello", Site.letter(p.me, 14, p.now, "[[\"p\",\"" + to + "\"],[\"subject\",\"Dinner\"]]", "hi"), Site.letter(p.me, 1, p.now, order, "x"),
                    Site.letter(to, 16, p.now, order, "x"), Site.letter(p.me, 16, p.now, order, "x").replace("\"content\":\"x\"", "\"content\":\"y\""), Site.letter(p.me, 16, p.now, order.replace(to, p.me), "x")})
                T.eq("error: unsupported", p.direct("nip44_encrypt", to, text), text);
        });
        T.test("Reading: only order messages, shown first, and never the rest of the inbox", () -> {
            Pair p = new Pair();
            byte[] buyer = Site.person();
            String from = Site.pub(buyer), order = "[[\"p\",\"" + p.me + "\"],[\"type\",\"1\"],[\"order\",\"ord-0123456789ab\"],[\"title\",\"Pen\"],[\"amount\",\"500\"],[\"currency\",\"SATS\"],[\"item\",\"30402:" + p.me + ":x\",\"2\"],[\"fm_action\",\"create_order\"]]";
            String friend = Site.letter(from, 14, p.now, "[[\"p\",\"" + p.me + "\"],[\"subject\",\"Dinner\"]]", "a private thing");
            String[] w = Site.wrap(buyer, p.me, friend, p.now);
            T.eq("error: not an order", p.direct("nip44_decrypt", w[0], w[1]), "a friend's message");
            T.eq("error: not an order", p.direct("nip44_decrypt", w[2], w[3]), "nor its inside, directly");
            String text = Site.letter(from, 16, p.now, order, "");
            w = Site.wrap(buyer, p.me, text, p.now);
            T.eq("error: not an order", p.direct("nip44_decrypt", w[2], w[3]), "the inside alone");
            RemoteSession.Ask a = p.asked("nip44_decrypt", w[0], w[1]);
            T.check(a.read, "marked as reading");
            says(a, "Let it read an order message", "Order something", "Item: Pen", "Total: 500 sats", "How many: 2");
            T.eq(w[4], p.yes(a), "the envelope");
            T.eq(text, p.direct("nip44_decrypt", w[2], w[3]), "and then its inside, without a second question");
            T.eq("error: not an order", p.direct("nip44_decrypt", w[2], w[3]), "once");
            byte[] liar = Site.person();
            w = Site.wrap(liar, p.me, text, p.now);
            T.eq("error: not an order", p.direct("nip44_decrypt", w[0], w[1]), "an envelope signed by somebody else");
            String opened = Site.letter(from, 16, p.now, "[[\"p\",\"" + p.me + "\"],[\"sale\",\"" + p.me + "\"],[\"fm_action\",\"sale_opened\"]]", "");
            w = Site.wrap(buyer, p.me, opened, p.now);
            T.eq("error: not an order", p.direct("nip44_decrypt", w[0], w[1]), "a status line isn't worth a question");
        });
        T.test("Its own copy of a message it just sent comes back without a question", () -> {
            Pair p = new Pair();
            String to = Site.pub(Site.person());
            String text = Site.letter(p.me, 14, p.now, "[[\"p\",\"" + to + "\"],[\"subject\",\"ord-0123456789ab\"]]", "Thanks!");
            RemoteSession.Ask a = p.asked("nip44_encrypt", to, text);
            says(a, "Send a private message", "Thanks!");
            p.yes(a);
            String[] w = Site.wrap(Site.own(p.vault, p.me), p.me, text, p.now);
            T.eq(w[4], p.direct("nip44_decrypt", w[0], w[1]), "envelope");
            T.eq(text, p.direct("nip44_decrypt", w[2], w[3]), "inside");
        });
        T.test("Only the paired site is heard, once, and not late", () -> {
            Pair p = new Pair();
            Site other = new Site();
            other.signer = p.site.signer;
            T.eq(0, p.s.hear(other.ask(p.now, "get_public_key"), p.vault, p.now).size(), "another key");
            String m = p.site.ask(p.now, "get_public_key");
            T.eq(0, p.s.hear(m.replace("\"sig\":\"", "\"sig\":\"0").replaceAll("(\"sig\":\"0[0-9a-f]{127})[0-9a-f]\"", "$1\""), p.vault, p.now).size(), "bad signature");
            T.eq(1, p.s.hear(m, p.vault, p.now).size(), "first");
            T.eq(0, p.s.hear(m, p.vault, p.now).size(), "the same from a second relay");
            T.eq(0, p.s.hear(p.site.ask(p.now - 200, "ping"), p.vault, p.now).size(), "old");
            T.eq(0, p.s.hear(p.site.ask(p.now + 100, "ping"), p.vault, p.now).size(), "from the future");
            String again = p.site.wire(p.site.key, p.site.signer, "{\"id\":\"same\",\"method\":\"ping\",\"params\":[]}", p.now), twice = p.site.wire(p.site.key, p.site.signer, "{\"id\":\"same\",\"method\":\"get_public_key\",\"params\":[]}", p.now);
            T.eq(1, p.s.hear(again, p.vault, p.now).size(), "id");
            T.eq(0, p.s.hear(twice, p.vault, p.now).size(), "id used again");
            for (String junk : new String[]{"", "[]", "[\"NOTICE\",\"x\"]", "[\"AUTH\",\"challenge\"]", "[\"EVENT\"]", "[\"EVENT\",\"s\",{}]", "[\"EVENT\",\"s\",null]", "[\"EVENT\",\"s\",{\"kind\":24133}]", "{", "[\"EVENT\",\"s\",[[[[[[1]]]]]]]"})
                T.eq(0, p.s.hear(junk, p.vault, p.now).size(), junk);
            for (String call : new String[]{"{\"id\":\"a\",\"method\":\"ping\"}", "{\"id\":\"a\",\"method\":\"ping\",\"params\":[1]}", "{\"id\":\"\",\"method\":\"ping\",\"params\":[]}", "{\"id\":\"a\",\"method\":\"PING\",\"params\":[]}", "[]", "x"})
                T.eq(0, p.s.hear(p.site.wire(p.site.key, p.site.signer, call, p.now), p.vault, p.now).size(), call);
        });
        T.test("A locked vault answers nothing, and an unlock starts over", () -> {
            Pair p = new Pair();
            RemoteSession.Ask a = p.asked("sign_event", listing(p.now, "", "x"));
            p.vault.lock();
            T.throwsA(GeneralSecurityException.class, () -> p.s.approve(a, p.vault, p.now), "locked");
            p.s.lock();
            T.eq(0, p.s.asks(p.now).size(), "nothing on show");
            T.eq(1, p.s.count(p.now), "still waiting");
            T.eq(0, p.send("sign_event", listing(p.now, "", "y")).size(), "waits");
            T.eq(p.me, p.direct("get_public_key"), "the public key was already given");
            p.vault.unlock("only a test vault");
            T.throwsA(GeneralSecurityException.class, () -> p.s.approve(a, p.vault, p.now), "the old review is void");
            T.eq(0, p.s.work(p.vault, p.now).size(), "looked at");
            T.eq(2, p.s.asks(p.now).size(), "asked afresh");
            T.check(Site.verified(p.yes(p.s.asks(p.now).get(0))), "and approved afresh");
            // Locked and opened again between the review and the answer.
            RemoteSession.Ask b = p.s.asks(p.now).get(0);
            p.vault.lock();
            p.vault.unlock("only a test vault");
            T.throwsA(GeneralSecurityException.class, () -> p.s.approve(b, p.vault, p.now), "another unlock");
        });
        T.test("Too late, too many, and the end", () -> {
            Pair p = new Pair();
            RemoteSession.Ask a = p.asked("sign_event", listing(p.now, "", "x"));
            p.now += RemoteSession.PATIENCE;
            T.throwsA(GeneralSecurityException.class, () -> p.s.approve(a, p.vault, p.now), "too late");
            T.eq(0, p.s.count(p.now), "gone");
            for (int i = 0; i < 32; i++) p.asked("sign_event", listing(p.now, "", "x" + i));
            T.eq("error: busy", p.direct("sign_event", listing(p.now, "", "one more")), "full");
            T.eq("ack", p.site.read(p.send("logout").get(0)).get("result"), "logout");
            T.check(p.s.ended(p.now) && p.s.count(p.now) == 0, "over");
            Pair q = new Pair();
            q.now += RemoteSession.LIFE;
            T.eq(0, q.send("get_public_key").size(), "a pairing runs out");
        });
        T.test("A kept pairing opens only with the vault that wrote it", () -> {
            Pair p = new Pair();
            String file = RemoteSession.save(Collections.singletonList(p.s), p.vault, p.now);
            for (String secret : new String[]{p.site.pub, p.me, "relay.example", "Freeman"}) T.check(!file.contains(secret), "nothing readable in the file");
            RemoteSession back = RemoteSession.load(file, p.vault, p.now).get(0);
            T.eq(p.s.address, back.address, "same key");
            T.check(back.hello(p.now) == null, "the link's secret was not kept");
            T.eq(p.me, p.site.read(back.hear(p.site.ask(p.now, "get_public_key"), p.vault, p.now).get(0)).get("result"), "still paired");
            T.eq(0, RemoteSession.load(file, new Pair().vault, p.now).size(), "another vault");
            T.eq(0, RemoteSession.load(file, p.vault, p.now + RemoteSession.LIFE).size(), "ran out");
            T.eq(0, RemoteSession.load("{}", p.vault, p.now).size(), "damaged");
            p.vault.lock();
            T.eq(0, RemoteSession.load(file, p.vault, p.now).size(), "locked");
        });
    }
}
