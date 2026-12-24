package app.solcrypt.core;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One website paired with one Nostr identity over relays (NIP-46). Pairing lets the site see the
 * public key and ask. It never lets it have anything: every signature and every private message,
 * in or out, is an {@link Ask} that a person answers.
 *
 * What keeps that true:
 * - A request counts only if the key from the link signed and encrypted it, once, recently.
 * - A private message is three calls to a website (encrypt, sign the envelope, and the same again
 *   for the sender's own copy) and one question to a person. SolCrypt encrypts the reviewed text
 *   itself and then signs only an envelope holding a ciphertext it just made. Any other envelope
 *   is refused, because nobody could say what is inside.
 * - To read a message SolCrypt opens it here, all the way, and refuses without asking unless it is
 *   part of an order. The person sees the text before the site does.
 * - Logging in to relays, other kinds of event and older encryption are always refused.
 *
 * Locking the vault wipes opened messages and unfinished approvals. The connection stays, so a
 * request can ask for the unlock, but nothing is answered from the vault until then.
 * Pure Java: the caller moves the strings to and from relays. Thread-safe.
 */
public final class RemoteSession {
    /** How long a person has. Freeman stops waiting at three minutes; nothing is signed after this. */
    public static final long PATIENCE = 170;
    /** A pairing ends after this long, whatever happens. */
    public static final long LIFE = 30 * 86400L;
    private static final int QUEUE = 32;

    /** One request, checked and put into words. */
    public final class Ask {
        public final Market.Review review;
        /** The request as the site sent it, for "Show raw". */
        public final String raw;
        /** Whether it is the site wanting to read a message. Those can be answered together. */
        public final boolean read;
        final Call call;
        final long epoch;
        private Ask(Call call, long epoch, Market.Review review, String raw, boolean read) {
            this.call = call;
            this.epoch = epoch;
            this.review = review;
            this.raw = raw;
            this.read = read;
        }
        public RemoteSession session() { return RemoteSession.this; }
        /** When it is too late to answer, in seconds since 1970. */
        public long until() { return call.until; }
    }

    private static final class Call {
        final String id, method;
        final List<String> params;
        final long until;
        Call(String id, String method, List<String> params, long until) {
            this.id = id;
            this.method = method;
            this.params = params;
            this.until = until;
        }
    }

    /** A message a person approved for sending: its text, and the ciphertexts made from it that still need an envelope. */
    private static final class Letter {
        final String text;
        final long until;
        boolean copied;
        final List<String> sealed = new ArrayList<>();
        Letter(String text, long until) {
            this.text = text;
            this.until = until;
        }
    }

    public final String client, name, site, identity;
    public final List<String> relays;
    public final long until;
    /** The key SolCrypt speaks with here. It is not the person's key and proves nothing about them. */
    public final String address;
    private final byte[] secret;
    private String greeting; // the link's secret, until the site has answered
    private boolean ended;

    private final Map<String, Long> seen = new LinkedHashMap<>();
    private final List<Call> waiting = new ArrayList<>();
    private final List<Ask> asks = new ArrayList<>();
    private final List<Letter> letters = new ArrayList<>();
    private final Map<String, String> opened = new LinkedHashMap<>(); // sealed envelope -> message, once
    private final Map<String, String> titles = new LinkedHashMap<>();
    private long epoch = -1;

    private RemoteSession(String client, List<String> relays, String name, String site, String identity, long until, byte[] secret, String greeting) {
        this.client = client;
        this.relays = Collections.unmodifiableList(new ArrayList<>(relays));
        this.name = name;
        this.site = site;
        this.identity = identity;
        this.until = until;
        this.secret = secret;
        this.greeting = greeting;
        this.address = Crypto.hex(Nostr.pub(secret));
    }

    /** After a person approved the link for this identity. */
    public static RemoteSession pair(RemoteLink link, String identity, long now) {
        if (!identity.matches("[0-9a-f]{64}")) throw new IllegalArgumentException();
        return new RemoteSession(link.client, link.relays, link.name, link.site, identity, now + LIFE, Nostr.generate(), link.secret);
    }

    /** The name with where it says it is from. Neither is checked by anything. */
    public String title() { return site.isEmpty() ? name : name + " (" + site + ")"; }

    public synchronized boolean ended(long now) { return ended || now >= until; }

    /** Ends the pairing here. The site finds out when nothing answers. */
    public synchronized void end() {
        ended = true;
        lock();
        waiting.clear();
        Crypto.wipe(secret);
    }

    /** Forgets everything that came out of the vault. Requests go back to waiting for the unlock. */
    public synchronized void lock() {
        for (Ask a : asks) waiting.add(a.call);
        asks.clear();
        letters.clear();
        opened.clear();
        titles.clear();
        epoch = -1;
    }

    // ---- the wire ----

    /** The request a relay gets after connecting. */
    public String subscribe(long now) {
        return Json.write(Arrays.<Object>asList("REQ", "solcrypt", Json.map("kinds", Collections.singletonList(24133L), "#p", Collections.singletonList(address), "since", now - 60)));
    }

    /**
     * The answer to the link, which proves to the site that this is the app it opened. It is null
     * once the site has spoken: until then it is worth sending again, because the browser may have
     * been asleep behind SolCrypt when the first one arrived.
     */
    public synchronized String hello(long now) throws GeneralSecurityException {
        return greeting == null || ended(now) ? null : answer(Json.map("id", Crypto.randomHex(8), "result", greeting), now);
    }

    private String answer(Map<String, Object> body, long now) throws GeneralSecurityException {
        byte[] key = Nip44.key(secret, client);
        try {
            Map<String, Object> e = Json.map("kind", 24133L, "created_at", now, "tags",
                    Collections.<Object>singletonList(Arrays.<Object>asList("p", client)), "content", Nip44.encrypt(Json.write(body), key));
            return "[\"EVENT\"," + Nostr.signed(e, address, secret) + "]";
        } finally {
            Crypto.wipe(key);
        }
    }

    /**
     * The same answer as a new event. A browser that was asleep behind SolCrypt may have missed
     * the first one, relays don't keep these, and they may drop an exact repeat. A site that did
     * hear it ignores this one, since nothing is waiting under that id any more.
     */
    public synchronized String again(String sent, long now) throws GeneralSecurityException {
        if (ended(now)) return null;
        Map<String, Object> e = Json.obj(Json.arr(Json.parse(sent)).get(1));
        byte[] key = Nip44.key(secret, client);
        try {
            return answer(Json.obj(Json.parse(Nip44.decrypt(Json.str(e, "content", ""), key))), now);
        } finally {
            Crypto.wipe(key);
        }
    }

    private String result(String id, Object result, long now) throws GeneralSecurityException { return answer(Json.map("id", id, "result", result), now); }

    private String error(String id, String why, long now) throws GeneralSecurityException { return answer(Json.map("id", id, "result", "", "error", why), now); }

    /**
     * Takes one message from a relay and returns what to send back, now. Requests that need a
     * person become {@link #asks()}, or wait if the vault is locked.
     */
    public synchronized List<String> hear(String message, Session vault, long now) {
        List<String> out = new ArrayList<>();
        if (ended(now)) return out;
        prune(now);
        try {
            Call c = open(message, now);
            if (c != null) take(c, vault, now, out);
        } catch (GeneralSecurityException | RuntimeException e) {
            // Not for us, or not written the way the protocol says. Nothing to answer.
        }
        return out;
    }

    private Call open(String message, long now) throws GeneralSecurityException {
        if (!message.startsWith("[\"EVENT\"")) return null;
        List<Object> m = Json.arr(Json.parse(message, true));
        Map<String, Object> e = m == null || m.size() != 3 ? null : Json.obj(m.get(2));
        if (e == null || !Long.valueOf(24133).equals(e.get("kind")) || !client.equals(e.get("pubkey")) || !(e.get("created_at") instanceof Long)) return null;
        long at = (Long) e.get("created_at");
        String id = Json.str(e, "id", "");
        if (at < now - 120 || at > now + 60 || seen.containsKey(id)) return null; // several relays carry the same request
        List<Object> tags = Json.arr(e.get("tags"));
        if (tags == null || tags.size() != 1 || !Arrays.asList("p", address).equals(tags.get(0)) || !Nostr.verified(e)) return null;
        byte[] key = Nip44.key(secret, client);
        Map<String, Object> call;
        try {
            call = Json.obj(Json.parse(Nip44.decrypt(Json.str(e, "content", ""), key), true));
        } finally {
            Crypto.wipe(key);
        }
        String rid = Json.str(call, "id", ""), method = Json.str(call, "method", "");
        List<Object> params = call == null ? null : Json.arr(call.get("params"));
        if (params == null || call.size() != 3 || params.size() > 8 || !rid.matches("[\\x21-\\x7e]{1,128}") || !method.matches("[a-z0-9_]{1,40}")) return null;
        for (Object p : params) if (!(p instanceof String)) return null;
        if (seen.size() > 4096 || seen.containsKey("id " + rid)) return null;
        seen.put(id, now + 300);
        seen.put("id " + rid, now + 3600);
        greeting = null;
        return new Call(rid, method, Json.strings(params), now + PATIENCE);
    }

    private void prune(long now) {
        Iterator<Long> s = seen.values().iterator();
        while (s.hasNext()) if (s.next() < now) s.remove();
        Iterator<Call> w = waiting.iterator();
        while (w.hasNext()) if (w.next().until <= now) w.remove();
        Iterator<Ask> a = asks.iterator();
        while (a.hasNext()) if (a.next().call.until <= now) a.remove();
        Iterator<Letter> l = letters.iterator();
        while (l.hasNext()) if (l.next().until <= now) l.remove();
    }

    private void take(Call c, Session vault, long now, List<String> out) throws GeneralSecurityException {
        switch (c.method) {
            case "get_public_key": out.add(result(c.id, identity, now)); return;
            case "ping": out.add(result(c.id, "pong", now)); return;
            case "switch_relays": out.add(result(c.id, null, now)); return;
            case "logout":
                out.add(result(c.id, "ack", now));
                end();
                return;
            case "sign_event": case "nip44_encrypt": case "nip44_decrypt": break;
            default: out.add(error(c.id, "unsupported", now)); return;
        }
        if (waiting.size() + asks.size() >= QUEUE) { out.add(error(c.id, "busy", now)); return; }
        waiting.add(c);
        out.addAll(work(vault, now));
    }

    /** Looks at what has been waiting, if the vault is unlocked. Returns what can be answered without a person. */
    public synchronized List<String> work(Session vault, long now) {
        List<String> out = new ArrayList<>();
        if (ended(now)) return out;
        prune(now);
        synchronized (vault) {
            if (epoch != -1 && (epoch != vault.epoch() || !vault.unlocked())) lock();
            if (!vault.unlocked()) return out;
            epoch = vault.epoch();
            List<Call> todo = new ArrayList<>(waiting);
            waiting.clear();
            for (Call c : todo) {
                try {
                    String reply, no = "unsupported";
                    try {
                        if (!vault.vault().nostrKeys().contains(identity)) throw new IllegalArgumentException();
                        if (c.method.equals("nip44_decrypt")) no = "not an order"; // so the site knows not to ask for this one again
                        reply = consider(c, vault, now);
                    } catch (GeneralSecurityException | RuntimeException refused) {
                        reply = error(c.id, no, now);
                    }
                    if (reply != null) out.add(reply);
                } catch (GeneralSecurityException e) { /* cannot answer at all */ }
            }
        }
        return out;
    }

    // ---- what may be answered, and what has to be asked ----

    /** An answer that needs no person, or null after adding an Ask. Throws to refuse. */
    private String consider(Call c, Session vault, long now) throws GeneralSecurityException {
        if (c.method.equals("sign_event")) {
            if (c.params.size() != 1) throw new IllegalArgumentException();
            String raw = c.params.get(0);
            Map<String, Object> e = Json.obj(raw.length() > 4 * Market.MAX_RAW ? null : Json.parse(raw, true));
            Object kind = e == null ? null : e.get("kind");
            if (Long.valueOf(13).equals(kind)) return envelope(c, e, vault, now);
            if (Long.valueOf(0).equals(kind) || Long.valueOf(1).equals(kind)) {
                Map<String, Object> n = Nostr.parse(raw, identity, now);
                Market.Review r = new Market.Review(kind.equals(0L) ? "Replace your public profile" : "Publish a public note");
                if (kind.equals(0L)) {
                    r.add("Anything not listed here is removed from your profile. Links are unverified.");
                    for (Map.Entry<String, Object> f : Json.obj(Json.parse((String) n.get("content"), true)).entrySet()) r.add(f.getKey() + ": " + f.getValue());
                } else r.add((String) n.get("content"));
                if (!Json.arr(n.get("tags")).isEmpty()) r.add("Tags: " + Json.write(n.get("tags")));
                return ask(c, r, raw, false);
            }
            return ask(c, Market.review(Market.parse(raw, identity, now), titles), raw, false);
        }
        if (c.params.size() != 2 || !c.params.get(0).matches("[0-9a-f]{64}")) throw new IllegalArgumentException();
        String peer = c.params.get(0), text = c.params.get(1);
        if (c.method.equals("nip44_encrypt")) {
            for (Letter l : letters) if (l.text.equals(text) && peer.equals(identity) && !l.copied) {
                l.copied = true; // the sender's own copy of the message just approved
                return result(c.id, seal(l, peer, vault), now);
            }
            Map<String, Object> m = Market.letter(text);
            if (!identity.equals(m.get("pubkey")) || !Market.order(m) || !Market.to(m, peer) || peer.equals(identity)) throw new IllegalArgumentException();
            return ask(c, Market.letter(m, identity, peer, true), text, false);
        }
        String known = opened.remove(peer + text);
        if (known != null) return result(c.id, known, now); // the second layer of a message already approved
        String envelope = open(peer, text, vault);
        Map<String, Object> message = inside(envelope, vault);
        if (!Market.order(message) || Market.trivial(message)) throw new IllegalArgumentException();
        Map<String, Object> e = Json.obj(Json.parse(envelope, true));
        String plain = open((String) e.get("pubkey"), (String) e.get("content"), vault);
        if (identity.equals(message.get("pubkey")))
            for (Letter l : letters) if (l.text.equals(plain)) return hand(c, envelope, plain, now); // the site wrote this one itself
        return ask(c, Market.letter(message, identity, identity, false), plain, true);
    }

    private String ask(Call c, Market.Review r, String raw, boolean read) {
        asks.add(new Ask(c, epoch, r, raw, read));
        return null;
    }

    private String open(String peer, String text, Session vault) throws GeneralSecurityException {
        byte[] own = Nostr.read(vault, identity), key = null;
        try {
            key = Nip44.key(own, peer);
            return Nip44.decrypt(text, key);
        } finally {
            Crypto.wipe(own);
            Crypto.wipe(key);
        }
    }

    /** The message in a signed kind 13 envelope, if whoever signed the one also wrote the other. */
    private Map<String, Object> inside(String envelope, Session vault) throws GeneralSecurityException {
        Map<String, Object> e = Json.obj(Json.parse(envelope, true));
        if (e == null || !Long.valueOf(13).equals(e.get("kind")) || !(e.get("content") instanceof String) || !Nostr.verified(e)) throw new IllegalArgumentException();
        Map<String, Object> m = Market.letter(open((String) e.get("pubkey"), (String) e.get("content"), vault));
        if (!m.get("pubkey").equals(e.get("pubkey"))) throw new IllegalArgumentException();
        return m;
    }

    private String hand(Call c, String envelope, String plain, long now) throws GeneralSecurityException {
        Map<String, Object> e = Json.obj(Json.parse(envelope, true));
        if (opened.size() >= QUEUE) opened.remove(opened.keySet().iterator().next());
        opened.put((String) e.get("pubkey") + e.get("content"), plain);
        return result(c.id, envelope, now);
    }

    private String seal(Letter l, String peer, Session vault) throws GeneralSecurityException {
        byte[] own = Nostr.read(vault, identity), key = null;
        try {
            key = Nip44.key(own, peer);
            String sealed = Nip44.encrypt(l.text, key);
            l.sealed.add(sealed);
            return sealed;
        } finally {
            Crypto.wipe(own);
            Crypto.wipe(key);
        }
    }

    /** Signs an envelope only around a ciphertext made here a moment ago, and each one once. */
    private String envelope(Call c, Map<String, Object> e, Session vault, long now) throws GeneralSecurityException {
        Object at = e.get("created_at");
        // NIP-59 dates envelopes up to two days back on purpose.
        if (!(at instanceof Long) || (Long) at < now - 2 * 86400 - 600 || (Long) at > now + 60 || !Collections.emptyList().equals(e.get("tags"))) throw new IllegalArgumentException();
        if (e.size() != 4 && !(e.size() == 5 && identity.equals(e.get("pubkey")))) throw new IllegalArgumentException();
        for (Letter l : letters) if (l.sealed.remove(e.get("content"))) return result(c.id, sign(e, vault), now);
        throw new IllegalArgumentException();
    }

    private String sign(Map<String, Object> checked, Session vault) throws GeneralSecurityException {
        byte[] own = Nostr.read(vault, identity);
        try {
            return Nostr.signed(checked, identity, own);
        } finally {
            Crypto.wipe(own);
        }
    }

    // ---- the person ----

    /** What is waiting for a decision, oldest first. */
    public synchronized List<Ask> asks(long now) {
        prune(now);
        return new ArrayList<>(asks);
    }

    /** How many requests wait, looked at or not (the vault may be locked). */
    public synchronized int count(long now) {
        prune(now);
        return ended ? 0 : asks.size() + waiting.size();
    }

    /** The person said yes to exactly this. Returns the answer to send, or throws if it no longer stands. */
    public synchronized String approve(Ask a, Session vault, long now) throws GeneralSecurityException {
        prune(now);
        synchronized (vault) {
            if (ended(now) || !asks.contains(a) || !vault.unlocked() || a.epoch != vault.epoch() || epoch != a.epoch
                    || !vault.vault().nostrKeys().contains(identity)) throw new GeneralSecurityException();
            asks.remove(a);
            Call c = a.call;
            try {
                if (c.method.equals("sign_event")) {
                    String raw = c.params.get(0);
                    Object kind = Json.obj(Json.parse(raw, true)).get("kind");
                    if (kind.equals(0L) || kind.equals(1L)) return result(c.id, Nostr.sign(vault, identity, raw, now), now);
                    Map<String, Object> e = Market.parse(raw, identity, now);
                    String signed = sign(e, vault);
                    if (kind.equals(30402L)) remember(Json.arr(e.get("tags")));
                    return result(c.id, signed, now);
                }
                if (c.method.equals("nip44_encrypt")) {
                    if (letters.size() >= QUEUE) letters.remove(0);
                    Letter l = new Letter(c.params.get(1), now + 600);
                    letters.add(l);
                    return result(c.id, seal(l, c.params.get(0), vault), now);
                }
                return hand(c, open(c.params.get(0), c.params.get(1), vault), a.raw, now);
            } catch (RuntimeException e) {
                throw new GeneralSecurityException();
            }
        }
    }

    private void remember(List<Object> tags) {
        String d = "", title = "";
        for (Object t : tags) {
            List<Object> row = Json.arr(t);
            if (row.size() > 1 && "d".equals(row.get(0))) d = (String) row.get(1);
            if (row.size() > 1 && "title".equals(row.get(0))) title = (String) row.get(1);
        }
        if (titles.size() >= 200) titles.clear();
        titles.put(d, title); // so a later "Delete a listing" can name it
    }

    /** The person said no. */
    public synchronized String deny(Ask a, long now) throws GeneralSecurityException {
        if (!asks.remove(a) || ended(now)) return null;
        return error(a.call.id, "denied", now);
    }

    // ---- keeping a pairing ----

    private static final String AAD = "solcrypt/nostr/remote/v1/";

    /** Every pairing, encrypted under the vault key: usable only on this device, with the vault unlocked. */
    public static String save(List<RemoteSession> all, Session vault, long now) throws GeneralSecurityException {
        List<Object> rows = new ArrayList<>();
        for (RemoteSession s : all) synchronized (s) {
            if (!s.ended(now)) rows.add(Json.map("c", s.client, "r", s.relays, "n", s.name, "s", s.site, "i", s.identity, "u", s.until, "k", Crypto.hex(s.secret)));
        }
        byte[] vk = vault.keyCopy(), nonce = Crypto.random(Crypto.NONCE_SIZE);
        if (vk == null) throw new GeneralSecurityException();
        try {
            byte[] box = Crypto.seal(vk, nonce, Json.write(rows).getBytes(java.nio.charset.StandardCharsets.UTF_8), AAD + vault.keyring().id);
            return Json.write(Json.map("v", 1L, "n", Crypto.b64(nonce), "c", Crypto.b64(box)));
        } finally {
            Crypto.wipe(vk);
        }
    }

    /** The pairings in a saved file. Anything unreadable is no pairings: pairing again is easy. */
    public static List<RemoteSession> load(String file, Session vault, long now) {
        List<RemoteSession> out = new ArrayList<>();
        byte[] vk = vault.keyCopy();
        if (vk == null) return out;
        try {
            Map<String, Object> f = Json.obj(Json.parse(file, true));
            byte[] plain = Crypto.open(vk, Crypto.unb64(Json.str(f, "n", "")), Crypto.unb64(Json.str(f, "c", "")), AAD + vault.keyring().id);
            for (Map<String, Object> r : Json.objects(Json.parse(new String(plain, java.nio.charset.StandardCharsets.UTF_8), true))) {
                long until = Json.num(r, "u", 0);
                if (until > now && out.size() < 8) out.add(new RemoteSession(Json.str(r, "c", ""), Json.strings(r.get("r")), Json.str(r, "n", ""), Json.str(r, "s", ""),
                        Json.str(r, "i", ""), Math.min(until, now + LIFE), Crypto.unhex(Json.str(r, "k", "")), null));
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            out.clear();
        } finally {
            Crypto.wipe(vk);
        }
        return out;
    }
}
