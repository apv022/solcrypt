package app.solcrypt.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What a shop on Nostr asks a signer for, checked and put into plain words: listings (NIP-99),
 * counter codes, photo uploads, deletions, reviews and reports, and the private order messages
 * inside NIP-17 envelopes. Every value came from a website. A tag this class doesn't know is shown
 * as it is. Picture addresses are only counted, and the screen can always show the raw event.
 */
public final class Market {
    private Market() {}

    /** A question for the person: a title and lines, all plain text. */
    public static final class Review {
        public final String title;
        public final List<String> lines = new ArrayList<>();
        Review(String title) { this.title = title; }
        Review add(String line) { if (!line.isEmpty()) lines.add(line); return this; }
    }

    static final int MAX_RAW = 65536;
    private static final String HEX = "[a-f0-9]{64}";
    private static final Pattern PRICE = Pattern.compile("[0-9]{1,15}([.][0-9]{1,12})?");
    private static final Pattern CURRENCY = Pattern.compile("[A-Za-z]{2,10}");
    private static final Pattern IMAGE = Pattern.compile("(url |image |fallback )?data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]*");
    private static final Pattern HOST = Pattern.compile("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}");

    private static void require(boolean ok) {
        if (!ok) throw new IllegalArgumentException("Unsupported signer request");
    }

    static boolean knows(long kind) {
        return kind == 5 || kind == 1984 || kind == 20402 || kind == 24242 || kind == 30402 || kind == 31555;
    }

    // ---- text ----

    private static boolean joiner(String s, int i) { // a zero-width joiner inside an emoji
        return i > 0 && s.codePointBefore(i) >= 0x2190 && i + 1 < s.length() && s.codePointAt(i + 1) >= 0x2190;
    }

    private static boolean plain(String s, int i, int c) {
        int t = Character.getType(c);
        return c != 0xfffd && c != 0x2028 && c != 0x2029 && t != Character.SURROGATE && t != Character.UNASSIGNED
                && t != Character.PRIVATE_USE && (t != Character.FORMAT || c == 0x200d && joiner(s, i))
                && (!Character.isISOControl(c) || c == '\n');
    }

    /** Signed text must look exactly like what is reviewed: no hidden or reordering characters. */
    private static String text(Object value, int max) {
        require(value instanceof String);
        String s = (String) value;
        require(s.getBytes(StandardCharsets.UTF_8).length <= max);
        for (int i = 0; i < s.length(); i += Character.charCount(s.codePointAt(i))) require(plain(s, i, s.codePointAt(i)));
        return s;
    }

    /** Text only shown, never vouched for: anything hidden becomes a visible mark, long text is cut. */
    static String show(String s, int max) {
        StringBuilder b = new StringBuilder();
        int n = 0;
        for (int i = 0; i < s.length(); i += Character.charCount(s.codePointAt(i))) {
            if (n++ >= max) return b.append("… (").append(s.length()).append(" characters in all)").toString();
            int c = s.codePointAt(i);
            if (plain(s, i, c)) b.appendCodePoint(c);
            else b.append(c == '\r' || c == '\t' ? ' ' : '□');
        }
        return b.toString();
    }

    private static String who(String hex) {
        String n = Nostr.npub(hex);
        return n.substring(0, 14) + "…" + n.substring(n.length() - 6);
    }

    private static String money(String amount, String currency) {
        if (PRICE.matcher(amount).matches()) { // 12000.50 as 12,000.50, so a zero too many stands out
            int dot = amount.indexOf('.'), whole = dot < 0 ? amount.length() : dot;
            StringBuilder b = new StringBuilder(amount);
            for (int i = whole - 3; i > 0; i -= 3) b.insert(i, ',');
            amount = b.toString();
        }
        return "SATS".equalsIgnoreCase(currency) ? amount + " sats" : amount + " " + currency.toUpperCase(java.util.Locale.ROOT);
    }

    /** The amount a Lightning invoice names, in thousandths of a sat, or -1. */
    static long msats(String invoice) {
        String s = invoice.toLowerCase(java.util.Locale.ROOT);
        int one = s.lastIndexOf('1');
        if (one < 4 || s.length() > 3000 || !s.substring(one + 1).matches("[02-9ac-hj-np-z]{100,}")) return -1;
        Matcher m = Pattern.compile("ln(bcrt|bc|tbs|tb|sb)([1-9][0-9]{0,11})([munp]?)").matcher(s.substring(0, one));
        if (!m.matches()) return -1;
        long n = Long.parseLong(m.group(2));
        switch (m.group(3)) {
            case "m": return n <= 21_000_000_000L ? n * 100_000_000L : -1;
            case "u": return n * 100_000L;
            case "n": return n * 100L;
            case "p": return n % 10 == 0 ? n / 10 : -1;
            default: return n <= 21_000_000L ? n * 100_000_000_000L : -1;
        }
    }

    private static String sats(long msats) {
        return msats < 0 ? "an amount SolCrypt can't read" : money(msats / 1000 + (msats % 1000 == 0 ? "" : String.format(java.util.Locale.ROOT, ".%03d", msats % 1000)), "SATS");
    }

    // ---- tags ----

    private static List<List<String>> tags(Map<String,Object> event, int max, int field) {
        List<Object> all = Json.arr(event.get("tags"));
        require(all != null && all.size() <= max);
        List<List<String>> out = new ArrayList<>();
        for (Object t : all) {
            List<Object> row = Json.arr(t);
            require(row != null && !row.isEmpty() && row.size() <= 24 && !"".equals(row.get(0)));
            List<String> r = new ArrayList<>();
            for (Object v : row) r.add(v instanceof String && IMAGE.matcher((String) v).matches() ? (String) v : text(v, field));
            out.add(r);
        }
        return out;
    }

    private static List<List<String>> named(List<List<String>> tags, String name) {
        List<List<String>> out = new ArrayList<>();
        for (List<String> t : tags) if (t.get(0).equals(name)) out.add(t);
        return out;
    }

    private static String at(List<String> tag, int i) { return tag.size() > i ? tag.get(i) : ""; }

    /** The value of a tag that may appear once at most, or "". */
    private static String one(List<List<String>> tags, String name) {
        List<List<String>> rows = named(tags, name);
        require(rows.size() <= 1);
        return rows.isEmpty() ? "" : at(rows.get(0), 1);
    }

    // ---- events ----

    /** Checks the event and returns it ready to hash, or throws. Run before the review and again before signing. */
    static Map<String,Object> parse(String raw, String hex, long now) throws GeneralSecurityException {
        require(raw.length() <= MAX_RAW && raw.getBytes(StandardCharsets.UTF_8).length <= MAX_RAW);
        Map<String,Object> e = Json.obj(Json.parse(raw, true));
        require(e != null && e.get("kind") instanceof Long && knows((Long) e.get("kind")) && e.get("created_at") instanceof Long);
        long created = (Long) e.get("created_at");
        require(created >= now - 300 && created <= now + 60);
        check(e, hex, now);
        if (e.containsKey("sig")) require("".equals(e.remove("sig")));
        if (e.containsKey("id")) {
            Object id = e.remove("id");
            require("".equals(id) || Crypto.hex(Nostr.digest(e, hex)).equals(id));
        }
        require(e.size() == 4 || e.size() == 5 && hex.equals(e.get("pubkey")));
        e.put("pubkey", hex);
        return e;
    }

    private static void check(Map<String,Object> e, String hex, long now) {
        long kind = (Long) e.get("kind"), created = (Long) e.get("created_at");
        if (kind == 30402) {
            text(e.get("content"), 20000);
            List<List<String>> t = tags(e, 128, 1024);
            require(!one(t, "d").isEmpty() && !one(t, "title").trim().isEmpty());
            for (List<String> p : named(t, "price")) require(PRICE.matcher(at(p, 1)).matches() && CURRENCY.matcher(at(p, 2)).matches());
            for (String name : new String[]{"price", "location", "status", "stock", "quantity", "visibility", "summary"}) one(t, name);
        } else if (kind == 20402) {
            List<List<String>> t = tags(e, 1, 400);
            require(t.size() == 1 && t.get(0).size() == 2 && "a".equals(t.get(0).get(0)) && t.get(0).get(1).startsWith("30402:" + hex + ":"));
            code(e);
        } else if (kind == 5) {
            text(e.get("content"), 400);
            boolean any = false;
            for (List<String> t : tags(e, 24, 400)) {
                require(t.size() == 2);
                switch (t.get(0)) {
                    // Only listings, and only this person's own.
                    case "a": require(t.get(1).matches("3040[23]:" + hex + ":[^\\n]+")); any = true; break;
                    case "e": require(t.get(1).matches(HEX)); break;
                    case "k": require(t.get(1).matches("3040[23]")); break;
                    default: require(false);
                }
            }
            require(any);
        } else if (kind == 24242) {
            text(e.get("content"), 512);
            List<List<String>> t = tags(e, 16, 253);
            int servers = 0;
            for (List<String> row : t) {
                require(row.size() == 2);
                String v = row.get(1);
                switch (row.get(0)) {
                    case "t": require(v.equals("upload") || v.equals("media")); break;
                    case "x": require(v.matches(HEX)); break;
                    case "size": require(v.matches("[1-9][0-9]{0,8}")); break;
                    case "expiration":
                        require(v.matches("[1-9][0-9]{0,10}"));
                        long until = Long.parseLong(v);
                        require(until > now && until <= now + 3600 && until > created);
                        break;
                    case "server": require(HOST.matcher(v).matches()); servers++; break;
                    default: require(false);
                }
            }
            // One file, a deadline, and named servers: never a pass for any file anywhere.
            for (String name : new String[]{"t", "x", "expiration"}) require(!one(t, name).isEmpty());
            one(t, "size");
            require(servers >= 1 && servers <= 8);
        } else if (kind == 31555) {
            require(!text(e.get("content"), 2000).trim().isEmpty());
            List<List<String>> t = tags(e, 16, 400);
            require(one(t, "d").matches("a:30402:" + HEX + ":[^\\n]+") && one(t, "p").matches(HEX) && one(t, "rating").matches("0|1|0?[.][0-9]{1,3}"));
        } else {
            text(e.get("content"), 1000);
            List<List<String>> t = tags(e, 4, 100);
            require(kind == 1984 && one(t, "p").matches(HEX));
            for (List<String> row : t) require((row.get(0).equals("p") || row.get(0).equals("e")) && row.size() <= 3 && at(row, 1).matches(HEX) && at(row, 2).matches("[a-z]{0,20}"));
        }
    }

    /** A counter code: [1, practice, title, price, currency, seller's name, invoice, check address, relays]. */
    private static List<Object> code(Map<String,Object> e) {
        List<Object> c = Json.arr(Json.parse(text(e.get("content"), 8000), true));
        require(c != null && c.size() == 9 && Long.valueOf(1).equals(c.get(0)) && Arrays.asList(0L, 1L).contains(c.get(1)));
        require(!text(c.get(2), 1000).trim().isEmpty() && PRICE.matcher(text(c.get(3), 40)).matches() && CURRENCY.matcher(text(c.get(4), 10)).matches());
        text(c.get(5), 400);
        String invoice = text(c.get(6), 4000), check = text(c.get(7), 2048);
        if (Long.valueOf(1).equals(c.get(1))) require(invoice.matches(HEX));
        else {
            long ms = msats(invoice);
            require(ms > 0 && ms % 1000 == 0);
            if ("SATS".equals(c.get(4))) require(String.valueOf(ms / 1000).equals(c.get(3)));
        }
        require(check.isEmpty() || check.matches("https?://[\\x21-\\x7e]+"));
        List<Object> relays = Json.arr(c.get(8));
        require(relays != null && relays.size() <= 4);
        for (Object r : relays) text(r, 253);
        return c;
    }

    private static final List<String> ORDINARY = Arrays.asList("d", "title", "price", "status", "visibility", "stock", "quantity", "summary",
            "location", "g", "image", "imeta", "shipping", "published_at", "type", "t", "expiration", "spec");

    /** Puts a checked event into words. The raw event is always one tap away as well. */
    static Review review(Map<String,Object> e, Map<String,String> titles) {
        long kind = (Long) e.get("kind");
        String content = (String) e.get("content");
        List<List<String>> t = tags(e, 128, 1024);
        if (kind == 30402) return listing(t, content);
        if (kind == 20402) {
            List<Object> c = code(e);
            boolean practice = Long.valueOf(1).equals(c.get(1));
            String price = money((String) c.get(3), (String) c.get(4)), check = (String) c.get(7);
            Review r = new Review(practice ? "Make a practice code" : "Make a code to get paid");
            r.add("Item: " + c.get(2)).add("Price: " + price);
            if (practice) r.add("Practice only. No money moves.");
            else {
                r.add("The buyer pays " + sats(msats((String) c.get(6))) + " to the Lightning invoice in this code. SolCrypt can't tell whose wallet that is.");
                if (!check.isEmpty()) r.add("Payment checked at: " + hostOf(check));
            }
            if (!"".equals(c.get(5))) r.add("Seller's name on it: " + c.get(5));
            return r;
        }
        if (kind == 5) {
            Review r = new Review("Delete a listing");
            for (List<String> row : named(t, "a")) {
                String d = row.get(1).substring(71), name = titles.get(d);
                r.add(name == null ? "Listing: " + d : "Listing: " + name + " (" + d + ")");
            }
            // Naming an event by its number can delete anything this person ever posted, so never leave one out.
            for (List<String> row : named(t, "e")) r.add("And the post numbered " + row.get(1).substring(0, 8) + "…" + row.get(1).substring(56) + ". That should be this listing. SolCrypt can't check.");
            return r.add("Asks relays to remove it. Some may keep a copy.").add(content.isEmpty() ? "" : "Reason: " + content);
        }
        if (kind == 24242) {
            Review r = new Review("Upload a photo or video");
            r.add("One file only. SolCrypt can't see which one, so approve this only if you just added it.");
            for (List<String> row : named(t, "server")) r.add("To: " + row.get(1));
            if (!one(t, "size").isEmpty()) r.add("Size: " + one(t, "size") + " bytes");
            return r.add("Says: " + content).add("File fingerprint: " + one(t, "x")).add("Works for up to an hour. Anyone can open the file once it's up.");
        }
        if (kind == 31555) {
            String rating = one(t, "rating");
            Review r = new Review("Publish a review");
            r.add("Rating: " + ("1".equals(rating) ? "good" : "0".equals(rating) ? "bad" : rating)).add(content);
            for (List<String> x : t) if (!Arrays.asList("d", "p", "order").contains(x.get(0)) && !x.equals(Arrays.asList("rating", rating, "thumb")) || x.get(0).length() < 6 && x.size() > 2) r.add("Also says: " + show(String.join(" · ", x), 300));
            return r.add("About the seller " + who(one(t, "p"))).add("For: " + show(one(t, "d").substring(73), 200)).add("Order: " + show(one(t, "order"), 80)).add("Everyone can see this, and that you bought from them.");
        }
        Review r = new Review("Report a seller");
        r.add("Reported as: " + at(named(t, "p").get(0), 2)).add(content);
        for (List<String> row : named(t, "e")) r.add("About their post " + row.get(1).substring(0, 8) + "…");
        return r.add("Seller: " + who(one(t, "p"))).add("Everyone can see this, and that it came from you.");
    }

    private static Review listing(List<List<String>> t, String content) {
        String status = one(t, "status"), stock = one(t, "stock");
        for (List<String> s : named(t, "spec")) if ("fm_status".equals(at(s, 1))) status = at(s, 2);
        boolean sold = "sold".equalsIgnoreCase(status) || "0".equals(stock);
        String title = one(t, "title").trim();
        Review r = new Review(sold ? "Mark as sold: " + title : "List for sale: " + title);
        List<List<String>> price = named(t, "price");
        r.add(price.isEmpty() ? "No price" : "Price: " + money(at(price.get(0), 1), at(price.get(0), 2)) + (at(price.get(0), 3).isEmpty() ? "" : " per " + at(price.get(0), 3)));
        if (!stock.isEmpty() && !sold) r.add("In stock: " + stock);
        if (!status.isEmpty() && !sold && !"active".equalsIgnoreCase(status)) r.add("Status: " + status);
        if (!sold && !one(t, "visibility").isEmpty() && !"on-sale".equals(one(t, "visibility"))) r.add("Visibility: " + one(t, "visibility"));
        if (!one(t, "expiration").isEmpty()) r.add("Ends: " + when(one(t, "expiration")));
        if (!one(t, "location").isEmpty()) r.add("Area: " + one(t, "location"));
        // Up to five letters is a town or so. More of them can be a front door.
        for (List<String> g : named(t, "g")) if (at(g, 1).length() > 5) r.add("Exact place on the map: " + at(g, 1));
        for (List<String> s : named(t, "shipping")) {
            String cost = at(s, 2);
            boolean free = cost.isEmpty() || cost.equals("0");
            if (at(s, 1).equals("Added Cost") && !free) r.add("Shipping: " + money(cost, at(s, 3)) + " more");
            else if (!at(s, 1).equals("N/A") || !free) r.add("Delivery: " + at(s, 1) + (free ? "" : ", " + money(cost, at(s, 3))));
        }
        for (List<String> s : named(t, "spec")) if (!"fm_status".equals(at(s, 1)))
            r.add(cap(at(s, 1)) + ": " + String.join(", ", s.subList(Math.min(2, s.size()), s.size())));
        int photos = named(t, "image").size(), videos = 0;
        for (List<String> m : named(t, "imeta")) for (String f : m) if (f.startsWith("m video/")) videos++;
        if (photos > 0) r.add("Photos: " + photos);
        if (videos > 0) r.add("Videos: " + videos);
        if (!one(t, "summary").isEmpty()) r.add("Summary: " + one(t, "summary"));
        if (!content.isEmpty() && !content.equals(title)) r.add("Description: " + content);
        List<String> topics = new ArrayList<>();
        for (List<String> x : named(t, "t")) topics.add(at(x, 1));
        if (!topics.isEmpty()) r.add("Topics: " + String.join(", ", topics));
        for (List<String> x : t) if (!ORDINARY.contains(x.get(0))) r.add("Also says: " + show(String.join(" · ", x), 300));
        return r.add("Everyone can see this. It replaces any earlier version of the same listing.");
    }

    private static String when(String seconds) {
        return seconds.matches("[0-9]{1,11}") ? java.time.Instant.ofEpochSecond(Long.parseLong(seconds)).toString().substring(0, 10) : seconds;
    }

    private static String cap(String s) { return s.isEmpty() ? "Detail" : Character.toUpperCase(s.charAt(0)) + s.substring(1).replace('_', ' '); }

    private static String hostOf(String url) {
        try {
            String h = java.net.URI.create(url).getHost();
            if (h != null) return h;
        } catch (IllegalArgumentException e) { /* shown as it is */ }
        return show(url, 200);
    }

    // ---- private order messages ----

    /** The unsigned message inside a NIP-17 envelope, whole and with an id that fits, or an exception. */
    static Map<String,Object> letter(String raw) throws GeneralSecurityException {
        Map<String,Object> m = Json.obj(Json.parse(raw, true));
        require(m != null && m.get("kind") instanceof Long && m.get("created_at") instanceof Long && m.get("content") instanceof String);
        require(Json.str(m, "pubkey", "").matches(HEX) && m.size() == (m.containsKey("id") ? 6 : 5));
        List<Object> all = Json.arr(m.get("tags"));
        require(all != null && all.size() <= 64);
        for (Object t : all) {
            List<Object> row = Json.arr(t);
            require(row != null && !row.isEmpty() && row.size() <= 16);
            for (Object v : row) require(v instanceof String && ((String) v).length() <= 8000);
        }
        if (m.containsKey("id")) require(Crypto.hex(Nostr.digest(m, Json.str(m, "pubkey", ""))).equals(m.get("id")));
        return m;
    }

    private static String val(Map<String,Object> m, String name) {
        for (Object t : Json.arr(m.get("tags"))) {
            List<Object> row = Json.arr(t);
            if (name.equals(row.get(0)) && row.size() > 1) return (String) row.get(1);
        }
        return "";
    }

    /** Part of buying or selling. Everything else in someone's inbox is none of a shop's business. */
    static boolean order(Map<String,Object> m) {
        long kind = (Long) m.get("kind");
        if (kind == 16 || kind == 17) return !val(m, "order").isEmpty() || val(m, "sale").matches(HEX);
        return kind == 14 && val(m, "subject").matches("ord-[0-9a-f]{12}");
    }

    /** "They opened the code": moves a line on the shop's screen, and isn't worth asking a person about. */
    static boolean trivial(Map<String,Object> m) {
        return !val(m, "sale").isEmpty() && Arrays.asList("sale_opened", "sale_paying").contains(val(m, "fm_action"));
    }

    static boolean to(Map<String,Object> m, String hex) { return val(m, "p").equals(hex); }

    private static final Map<String,Object> STEPS = Json.map(
            "create_order", "Order something", "accept", "Accept an order", "request_payment", "Ask to be paid", "send_address", "Send a delivery address",
            "ask_invoice", "Ask for a new invoice", "buyer_sent", "Say it's been paid", "payment_verified", "Confirm the payment came", "handoff", "Say it's on its way",
            "confirm_received", "Say it arrived", "cancel", "Cancel an order", "sale_rehearsed", "Practice sale finished");
    private static final List<String> SHOWN = Arrays.asList("p", "subject", "type", "order", "sale", "fm_action", "title", "item", "amount", "currency",
            "shipping_cost", "delivery", "payment", "pay_to", "address", "tracking", "carrier", "reason", "amount_sats");

    /** Puts an order message into words, for sending it or for letting a shop read it. */
    static Review letter(Map<String,Object> m, String me, String peer, boolean sending) {
        String action = val(m, "fm_action"), from = (String) m.get("pubkey");
        String step = (Long) m.get("kind") == 14 ? "Message" : Json.str(STEPS, action, action.isEmpty() ? "Order message" : "Order message: " + show(action, 40));
        Review r = new Review(sending ? (step.equals("Message") ? "Send a private message" : step) : "Let it read an order message");
        if (!sending) r.add(step);
        r.add(sending ? "To: " + who(peer) : from.equals(me) ? "From: you" : "From: " + who(from));
        String money = val(m, "currency"), amount = val(m, "amount");
        if (!val(m, "title").isEmpty()) r.add("Item: " + show(val(m, "title"), 200));
        if (!amount.isEmpty()) r.add("Total: " + show(money.isEmpty() ? amount : money(amount, money), 60));
        if (!val(m, "shipping_cost").isEmpty()) r.add("Shipping in that: " + show(money.isEmpty() ? val(m, "shipping_cost") : money(val(m, "shipping_cost"), money), 60));
        if (!val(m, "delivery").isEmpty()) r.add("Delivery: " + show(val(m, "delivery"), 40));
        for (Object t : Json.arr(m.get("tags"))) {
            List<String> row = Json.strings(t);
            String k = row.get(0), v = at(row, 1);
            if (k.equals("item")) { if (!at(row, 2).isEmpty()) r.add("How many: " + show(at(row, 2), 20)); }
            else if (k.equals("payment")) r.add("Pay with " + show(v, 20) + ": " + (v.equals("lightning") ? sats(msats(at(row, 2))) + ", " : "") + show(at(row, 2), 60));
            else if (k.equals("pay_to")) r.add("Paid to: " + show(v, 200));
            else if (k.equals("address")) r.add("Address: " + show(v, 1000));
            else if (k.equals("tracking") || k.equals("carrier") || k.equals("reason")) r.add(cap(k) + ": " + show(v, 200));
            else if (k.equals("paid_by")) r.add("Says who checked: " + (v.equals("seller_wallet_verified") ? "the seller's wallet" : v.equals("seller_manual") ? "the seller, by eye" : show(v, 60)));
            else if (k.equals("status")) r.add("Status: " + show(v.replace('_', ' '), 60));
            else if (!SHOWN.contains(k)) r.add("Also says: " + show(String.join(" · ", row), 200));
        }
        if (!val(m, "order").isEmpty()) r.add("Order: " + show(val(m, "order"), 80));
        String content = (String) m.get("content");
        return r.add(content.isEmpty() ? "" : "“" + show(content, 4000) + "”");
    }
}
