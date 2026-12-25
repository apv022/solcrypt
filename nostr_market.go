package solcrypt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcutil/bech32"
)

// What a shop on Nostr asks a signer for, checked and put into plain words: listings (NIP-99), counter codes, photo
// uploads, deletions, reviews and reports, and the private order messages inside NIP-17 envelopes.
//
// This is android/src/app/solcrypt/core/Market.java again. The two must refuse the same things and say the same words:
// testdata/market.json is what both are tested against. Change them together.

// review is a question for the person: a title and lines, all plain text.
type review struct {
	Title string
	Lines []string
}

func (r *review) add(line string) *review {
	if line != "" {
		r.Lines = append(r.Lines, line)
	}
	return r
}

const maxMarket = 65536

const hex64 = `[a-f0-9]{64}`

var (
	price        = regexp.MustCompile(`^[0-9]{1,15}([.][0-9]{1,12})?$`)
	currency     = regexp.MustCompile(`^[A-Za-z]{2,10}$`)
	inlineImage  = regexp.MustCompile(`^(url |image |fallback )?data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]*$`)
	hostName     = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}$`)
	plainHost    = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	hexID        = regexp.MustCompile(`^` + hex64 + `$`)
	listingKind  = regexp.MustCompile(`^3040[23]$`)
	reviewOf     = regexp.MustCompile(`^a:30402:` + hex64 + `:[^\n]+$`)
	ratingValue  = regexp.MustCompile(`^(0|1|0?[.][0-9]{1,3})$`)
	reportWord   = regexp.MustCompile(`^[a-z]{0,20}$`)
	fileSize     = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
	unixTime     = regexp.MustCompile(`^[1-9][0-9]{0,10}$`)
	anyTime      = regexp.MustCompile(`^[0-9]{1,11}$`)
	webAddress   = regexp.MustCompile(`^https?://[\x21-\x7e]+$`)
	invoiceData  = regexp.MustCompile(`^[02-9ac-hj-np-z]{100,}$`)
	invoiceStart = regexp.MustCompile(`^ln(bcrt|bc|tbs|tb|sb)([1-9][0-9]{0,11})([munp]?)$`)
	wholeNumber  = regexp.MustCompile(`^(0|[1-9][0-9]{0,11})$`)
	orderSubject = regexp.MustCompile(`^ord-[0-9a-f]{12}$`)
)

var errMarket = errors.New("unsupported signer request")

// require stops a check; checked turns that into an error. Any other panic goes on.
func require(ok bool) {
	if !ok {
		panic(errMarket)
	}
}

func checked(err *error) {
	if r := recover(); r != nil {
		if r != error(errMarket) {
			panic(r)
		}
		*err = denied
	}
}

func marketKind(kind int) bool {
	return kind == 5 || kind == 1984 || kind == 20402 || kind == 24242 || kind == 30402 || kind == 31555
}

// ---- JSON without surprises ----

// strictJSON reads one value: no repeated keys, no trailing input, whole numbers only, five levels at most.
func strictJSON(raw string) any {
	require(utf8.ValidString(raw))
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	v := jsonValue(d, 0)
	_, err := d.Token()
	require(err == io.EOF)
	return v
}

func jsonValue(d *json.Decoder, depth int) any {
	require(depth <= 4)
	t, err := d.Token()
	require(err == nil)
	switch t := t.(type) {
	case json.Number:
		require(wholeNumber.MatchString(t.String()))
		n, _ := t.Int64()
		return n
	case json.Delim:
		if t == '[' {
			list := []any{}
			for d.More() {
				list = append(list, jsonValue(d, depth+1))
			}
			_, err = d.Token()
			require(err == nil)
			return list
		}
		require(t == '{')
		m := map[string]any{}
		for d.More() {
			k, err := d.Token()
			require(err == nil)
			key, ok := k.(string)
			_, seen := m[key]
			require(ok && !seen)
			m[key] = jsonValue(d, depth+1)
		}
		_, err = d.Token()
		require(err == nil)
		return m
	}
	return t
}

func object(v any) map[string]any {
	m, ok := v.(map[string]any)
	require(ok)
	return m
}

func list(v any) []any {
	l, ok := v.([]any)
	require(ok)
	return l
}

func whole(v any) int64 {
	n, ok := v.(int64)
	require(ok)
	return n
}

// quoted is a string the way NIP-01 hashes it, which is JSON.stringify and not encoding/json.
func quoted(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteString(hex.EncodeToString([]byte{byte(r)}))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ---- text ----

func units(s string) int { return len(utf16.Encode([]rune(s))) }

func assigned(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.C)
}

// plainRune allows a zero-width joiner only inside an emoji.
func plainRune(s []rune, i int) bool {
	r := s[i]
	joiner := r == 0x200d && i > 0 && s[i-1] >= 0x2190 && i+1 < len(s) && s[i+1] >= 0x2190
	return r != utf8.RuneError && r != 0x2028 && r != 0x2029 && !unicode.In(r, unicode.Cs, unicode.Co) && assigned(r) &&
		(!unicode.Is(unicode.Cf, r) || joiner) && (!unicode.IsControl(r) || r == '\n')
}

// text is signed text, which must look exactly like what is reviewed: no hidden or reordering characters.
func text(v any, max int) string {
	s, ok := v.(string)
	require(ok && len(s) <= max)
	runes := []rune(s)
	for i := range runes {
		require(plainRune(runes, i))
	}
	return s
}

// show is text only shown, never vouched for: anything hidden becomes a visible mark, long text is cut.
func show(s string, max int) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		switch {
		case i >= max:
			return b.String() + "… (" + strconv.Itoa(units(s)) + " characters in all)"
		case plainRune(runes, i):
			b.WriteRune(r)
		case r == '\r' || r == '\t':
			b.WriteByte(' ')
		default:
			b.WriteString("□")
		}
	}
	return b.String()
}

func trim(s string) string { return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' }) }

func who(pub string) string {
	raw, _ := hex.DecodeString(pub)
	n, err := bech32.EncodeFromBase256("npub", raw)
	require(err == nil && len(raw) == 32)
	return n[:14] + "…" + n[len(n)-6:]
}

// money writes 12000.50 as 12,000.50, so a zero too many stands out.
func money(amount, unit string) string {
	if price.MatchString(amount) {
		whole, rest, dot := strings.Cut(amount, ".")
		for i := len(whole) - 3; i > 0; i -= 3 {
			whole = whole[:i] + "," + whole[i:]
		}
		amount = whole
		if dot {
			amount += "." + rest
		}
	}
	if strings.EqualFold(unit, "SATS") {
		return amount + " sats"
	}
	return amount + " " + strings.ToUpper(unit)
}

// msats is the amount a Lightning invoice names, in thousandths of a sat, or -1.
func msats(invoice string) int64 {
	s := strings.ToLower(invoice)
	one := strings.LastIndexByte(s, '1')
	if one < 4 || len(s) > 3000 || !invoiceData.MatchString(s[one+1:]) {
		return -1
	}
	m := invoiceStart.FindStringSubmatch(s[:one])
	if m == nil {
		return -1
	}
	n, _ := strconv.ParseInt(m[2], 10, 64)
	switch {
	case m[3] == "m" && n <= 21_000_000_000:
		return n * 100_000_000
	case m[3] == "u":
		return n * 100_000
	case m[3] == "n":
		return n * 100
	case m[3] == "p" && n%10 == 0:
		return n / 10
	case m[3] == "" && n <= 21_000_000:
		return n * 100_000_000_000
	}
	return -1
}

func sats(ms int64) string {
	if ms < 0 {
		return "an amount SolCrypt can't read"
	}
	s := strconv.FormatInt(ms/1000, 10)
	if ms%1000 != 0 {
		s += "." + strconv.FormatInt(1000+ms%1000, 10)[1:]
	}
	return money(s, "SATS")
}

// ---- tags ----

func readTags(v any, max, field int) [][]string {
	all := list(v)
	require(len(all) <= max)
	out := make([][]string, 0, len(all))
	for _, t := range all {
		row := list(t)
		require(len(row) > 0 && len(row) <= 24 && row[0] != "")
		r := make([]string, 0, len(row))
		for _, v := range row {
			if s, ok := v.(string); ok && inlineImage.MatchString(s) {
				r = append(r, s)
			} else {
				r = append(r, text(v, field))
			}
		}
		out = append(out, r)
	}
	return out
}

func named(tags [][]string, name string) [][]string {
	var out [][]string
	for _, t := range tags {
		if t[0] == name {
			out = append(out, t)
		}
	}
	return out
}

func at(tag []string, i int) string {
	if len(tag) > i {
		return tag[i]
	}
	return ""
}

// one is the value of a tag that may appear once at most, or "".
func one(tags [][]string, name string) string {
	rows := named(tags, name)
	require(len(rows) <= 1)
	if len(rows) == 0 {
		return ""
	}
	return at(rows[0], 1)
}

func in(s string, words ...string) bool {
	for _, w := range words {
		if s == w {
			return true
		}
	}
	return false
}

// ---- events ----

// parseMarket checks an event for one identity and returns it ready to sign. It runs before the review and again
// before signing.
func parseMarket(raw, pub string, now time.Time) (n note, err error) {
	defer checked(&err)
	require(len(raw) <= maxMarket)
	e := object(strictJSON(raw))
	n = note{Pub: pub, Kind: int(whole(e["kind"])), Created: whole(e["created_at"])}
	require(marketKind(n.Kind) && n.Created >= now.Unix()-300 && n.Created <= now.Unix()+60)
	n.Tags = checkMarket(e, n, now.Unix())
	n.Content = e["content"].(string)
	if sig, ok := e["sig"]; ok {
		require(sig == "")
		delete(e, "sig")
	}
	if id, ok := e["id"]; ok {
		h := n.digest()
		require(id == "" || id == hex.EncodeToString(h[:]))
		delete(e, "id")
	}
	require(len(e) == 4 || len(e) == 5 && e["pubkey"] == pub)
	return n, nil
}

func checkMarket(e map[string]any, n note, now int64) [][]string {
	content, tags := e["content"], e["tags"]
	switch n.Kind {
	case 30402:
		text(content, 20000)
		t := readTags(tags, 128, 1024)
		require(one(t, "d") != "" && trim(one(t, "title")) != "")
		for _, p := range named(t, "price") {
			require(price.MatchString(at(p, 1)) && currency.MatchString(at(p, 2)))
		}
		for _, name := range []string{"price", "location", "status", "stock", "quantity", "visibility", "summary"} {
			one(t, name)
		}
		return t
	case 20402:
		t := readTags(tags, 1, 400)
		require(len(t) == 1 && len(t[0]) == 2 && t[0][0] == "a" && strings.HasPrefix(t[0][1], "30402:"+n.Pub+":"))
		readCode(content)
		return t
	case 5:
		text(content, 400)
		listings := false
		t := readTags(tags, 24, 400)
		for _, row := range t {
			require(len(row) == 2)
			switch v := row[1]; row[0] {
			case "a": // only listings, and only this person's own
				rest, ok := strings.CutPrefix(v, "30402:"+n.Pub+":")
				if !ok {
					rest, ok = strings.CutPrefix(v, "30403:"+n.Pub+":")
				}
				require(ok && rest != "" && !strings.Contains(rest, "\n"))
				listings = true
			case "e":
				require(hexID.MatchString(v))
			case "k":
				require(listingKind.MatchString(v))
			default:
				require(false)
			}
		}
		require(listings)
		return t
	case 24242:
		text(content, 512)
		t := readTags(tags, 16, 253)
		servers := 0
		for _, row := range t {
			require(len(row) == 2)
			switch v := row[1]; row[0] {
			case "t":
				require(v == "upload" || v == "media")
			case "x":
				require(hexID.MatchString(v))
			case "size":
				require(fileSize.MatchString(v))
			case "expiration":
				require(unixTime.MatchString(v))
				until, _ := strconv.ParseInt(v, 10, 64)
				require(until > now && until <= now+3600 && until > n.Created)
			case "server":
				require(hostName.MatchString(v))
				servers++
			default:
				require(false)
			}
		}
		// One file, a deadline, and named servers: never a pass for any file anywhere.
		for _, name := range []string{"t", "x", "expiration"} {
			require(one(t, name) != "")
		}
		one(t, "size")
		require(servers >= 1 && servers <= 8)
		return t
	case 31555:
		require(trim(text(content, 2000)) != "")
		t := readTags(tags, 16, 400)
		require(reviewOf.MatchString(one(t, "d")) && hexID.MatchString(one(t, "p")) && ratingValue.MatchString(one(t, "rating")))
		return t
	}
	text(content, 1000)
	t := readTags(tags, 4, 100)
	require(n.Kind == 1984 && hexID.MatchString(one(t, "p")))
	for _, row := range t {
		require((row[0] == "p" || row[0] == "e") && len(row) <= 3 && hexID.MatchString(at(row, 1)) && reportWord.MatchString(at(row, 2)))
	}
	return t
}

// readCode reads a counter code: [1, practice, title, price, currency, seller's name, invoice, check address, relays].
func readCode(content any) []any {
	c := list(strictJSON(text(content, 8000)))
	require(len(c) == 9 && c[0] == int64(1) && (c[1] == int64(0) || c[1] == int64(1)))
	require(trim(text(c[2], 1000)) != "" && price.MatchString(text(c[3], 40)) && currency.MatchString(text(c[4], 10)))
	text(c[5], 400)
	invoice, check := text(c[6], 4000), text(c[7], 2048)
	if c[1] == int64(1) {
		require(hexID.MatchString(invoice))
	} else {
		ms := msats(invoice)
		require(ms > 0 && ms%1000 == 0)
		if c[4] == "SATS" {
			require(strconv.FormatInt(ms/1000, 10) == c[3])
		}
	}
	require(check == "" || webAddress.MatchString(check))
	relays := list(c[8])
	require(len(relays) <= 4)
	for _, r := range relays {
		text(r, 253)
	}
	return c
}

func isOrdinary(tag string) bool {
	return in(tag, "d", "title", "price", "status", "visibility", "stock", "quantity", "summary", "location", "g", "image",
		"imeta", "shipping", "published_at", "type", "t", "expiration", "spec")
}

// reviewMarket puts a checked event into words. The raw event is always one click away as well. titles are listings
// signed earlier, so that a later delete can name one.
func reviewMarket(n note, titles map[string]string) *review {
	t := n.Tags
	switch n.Kind {
	case 30402:
		return reviewListing(t, n.Content)
	case 20402:
		c := readCode(n.Content)
		cost, check, seller := money(c[3].(string), c[4].(string)), c[7].(string), c[5].(string)
		r := &review{Title: "Make a code to get paid"}
		if c[1] == int64(1) {
			r.Title = "Make a practice code"
		}
		r.add("Item: " + c[2].(string)).add("Price: " + cost)
		if c[1] == int64(1) {
			r.add("Practice only. No money moves.")
		} else {
			r.add("The buyer pays " + sats(msats(c[6].(string))) + " to the Lightning invoice in this code. SolCrypt can't tell whose wallet that is.")
			if check != "" {
				r.add("Payment checked at: " + hostOf(check))
			}
		}
		if seller != "" {
			r.add("Seller's name on it: " + seller)
		}
		return r
	case 5:
		r := &review{Title: "Delete a listing"}
		for _, row := range named(t, "a") {
			d := row[1][71:]
			if name, ok := titles[d]; ok {
				r.add("Listing: " + name + " (" + d + ")")
			} else {
				r.add("Listing: " + d)
			}
		}
		// Naming an event by its number can delete anything this person ever posted, so never leave one out.
		for _, row := range named(t, "e") {
			r.add("And the post numbered " + row[1][:8] + "…" + row[1][56:] + ". That should be this listing. SolCrypt can't check.")
		}
		r.add("Asks relays to remove it. Some may keep a copy.")
		if n.Content != "" {
			r.add("Reason: " + n.Content)
		}
		return r
	case 24242:
		r := &review{Title: "Upload a photo or video"}
		r.add("One file only. SolCrypt can't see which one, so approve this only if you just added it.")
		for _, row := range named(t, "server") {
			r.add("To: " + row[1])
		}
		if size := one(t, "size"); size != "" {
			r.add("Size: " + size + " bytes")
		}
		return r.add("Says: " + n.Content).add("File fingerprint: " + one(t, "x")).add("Works for up to an hour. Anyone can open the file once it's up.")
	case 31555:
		rating := one(t, "rating")
		word := map[string]string{"1": "good", "0": "bad"}[rating]
		if word == "" {
			word = rating
		}
		r := &review{Title: "Publish a review"}
		r.add("Rating: " + word).add(n.Content)
		for _, x := range t {
			usual := len(x) == 3 && x[0] == "rating" && x[1] == rating && x[2] == "thumb"
			if !in(x[0], "d", "p", "order") && !usual || units(x[0]) < 6 && len(x) > 2 {
				r.add("Also says: " + show(strings.Join(x, " · "), 300))
			}
		}
		return r.add("About the seller " + who(one(t, "p"))).add("For: " + show(one(t, "d")[73:], 200)).add("Order: " + show(one(t, "order"), 80)).
			add("Everyone can see this, and that you bought from them.")
	}
	r := &review{Title: "Report a seller"}
	r.add("Reported as: " + at(named(t, "p")[0], 2)).add(n.Content)
	for _, row := range named(t, "e") {
		r.add("About their post " + row[1][:8] + "…")
	}
	return r.add("Seller: " + who(one(t, "p"))).add("Everyone can see this, and that it came from you.")
}

func reviewListing(t [][]string, content string) *review {
	status, stock := one(t, "status"), one(t, "stock")
	for _, s := range named(t, "spec") {
		if at(s, 1) == "fm_status" {
			status = at(s, 2)
		}
	}
	sold := strings.EqualFold(status, "sold") || stock == "0"
	title := trim(one(t, "title"))
	r := &review{Title: "List for sale: " + title}
	if sold {
		r.Title = "Mark as sold: " + title
	}
	if p := named(t, "price"); len(p) == 0 {
		r.add("No price")
	} else {
		line := "Price: " + money(at(p[0], 1), at(p[0], 2))
		if at(p[0], 3) != "" {
			line += " per " + at(p[0], 3)
		}
		r.add(line)
	}
	if stock != "" && !sold {
		r.add("In stock: " + stock)
	}
	if status != "" && !sold && !strings.EqualFold(status, "active") {
		r.add("Status: " + status)
	}
	if v := one(t, "visibility"); !sold && v != "" && v != "on-sale" {
		r.add("Visibility: " + v)
	}
	if end := one(t, "expiration"); end != "" {
		r.add("Ends: " + when(end))
	}
	if place := one(t, "location"); place != "" {
		r.add("Area: " + place)
	}
	// Up to five letters is a town or so. More of them can be a front door.
	for _, g := range named(t, "g") {
		if units(at(g, 1)) > 5 {
			r.add("Exact place on the map: " + at(g, 1))
		}
	}
	for _, s := range named(t, "shipping") {
		how, cost := at(s, 1), at(s, 2)
		free := cost == "" || cost == "0"
		if how == "Added Cost" && !free {
			r.add("Shipping: " + money(cost, at(s, 3)) + " more")
		} else if how != "N/A" || !free {
			line := "Delivery: " + how
			if !free {
				line += ", " + money(cost, at(s, 3))
			}
			r.add(line)
		}
	}
	for _, s := range named(t, "spec") {
		if at(s, 1) != "fm_status" {
			r.add(capital(at(s, 1)) + ": " + strings.Join(s[min(2, len(s)):], ", "))
		}
	}
	videos := 0
	for _, m := range named(t, "imeta") {
		for _, f := range m {
			if strings.HasPrefix(f, "m video/") {
				videos++
			}
		}
	}
	if photos := len(named(t, "image")); photos > 0 {
		r.add("Photos: " + strconv.Itoa(photos))
	}
	if videos > 0 {
		r.add("Videos: " + strconv.Itoa(videos))
	}
	if s := one(t, "summary"); s != "" {
		r.add("Summary: " + s)
	}
	if content != "" && content != title {
		r.add("Description: " + content)
	}
	var topics []string
	for _, x := range named(t, "t") {
		topics = append(topics, at(x, 1))
	}
	if len(topics) > 0 {
		r.add("Topics: " + strings.Join(topics, ", "))
	}
	for _, x := range t {
		if !isOrdinary(x[0]) {
			r.add("Also says: " + show(strings.Join(x, " · "), 300))
		}
	}
	return r.add("Everyone can see this. It replaces any earlier version of the same listing.")
}

func when(seconds string) string {
	if !anyTime.MatchString(seconds) {
		return seconds
	}
	n, _ := strconv.ParseInt(seconds, 10, 64)
	return time.Unix(n, 0).UTC().Format("2006-01-02")
}

func capital(s string) string {
	if s == "" {
		return "Detail"
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + strings.ReplaceAll(s[n:], "_", " ")
}

func hostOf(address string) string {
	if u, err := url.Parse(address); err == nil && plainHost.MatchString(u.Hostname()) {
		return u.Hostname()
	}
	return show(address, 200)
}

// ---- private order messages ----

// orderLetter is the unsigned message inside a NIP-17 envelope.
type orderLetter struct {
	note
}

// readLetter takes the message whole and with an id that fits, or refuses it.
func readLetter(raw string) (m orderLetter, err error) {
	defer checked(&err)
	e := object(strictJSON(raw))
	content, ok := e["content"].(string)
	pub, _ := e["pubkey"].(string)
	id, numbered := e["id"]
	require(ok && hexID.MatchString(pub) && (len(e) == 5 && !numbered || len(e) == 6 && numbered))
	m.note = note{Kind: int(whole(e["kind"])), Created: whole(e["created_at"]), Pub: pub, Content: content, Tags: [][]string{}}
	all := list(e["tags"])
	require(len(all) <= 64)
	for _, t := range all {
		row := list(t)
		require(len(row) > 0 && len(row) <= 16)
		r := make([]string, len(row))
		for i, v := range row {
			s, ok := v.(string)
			require(ok && units(s) <= 8000)
			r[i] = s
		}
		m.Tags = append(m.Tags, r)
	}
	if numbered {
		h := m.digest()
		require(id == hex.EncodeToString(h[:]))
	}
	return m, nil
}

func (m orderLetter) val(name string) string {
	for _, t := range m.Tags {
		if t[0] == name && len(t) > 1 {
			return t[1]
		}
	}
	return ""
}

// order is true for part of buying or selling. Everything else in someone's inbox is none of a shop's business.
func (m orderLetter) order() bool {
	if m.Kind == 16 || m.Kind == 17 {
		return m.val("order") != "" || hexID.MatchString(m.val("sale"))
	}
	return m.Kind == 14 && orderSubject.MatchString(m.val("subject"))
}

// trivial is "they opened the code": it moves a line on the shop's screen, and isn't worth asking a person about.
func (m orderLetter) trivial() bool {
	return m.val("sale") != "" && in(m.val("fm_action"), "sale_opened", "sale_paying")
}

var steps = map[string]string{
	"create_order": "Order something", "accept": "Accept an order", "request_payment": "Ask to be paid", "send_address": "Send a delivery address",
	"ask_invoice": "Ask for a new invoice", "buyer_sent": "Say it's been paid", "payment_verified": "Confirm the payment came", "handoff": "Say it's on its way",
	"confirm_received": "Say it arrived", "cancel": "Cancel an order", "sale_rehearsed": "Practice sale finished",
}

// review puts an order message into words, for sending it or for letting a shop read it.
func (m orderLetter) review(me, peer string, sending bool) *review {
	action, step := m.val("fm_action"), "Message"
	if m.Kind != 14 {
		if step = steps[action]; step == "" {
			step = "Order message"
			if action != "" {
				step += ": " + show(action, 40)
			}
		}
	}
	r := &review{Title: "Let it read an order message"}
	switch {
	case sending && step == "Message":
		r.Title = "Send a private message"
	case sending:
		r.Title = step
	default:
		r.add(step)
	}
	switch {
	case sending:
		r.add("To: " + who(peer))
	case m.Pub == me:
		r.add("From: you")
	default:
		r.add("From: " + who(m.Pub))
	}
	unit := m.val("currency")
	sum := func(v string) string {
		if unit != "" {
			v = money(v, unit)
		}
		return show(v, 60)
	}
	if v := m.val("title"); v != "" {
		r.add("Item: " + show(v, 200))
	}
	if v := m.val("amount"); v != "" {
		r.add("Total: " + sum(v))
	}
	if v := m.val("shipping_cost"); v != "" {
		r.add("Shipping in that: " + sum(v))
	}
	if v := m.val("delivery"); v != "" {
		r.add("Delivery: " + show(v, 40))
	}
	for _, row := range m.Tags {
		k, v := row[0], at(row, 1)
		switch k {
		case "item":
			if at(row, 2) != "" {
				r.add("How many: " + show(at(row, 2), 20))
			}
		case "payment":
			line := "Pay with " + show(v, 20) + ": "
			if v == "lightning" {
				line += sats(msats(at(row, 2))) + ", "
			}
			r.add(line + show(at(row, 2), 60))
		case "pay_to":
			r.add("Paid to: " + show(v, 200))
		case "address":
			r.add("Address: " + show(v, 1000))
		case "tracking", "carrier", "reason":
			r.add(capital(k) + ": " + show(v, 200))
		case "paid_by":
			by := map[string]string{"seller_wallet_verified": "the seller's wallet", "seller_manual": "the seller, by eye"}[v]
			if by == "" {
				by = show(v, 60)
			}
			r.add("Says who checked: " + by)
		case "status":
			r.add("Status: " + show(strings.ReplaceAll(v, "_", " "), 60))
		case "p", "subject", "type", "order", "sale", "fm_action", "title", "amount", "currency", "shipping_cost", "delivery", "amount_sats":
		default:
			r.add("Also says: " + show(strings.Join(row, " · "), 200))
		}
	}
	if v := m.val("order"); v != "" {
		r.add("Order: " + show(v, 80))
	}
	if m.Content != "" {
		r.add("“" + show(m.Content, 4000) + "”")
	}
	return r
}
