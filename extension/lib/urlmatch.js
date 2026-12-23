// URL normalization and matching, mirroring the urlmatch package (design/DESIGN.md "URL
// matching"). The vault does the authoritative matching in solcrypt.match and solcrypt.fill; this
// copy decides which frames may be filled (same registrable domain as the top frame) and labels
// hosts in the UI.
//
// A classic script, not a module, so the same file loads as a content script, as an import of
// the background module, and in the test page. It only adds globalThis.SolCrypt.url.
(function (root) {
  'use strict';

  // The public suffixes of lib/suffixes.js, which must be loaded first: "co.uk", "*.ck" (every
  // name under ck) and "!www.ck" (except that one). The same rules as urlmatch/suffixes.txt.
  const SUFFIXES = new Set(root.SolCrypt.suffixes.trim().split(/\s+/));

  // Groups of registrable domains that share one account: the same groups as
  // urlmatch/equivalent.txt (cmd/extpack's test keeps them equal). A login saved under one is
  // offered under the others, ranked below a same-domain match.
  const EQUIVALENT = [
    ['x.com', 'twitter.com'],
    ['google.com', 'youtube.com', 'gmail.com'],
    ['microsoft.com', 'live.com', 'outlook.com', 'hotmail.com', 'xbox.com', 'office.com'],
    ['apple.com', 'icloud.com'],
    ['facebook.com', 'messenger.com'],
  ];
  const GROUP = new Map();
  EQUIVALENT.forEach((g, i) => { for (const d of g) GROUP.set(d, i + 1); });

  /** Whether registrable domains a and b differ but are in one group of EQUIVALENT. */
  function equivalent(a, b) {
    const ga = GROUP.get(a), gb = GROUP.get(b);
    return !!ga && ga === gb && a !== b;
  }

  const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

  /**
   * Parses u into {scheme, host, port, special}, or null when it is not a URL we can match.
   * Scheme and host are lower-cased; a missing scheme means https. `special` is true for IP
   * addresses and localhost (matched on host and port, not on a domain).
   */
  function parse(u) {
    if (typeof u !== 'string') return null;
    let s = u.trim();
    if (!s) return null;
    if (!s.includes('://')) s = 'https://' + s;
    const scheme = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(s)?.[1].toLowerCase();
    if (!scheme) return null;
    if (scheme === 'androidapp') {
      const pkg = s.slice('androidapp://'.length).replace(/\/+$/, '');
      return pkg ? { scheme, host: pkg.toLowerCase(), port: '', special: true } : null;
    }
    let url;
    try { url = new URL(s); } catch { return null; }
    let host = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!host) return null;
    const v6 = host.startsWith('[');
    if (v6) host = host.slice(1, -1);
    const special = literal(host);
    let port = url.port;
    if (!port) port = scheme === 'http' ? '80' : scheme === 'https' ? '443' : '';
    return { scheme, host, port, special };
  }

  /** Hosts compared with their port, not by domain: IPs, localhost, single-label names. */
  function literal(host) {
    return host.includes(':') || IPV4.test(host) || host === 'localhost' || host.endsWith('.localhost') || !host.includes('.');
  }

  /** The registrable domain (eTLD+1) of host, by the Public Suffix List; the host itself for literal hosts and suffixes. */
  function registrableDomain(host) {
    host = String(host).toLowerCase().replace(/\.$/, '');
    if (literal(host)) return host;
    // tail is host without its first labels, before the same with one label more. The longest
    // known suffix wins (s3.amazonaws.com over amazonaws.com).
    for (let before = host, tail = host; ;) {
      const dot = tail.indexOf('.');
      if (dot < 0) return before; // one label left: always a suffix
      if (SUFFIXES.has('!' + tail)) return tail;
      if (SUFFIXES.has(tail) || SUFFIXES.has('*' + tail.slice(dot))) return before; // host itself when it is a suffix
      before = tail;
      tail = tail.slice(dot + 1);
    }
  }

  /** The key two URLs must share to match: registrable domain, or host:port for IPs/localhost. */
  function siteKey(p) {
    if (!p) return '';
    if (p.scheme === 'androidapp') return 'androidapp:' + p.host;
    if (p.special) return p.host + ':' + p.port;
    return registrableDomain(p.host);
  }

  /**
   * How well item URL a matches page URL b, like urlmatch.Match: 3 same host (or app), 2 same
   * registrable domain, 1 equivalent domains (x.com and twitter.com), 0 no match.
   */
  function rank(a, b) {
    const pa = parse(a), pb = parse(b);
    if (!pa || !pb) return 0;
    if ((pa.scheme === 'androidapp') !== (pb.scheme === 'androidapp')) return 0;
    // Registrable-domain matching is for web pages only: javascript://bank.com/ or
    // ftp://bank.com has bank.com as its host but is not the bank's page. Anything not http(s)
    // on either side matches only the same scheme, host and port.
    if (pa.scheme !== 'androidapp' && (!web(pa.scheme) || !web(pb.scheme))) {
      return pa.scheme === pb.scheme && pa.host === pb.host && pa.port === pb.port ? 3 : 0;
    }
    const ka = siteKey(pa), kb = siteKey(pb);
    if (ka && kb && ka !== kb && !pa.special && !pb.special && pa.scheme !== 'androidapp' && equivalent(ka, kb)) return 1;
    if (!ka || ka !== kb) return 0;
    const bare = (h) => h.replace(/^www\./, '');
    return pa.host === pb.host || bare(pa.host) === bare(pb.host) ? 3 : 2;
  }

  /** The schemes of web pages, which match by registrable domain. */
  function web(scheme) { return scheme === 'http' || scheme === 'https'; }

  /** Whether item URL a matches page URL b. */
  function matches(a, b) { return rank(a, b) > 0; }

  /**
   * Whether a frame at frameUrl may be filled in a tab whose top frame is at topUrl: the top
   * frame itself, or a web frame of the same site. Opaque and non-web frames never are.
   */
  function sameSite(frameUrl, topUrl) {
    const f = parse(frameUrl), t = parse(topUrl);
    if (!f || !t) return false;
    if (!/^https?$/.test(f.scheme) || !/^https?$/.test(t.scheme)) return false;
    return siteKey(f) === siteKey(t);
  }

  /** Whether the page is one we may fill at all (http or https). */
  function fillable(u) {
    const p = parse(u);
    return !!p && (p.scheme === 'https' || p.scheme === 'http');
  }

  /** The host to show a person for u ("" if none). */
  function displayHost(u) {
    const p = parse(u);
    return p ? p.host : '';
  }

  const ns = root.SolCrypt || (root.SolCrypt = {});
  ns.url = { parse, registrableDomain, equivalent, rank, matches, sameSite, fillable, displayHost };
})(globalThis);
