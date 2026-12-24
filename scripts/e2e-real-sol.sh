#!/usr/bin/env bash
# End-to-end test of SolCrypt on a real Sol daemon (not memsol): two devices of one person on
# loopback (direct transport only, no Tor), SolCrypt installed on both, every action driven
# through `sol do`, the native messaging host driven with real frames, the feeds checked for
# plaintext, and an edit on one device seen on the other.
#
#   SOL_BIN=/path/to/sol scripts/e2e-real-sol.sh      (or: scripts/e2e-real-sol.sh /path/to/sol)
#
# Needs bash, go, python3 (frame client only) and curl. Everything lives in a temporary
# directory (HOME included) that is removed at the end; KEEP=1 keeps it. Exits non-zero on the
# first failed check. Prints no secrets other than the throwaway test values it made up.
set -euo pipefail
unset SOL_API SOL_APP_TOKEN SOL_TOKEN SOL_AGENT_KEY XDG_DATA_HOME XDG_CONFIG_HOME

SOL_BIN=${1:-${SOL_BIN:-}}
[ -n "$SOL_BIN" ] && [ -x "$SOL_BIN" ] || { echo "usage: SOL_BIN=/path/to/sol $0" >&2; exit 2; }
SOL_BIN=$(cd "$(dirname "$SOL_BIN")" && pwd)/$(basename "$SOL_BIN")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/solcrypt-e2e.XXXXXX")
PA=$((20000 + RANDOM % 5000)); PB=$((PA + 1))
export SOL_NO_BROWSER=1 SOL_NOTIFY=off

cleanup() {
	use A; "$SOL_BIN" stop >/dev/null 2>&1 || true
	use B; "$SOL_BIN" stop >/dev/null 2>&1 || true
	if [ "${KEEP:-}" = 1 ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT

use() { export HOME=$T/home$1 SOL_DIR=$T/node$1; }
sol() { "$SOL_BIN" "$@"; }
pass=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
die() { echo "FAIL $*" >&2; exit 1; }
# want CODE CMD...: runs CMD, checks its exit code, leaves its output in $out.
want() {
	local code=$1; shift
	set +e; out=$("$@" 2>&1); local rc=$?; set -e
	[ "$rc" = "$code" ] || die "$* (exit $rc, want $code): $out"
}
has() { case "$out" in *"$1"*) ;; *) die "output lacks $1: $out" ;; esac; }
lacks() { case "$out" in *"$1"*) die "output has $1: $out" ;; esac; }
waitfor() { # waitfor SECONDS CMD...: until CMD succeeds (state is pushed; this only bounds the wait)
	local n=$1; shift
	for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
	return 1
}
id_of() { sed -n 's/.*"id":"\([0-9a-f]*\)".*/\1/p' <<<"$out" | head -1; }

echo "== build"
(cd "$ROOT" && make -s package >/dev/null && go build -o "$T/solcrypt-native" ./cmd/solcrypt-native)

# Match the signed channel archive, which never includes the standalone helper.
channel_app() {
    mkdir "$2"
    cp "$1"/{app.json,solcrypt,icon.svg} "$2/"
    test ! -e "$2/solcrypt-native"
}
channel_app "$ROOT/build/solcrypt-app" "$T/channel"

if [[ -n "${UPDATE_CHROME:-}" ]]; then
    (cd "$ROOT" && PATH="$(dirname "$UPDATE_PYTHON"):$PATH" SOLCRYPT_REVIEW_BROWSER="$UPDATE_BRAVE" go test -count=1 -run TestFileReview ./cmd/solcrypt)
    mkdir "$T/next"
    (cd "$ROOT" && git archive HEAD | tar -xC "$T/next")
    (cd "$T/next" && sed -i 's/"version": "0.3.0"/"version": "0.3.1"/' app.json extension/manifest.json &&
        make -s package >/dev/null && cp build/solcrypt-app/solcrypt "$T/next-app")
    channel_app "$T/next/build/solcrypt-app" "$T/channel-next"
    # Exercise the last signed three-file channel layout with a pre-signer registration.
    curl -fsSL --retry 3 https://github.com/apv022/solcrypt/releases/download/v0.3.12/solcrypt-app-linux-amd64.tar.gz -o "$T/base.tar.gz"
    echo "4c7fb16da3b43420ab841ca75fb314c8634be29915602088487f526ae3c665cf  $T/base.tar.gz" | sha256sum -c -
    tar -xzf "$T/base.tar.gz" -C "$T" solcrypt-app/solcrypt solcrypt-app/app.json solcrypt-app/icon.svg
    mkdir "$T/signed313"
    curl -fsSL --retry 3 https://github.com/apv022/solcrypt/releases/download/v0.3.13/solcrypt-app-linux-amd64.tar.gz -o "$T/signed313.tar.gz"
    echo "db8d40118d788c4efdb8b5855c1f5124f422684987a9801d8a1a74722b94d876  $T/signed313.tar.gz" | sha256sum -c -
    tar -xzf "$T/signed313.tar.gz" -C "$T/signed313" solcrypt-app/solcrypt solcrypt-app/app.json solcrypt-app/icon.svg
    (cd "$T/next" && sed -i 's/"version": "0.3.1"/"version": "0.3.15"/' app.json extension/manifest.json && make -s package >/dev/null)
    channel_app "$T/next/build/solcrypt-app" "$T/after-base"
fi

echo "== two devices of one person (A on :$PA, B on :$PB)"
for d in A B; do mkdir -p "$T/home$d"; done
use A; sol init --name Alice --device devA --transport direct --listen 127.0.0.1:0 --ui 127.0.0.1:$PA --files "$T/driveA" >/dev/null
sol run >"$T/A.log" 2>&1 &
waitfor 20 sol status || die "daemon A did not start"
use B; sol init --join --device devB --transport direct --listen 127.0.0.1:0 --ui 127.0.0.1:$PB --files "$T/driveB" >/dev/null
sol run >"$T/B.log" 2>&1 &
waitfor 20 sol status || die "daemon B did not start"
use A; link=$(sol invite --join)
use B; sol pair "$link" >/dev/null
ok "B joined A"

for d in A B; do
	use $d
	want 0 sol app install "$T/channel"
	waitfor 20 sh -c "'$SOL_BIN' apps | grep -q '^solcrypt .*true'" || die "solcrypt not running on $d"
done
ok "solcrypt installed and running on both"

echo "== actions through sol do (device A)"
use A
PW='e2e master password 1'
want 0 sol do solcrypt.status --json; has '"initialized":false'
want 0 sol do solcrypt.setup --args - --json <<<"{\"password\":\"$PW\"}"
want 1 sol do solcrypt.setup --args - --json <<<'{"password":"another one 1"}'; has conflict
want 0 sol do solcrypt.add --args '{"type":"login","name":"GitHub","user":"alice","pass":"E2E-pass-1","urls":["https://github.com"],"totp":"JBSWY3DPEHPK3PXP"}' --json
GH=$(id_of)
want 0 sol do solcrypt.add --type note --name Wifi --notes 'E2E-note-secret' --json; NOTE=$(id_of)
want 0 sol do solcrypt.add --args '{"type":"wallet","name":"BTC","seed":"E2E-seed-words"}' --json
want 0 sol do solcrypt.add --args '{"type":"card","name":"Visa","number":"4111111111111111","cvv":"123"}' --json
want 0 sol do solcrypt.list --json; has GitHub; has Wifi; lacks E2E-pass-1
want 0 sol do solcrypt.get --id "$GH" --json; has E2E-pass-1
want 0 sol do solcrypt.totp --id "$GH" --json; has '"digits":6'
want 0 sol do solcrypt.generate --mode words --words 5 --json; has entropy_bits
want 0 sol do solcrypt.match --url https://github.com/login --json; has "$GH"
want 0 sol do solcrypt.fill --id "$GH" --url https://github.com/login --json; has E2E-pass-1
want 1 sol do solcrypt.fill --id "$GH" --url https://evil.example/ --json; has forbidden
want 0 sol do solcrypt.match --url http://github.com/login --json; has '"insecure":true'
want 1 sol do solcrypt.fill --id "$GH" --url http://github.com/login --json; has 'insecure page'
want 0 sol do solcrypt.fill --args "{\"id\":\"$GH\",\"url\":\"http://github.com/login\",\"allow_insecure\":true}" --json; has E2E-pass-1
want 0 sol do solcrypt.save_login --url https://github.com/login --user alice --pass E2E-pass-2 --json; has '"created":false'
want 0 sol do solcrypt.get --id "$GH" --json; has E2E-pass-2; has history
want 0 sol do solcrypt.trash --ids "$NOTE" --dry-run --json; has dry_run
want 0 sol do solcrypt.trash --ids "$NOTE" --json
want 0 sol do solcrypt.restore --ids "$NOTE" --json
want 0 sol do solcrypt.trash --ids "$NOTE" --json
want 0 sol do solcrypt.purge --all_trash --json; has '"purged":1'
want 0 sol do solcrypt.purge --all_trash --dry-run --json; has '"ids":[]'
want 0 sol do solcrypt.status --json; has '"orphaned_keyrings":[]'
want 1 sol do solcrypt.recover --args - --json <<<'{"password":"no other vault"}'; has not_found
want 0 sol do solcrypt.export --format encrypted --password 'e2e export pw' --json; has raypass_export
want 2 sol do solcrypt.export --format encrypted --json
want 0 sol do solcrypt.import --args - --json <<<'{"format":"chrome_csv","data":"name,url,username,password,note\nShop,https://shop.example,carol,E2E-pass-3,\n"}'
has '"imported":1'
want 0 sol do --help solcrypt; has solcrypt.fill
want 0 sol do solcrypt.add --help; has 'Approval: agents'
ok "every action answers on a real daemon"

PW2='e2e master password 2'
want 1 sol do solcrypt.change_password --args - --json <<<"{\"old\":\"wrong pw 1\",\"new\":\"$PW2\"}"
want 0 sol do solcrypt.change_password --args - --json <<<"{\"old\":\"$PW\",\"new\":\"$PW2\"}"
want 0 sol do solcrypt.lock --json
want 1 sol do solcrypt.list --json; has locked
want 1 sol do solcrypt.unlock --args - --json --dry-run <<<"{\"password\":\"$PW\"}"
want 0 sol do solcrypt.unlock --args - --json <<<"{\"password\":\"$PW2\"}"
ok "change_password, lock, unlock"

echo "== native messaging host"
use A
out=$(SOL_BIN=$SOL_BIN python3 - "$T/solcrypt-native" "$GH" <<'EOF'
import json, struct, subprocess, sys
p = subprocess.Popen([sys.argv[1], "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
reqs = [{"action": "solcrypt.match", "args": {"url": "https://github.com/x"}},
        {"action": "solcrypt.fill", "args": {"id": sys.argv[2], "url": "https://github.com/x"}},
        {"action": "solcrypt.purge", "args": {"all_trash": True}}]
for i, r in enumerate(reqs):
    r["id"] = i; b = json.dumps(r).encode()
    p.stdin.write(struct.pack("=I", len(b)) + b); p.stdin.flush()
    n = struct.unpack("=I", p.stdout.read(4))[0]
    print(p.stdout.read(n).decode())
p.stdin.close(); sys.exit(p.wait())
EOF
)
has '"id":0,"ok":true'; has E2E-pass-2; has 'not allowed through the browser extension'
ok "native host: match, fill, refusal"

echo "== Nostr signer over the native host"
SOL_BIN="$SOL_BIN" python3 - "$T/solcrypt-native" <<'PYTEST'
import json, os, secrets, struct, subprocess, sys, time

def owner(op, **kwargs):
    body = dict(op=op, password="e2e master password 2", **kwargs)
    result = subprocess.run([os.environ["SOL_BIN"], "do", "solcrypt.nostr", "--args", "-", "--json"],
                            input=json.dumps(body).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=30)
    return json.loads(result.stdout)

def request(method, event=""):
    args = dict(origin="https://dummy.example", id=secrets.token_hex(16), method=method, event=event)
    frame = json.dumps(dict(id=1, action="solcrypt.nostr_request", args=args)).encode()
    host.stdin.write(struct.pack("=I", len(frame)) + frame)
    host.stdin.flush()

def reply():
    n = struct.unpack("=I", host.stdout.read(4))[0]
    return json.loads(host.stdout.read(n))

def pending():
    for _ in range(40):
        current = owner("review")["Pending"]
        if current:
            return current["Token"]
        time.sleep(.25)
    raise RuntimeError("No pending signer request")

key = owner("create")["Hex"]
with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as host:
    request("get_public_key")
    owner("approve", token=pending(), key=key)
    assert reply()["result"] == key
    request("sign_event", json.dumps(dict(kind=1, created_at=int(time.time()), tags=[], content="E2E-Nostr-note")))
    owner("approve", token=pending(), key=key)
    signed = reply()["result"]
    assert signed["pubkey"] == key and len(signed["sig"]) == 128 and signed["content"] == "E2E-Nostr-note"
    request("get_public_key")
    pending()
    owner("revoke", client="https://dummy.example")
    assert not reply()["ok"]
    request("get_public_key")
    assert not reply()["ok"]
PYTEST
ok "Nostr public key, signature and revocation over native messaging"

if [[ -n "${UPDATE_CHROME:-}" ]]; then
    SOL_BIN="$SOL_BIN" xvfb-run -a "$UPDATE_PYTHON" "$ROOT/scripts/test-extension-update.py" \
        "$ROOT/build/solcrypt-app/solcrypt" "$T/next-app" "$GH"
    ok "installed extension update"
fi

echo "== the UI is served through the daemon"
want 0 curl -fsS --noproxy '*' "http://solcrypt.localhost:$PA/"; has '<title>SolCrypt</title>'
ok "UI at solcrypt.localhost:$PA"

echo "== live lock state streams through the daemon (/lockstate)"
use A
curl -sN --noproxy '*' -H 'Sec-Fetch-Site: same-origin' "http://solcrypt.localhost:$PA/lockstate" >"$T/lockstate" 2>&1 &
LS=$!
waitfor 10 grep -q '"locked":false' "$T/lockstate" || die "no lock state from /lockstate: $(cat "$T/lockstate")"
want 0 sol do solcrypt.lock --json
waitfor 10 grep -q '"locked":true' "$T/lockstate" || die "the lock did not reach the open stream (is the daemon buffering?)"
kill $LS 2>/dev/null || true
want 0 sol do solcrypt.unlock --args - --json <<<"{\"password\":\"$PW2\"}"
ok "/lockstate pushes the lock through Sol's UI proxy as it happens"

echo "== feeds hold ciphertext only"
for s in E2E-Nostr-note E2E-pass-1 E2E-pass-2 E2E-pass-3 E2E-note-secret E2E-seed-words 4111111111111111 GitHub "$PW" "$PW2"; do
	if grep -rlaF --exclude-dir=apps -- "$s" "$T/nodeA" "$T/A.log"; then die "plaintext in A's data or log"; fi
done
ok "no plaintext in A's data directory (apps/ holds the binary) or log"

echo "== device B: same vault, same password, edits travel both ways"
use B
want 1 sol do solcrypt.unlock --args - --json <<<"{\"password\":\"$PW\"}"
waitfor 20 sh -c "printf '%s' '{\"password\":\"$PW2\"}' | '$SOL_BIN' do solcrypt.unlock --args - --json" || die "B could not unlock"
waitfor 20 sh -c "'$SOL_BIN' do solcrypt.list --json | grep -q GitHub" || die "B does not see A's items"
want 0 sol do solcrypt.update --args "{\"id\":\"$GH\",\"name\":\"GitHub edited on B\"}" --json
use A
waitfor 20 sh -c "'$SOL_BIN' do solcrypt.list --json | grep -q 'GitHub edited on B'" || die "A does not see B's edit"
ok "B unlocked with A's password; B's edit reached A"

if [[ -n "${UPDATE_BRAVE:-}" ]]; then
    use B
    SOL_BIN="$SOL_BIN" "$UPDATE_PYTHON" "$ROOT/scripts/test-brave-settings.py" "$PB" "$T/channel-next"
fi

echo "PASS ($pass checks)"
