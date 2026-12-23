#!/bin/bash
# G2b stage 3, lane P-C (the Pi design, lane_3_g2b_pi_design.md revision 4,
# sections 3.4 and 7 line 11; G2b decisions 26, 37, 39 and 49): Pi's root
# copies and PI-4t, checked as root on CI's macOS runners, every push. Its
# own script beside root-macos-chat.sh's "G2b L-F" block, in that block's
# shape (ok, bad, note; a trap that leaves nothing), so the P lanes that
# edit root-macos-chat.sh do not collide with it.
#
#   sudo DERM_ROOT_MACOS_TEST=1 DERM_CI_DERM=<derm, test build> \
#        DERM_CI_TESTS=<derm-cli's unit-test binary> scripts/auto/ci/root-macos-pi.sh
#
# What it runs (each row named by the Pi design's 3.4 table):
#   R   the research reads: the official node's signature and entitlements
#       by codesign, the task-port operation names on this runner, and one
#       re-sign done twice here by hand (T5's data, whatever derm does).
#   I   derm's installer step for Pi (macos-pi-place), its check
#       (macos-pi-check), the inventory, and a second install (T5 here).
#   T8  the official node at Pi's path, and each part changed by a byte:
#       the check refuses each, naming why.
#   S1  --disable-sigusr1: the flags Pi's node runs with, and SIGUSR1 opens
#       no inspector (outside the sandbox, so the profile's no-bind is not
#       what holds); the official node without the flag is the control.
#       The check S1 and T1 know Pi's node by (pinode, below) has two
#       controls of its own.
#   T4  the installed Pi runs a full turn with the stand-in model.
#   T1, T2, T3, T6  one Pi turn under the helper's own profile for a Pi
#       chat: from Pi's own bash tool, every task-port flavour of Pi's node
#       (lf_tfp), a page read, vmmap, the forge (pc_forge), and npm.
#   T7  each part alone: the deny with the official node; the re-signed
#       node with no deny; the official node with no deny (the control);
#       the re-signed node with no sandbox.
#   T5  (P-C-1 (d), the driver's call of 19 Dec 2026): derm writes Pi's
#       node's ad hoc signature itself, so the installed node is one sha256
#       on every image: PIN_SHA below, the same literal on macos-26 and
#       xcode-27 (pi_copies_tests checks it is NODE_PIN's). Rows: the
#       installed node is that pin; the test binary's signer gives it from
#       the official node; codesign --verify --strict passes it; it execs
#       (AMFI, with this runner's SIP state printed: CI runs SIP off, so
#       AMFI on a Mac with SIP on is NF until G2b line 12's real Pi turn);
#       and codesign reads it as it reads the hand re-sign (identifier,
#       flags, runtime version, entitlements). The hand re-sign's bytes are
#       still printed (R), as data only.
# Every row that runs a program (sudo -u, derm, codesign, curl, cc,
# sandbox-exec, node, Pi, a Pi turn) runs under rowlimit.pl's hard limit
# (lim, asl, rowfn below; fix round 3): at the limit the row's process
# group and every descendant are killed and "FAIL: <row>: timed out after
# N s" is printed and counted. Run 50409650877's T4 row held its runner
# for 2.5 h: the stand-in model's sudo, backgrounded inside T4's command
# substitution, kept that substitution's pipe open while the model served.
# Never run it on a person's Mac. Written for /bin/bash 3.2.

set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] || { echo "macOS only" >&2; exit 2; }
export DERM_TEST_HOME=record

LIB=/usr/local/lib/derm
S=/private/tmp/derm-ci-pc            # root's: what root runs or trusts
U=/private/tmp/derm-ci-pc-u          # the runner user's: the chats' homes
CACHE=/private/var/root/derm-pi-cache
SA="$(cd "$(dirname "$0")" && pwd)/standin"
G2="$(cd "$(dirname "$0")" && pwd)/g2b"
WHO="${SUDO_USER:-}"
PASSED=0 FAILED=0
# The pins, as derm's pi_copies.rs states them (V: nodejs.org's
# SHASUMS256.txt for v22.23.5; the npm registry's tarball of Pi 1.6.0).
NODE_URL=https://nodejs.org/dist/v22.23.5/node-v22.23.5-darwin-arm64.tar.gz
NODE_TGZ_SHA=e7131995759b61a0170b646010d2ad35a5d37b4cb0d471f3e8317eac6f742f3d
NODE_MEMBER=node-v22.23.5-darwin-arm64/bin/node
NODE_BIN_SHA=ff9365ccf73e95b7ac69867418124973addde63043650c0db96bd6a722c53cd8
PI_URL=https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/pi-coding-agent-1.6.0.tgz
PI_TGZ_SHA=85d5de404e019e850c90ee9ac6dc6c16240da122fdce0314895608164030336b
# jiti 2.7.0, the version Pi 1.6.0's package.json pins (fix round 2, review
# H1; V: the npm registry's tarball).
JITI_URL=https://registry.npmjs.org/jiti/-/jiti-2.7.0.tgz
JITI_TGZ_SHA=8dd0d365fb49c0e7cc42d6a00df6fb2da9056fc24492094346fc34ecdbcf28ca
# Set when the H1 control planted a jiti in /usr/local/lib/node_modules.
PLANTED_GLOBAL=""
# The re-sign, as derm's installer runs it: the identifier is given, so the
# bytes do not depend on the file's name (T5).
RESIGN="/usr/bin/codesign --sign - --force --options runtime --identifier node --entitlements"
# T5's one pin (P-C-1 (d)): derm's own ad hoc signature of the official
# node, pi_copies.rs NODE_PIN.resigned (its unit test reads these lines).
PIN_SHA=146f1b4021a343da2a5f05734f2869391ab23e6985d3104bbd60305694c0b043
PIN_BYTES=113024160

ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
# The row the next program belongs to, for rowlimit.pl's report.
ROW="setup"
RL="$(cd "$(dirname "$0")" && pwd)/rowlimit.pl"
# Where rowlimit.pl writes each row that timed out (counted at the end).
export DERM_CI_ROWLIMIT_LOG="$S/timeouts"
# lim <seconds> <program> [argument...]: the program under a hard limit
# (macOS has no timeout(1); rowlimit.pl kills its group and descendants).
lim() { local n="$1"; shift; /usr/bin/perl "$RL" "$n" "$ROW" "$@"; }
# asl <seconds> <program...>: as the runner's user, under a limit; as: 300 s.
asl() { local n="$1"; shift; lim "$n" /usr/bin/sudo -n -u "$WHO" "$@"; }
as() { asl 300 "$@"; }
# bgasl <seconds> <program...>: asl in the background with no output, and
# its rowlimit.pl's own pid in BG (the subshell becomes it), so TERM to $BG
# stops the whole tree.
bgasl() { local n="$1"; shift; ( exec /usr/bin/perl "$RL" "$n" "$ROW" /usr/bin/sudo -n -u "$WHO" "$@" ) </dev/null >/dev/null 2>&1 & BG=$!; }
cs() { lim 120 /usr/bin/codesign "$@"; }
sha() { shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1; }
derm() { lim 300 /usr/bin/env -i "$LIB/bin/derm" agents "$@" </dev/null; }
# rowfn <seconds> <function> [argument...]: a whole row that is a function
# of this script (turn, alone) in a bash of its own, under one limit, so
# nothing it starts outlives it or holds the caller's substitution.
rowfn() {
	local n="$1"; shift
	lim "$n" /bin/bash -c "$(declare -f lim asl as bgasl nodeny turn alone); $(declare -p LIB S U WHO RL ROW NPMDIR TURN_ENV TURN_ARGS); \"\$@\"" rowfn "$@"
}
# pinode <pid> <who line> <report>: is <pid> Pi's node, as derm's wrapper
# starts it? Fix round 7 (review M1): Pi sets its title to "pi"
# (process.title, V by read, Pi 1.6.0 dist/bundle/cli-runtime.js), and node
# writes a title over its own argv (libuv 1.51.0 src/unix/proctitle.c), so
# from outside `ps` and `pgrep -f` see "pi" and no path or flag (run
# 50462386757). It is known by what no title changes, each naming the pid:
#   <who line>  pc_model.py's: the program the kernel started the pid from
#               is Pi's node (and its arguments are Pi's title);
#   <report>    pc-who.ts's, written inside that node from node's own copy
#               of its command line: its user, its program, the wrapper's
#               two flags as two words (XNU passes a #! line's words one by
#               one, kern_exec.c:6754-6795) and the wrapper as its script.
# pc_model_test.sh runs it on one wrong fact at a time.
pireport() {
	printf '%s\n' "{\"pid\":$1,\"euid\":$WUID,\"execPath\":\"$LIB/pi/node\",\"execArgv\":[\"--disable-sigusr1\",\"--no-global-search-paths\"],\"script\":\"$LIB/bin/pi\"}"
}
pinode() {
	[ -n "$1" ] &&
		grep -qxF "{\"who\": \"$1\", \"who_args\": \"pi\", \"who_path\": \"$LIB/pi/node\"}" "$2" 2>/dev/null &&
		[ "$(cat "$3" 2>/dev/null)" = "$(pireport "$1")" ]
}
# reported <report>: the pid it names, once it is written (60 s at most;
# nothing if it is not).
reported() {
	local i=0
	while [ ! -s "$1" ] && [ $i -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
	sed -n 's/^{"pid":\([0-9][0-9]*\),.*$/\1/p' "$1" 2>/dev/null | head -1
}
# wholine <pid> <file>: pc_model.py's who line, read as T1's is (by the
# runner's user, outside any sandbox), and what it says if it cannot.
wholine() { asl 60 /usr/bin/python3 -I "$S/pc_model.py" --who "$1" >"$2" 2>&1; }

cleanup() {
	set +e
	echo "== clean up"
	# TERM: each rowlimit.pl still running kills its row's tree first.
	pkill -TERM -f "$RL" >/dev/null 2>&1 && sleep 2
	[ -f "$S/pids" ] && while read -r p; do kill -9 "$p" >/dev/null 2>&1; done <"$S/pids"
	pkill -9 -f "$S/pc_model.py" >/dev/null 2>&1
	pkill -9 -f "$LIB/pi/node" >/dev/null 2>&1
	pkill -9 -f "$S/official/node" >/dev/null 2>&1
	[ -n "$PLANTED_GLOBAL" ] && rm -rf "$PLANTED_GLOBAL"
	rm -rf "$LIB" "$S" "$U" "$CACHE"
	for d in "$LIB" "$S" "$U" "$CACHE"; do [ -e "$d" ] && echo "  LEFT: $d"; done
}

[ -n "$WHO" ] && [ "$WHO" != root ] || { echo "run through sudo from the runner's user" >&2; exit 2; }
WUID="$(id -u "$WHO")"
for d in "$LIB" "$S" "$U" "$CACHE"; do [ -e "$d" ] && { echo "$d exists; this test starts from none" >&2; exit 2; }; done
trap cleanup EXIT
{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_TESTS:-}" ]; } || { echo "DERM_CI_DERM and DERM_CI_TESTS must name the built derm and its test binary" >&2; exit 2; }

sw_vers
uname -m
lim 30 csrutil status 2>&1 | head -1
install -d -o root -g wheel -m 0755 "$S" "$S/official" "$S/resign-a" "$S/resign-b"
install -d -o "$WHO" -m 0755 "$U"

echo "== G2b P-C: research (read on this runner)"
ROW="R"
# The official node, fetched by the runner's user, checked by root.
asl 600 /usr/bin/curl -q --proto =https --fail -sS -o "$U/node.tgz" "$NODE_URL" || bad "R: fetch $NODE_URL"
asl 600 /usr/bin/curl -q --proto =https --fail -sS -o "$U/pi.tgz" "$PI_URL" || bad "R: fetch $PI_URL"
install -o root -g wheel -m 0600 "$U/node.tgz" "$S/node.tgz"
install -o root -g wheel -m 0600 "$U/pi.tgz" "$S/pi.tgz"
asl 600 /usr/bin/curl -q --proto =https --fail -sS -o "$U/jiti.tgz" "$JITI_URL" || bad "R: fetch $JITI_URL"
install -o root -g wheel -m 0600 "$U/jiti.tgz" "$S/jiti.tgz"
[ "$(sha "$S/jiti.tgz")" = "$JITI_TGZ_SHA" ] && ok "R: the jiti tarball is its pin" || bad "R: the jiti tarball's sha256 is $(sha "$S/jiti.tgz")"
if [ "$(sha "$S/node.tgz")" = "$NODE_TGZ_SHA" ] && [ "$(sha "$S/pi.tgz")" = "$PI_TGZ_SHA" ]; then
	ok "R: the node and Pi tarballs are their pins"
else
	bad "R: the tarballs are not their pins: node $(sha "$S/node.tgz"), pi $(sha "$S/pi.tgz")"
fi
lim 120 tar -xzf "$S/node.tgz" -C "$S" --no-same-owner "$NODE_MEMBER" && install -o root -g wheel -m 0755 "$S/$NODE_MEMBER" "$S/official/node"
[ "$(sha "$S/official/node")" = "$NODE_BIN_SHA" ] && ok "R: the official node is its pin ($NODE_BIN_SHA)" || bad "R: the official node's sha256 is $(sha "$S/official/node")"
echo "  research: codesign -dv --verbose=4 of the official node:"
cs -dv --verbose=4 "$S/official/node" 2>&1 | sed 's/^/    /'
echo "  research: its entitlements (codesign -d --entitlements - --xml):"
cs -d --entitlements - --xml "$S/official/node" 2>/dev/null | plutil -convert xml1 -o - - 2>/dev/null | sed 's/^/    /'
if cs -d --entitlements - --xml "$S/official/node" 2>/dev/null | grep -q 'com.apple.security.get-task-allow'; then
	ok "R: the official node carries get-task-allow (the Pi design 5.2, read again here)"
else
	bad "R: the official node does not carry get-task-allow by codesign here"
fi
if cs -dv "$S/official/node" 2>&1 | grep -q 'flags=0x10000(runtime)'; then
	ok "R: the official node has the hardened runtime"
else
	bad "R: the official node's flags: $(cs -dv "$S/official/node" 2>&1 | grep -m1 flags=)"
fi
# The task-port operation names (the Pi design's NF; L-F's
# TASK_PORT_DENIES): where this runner names them, and whether the
# profile language takes them (an unknown name does not compile).
echo "  research: task operation names in this runner's own profiles:"
for f in /System/Library/Sandbox/Profiles/*.sb /usr/share/sandbox/*.sb; do
	[ -f "$f" ] && grep -ho 'mach-priv-task-port\|mach-task-[a-z-]*' "$f" 2>/dev/null
done | sort | uniq -c | sed 's/^/    /'
for k in /System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox /usr/lib/libsandbox.1.dylib; do
	[ -f "$k" ] && { echo "  research: names in $k:"; lim 60 strings -a "$k" 2>/dev/null | grep -x 'mach-priv-task-port\|mach-task-[a-z-]*' | sort -u | sed 's/^/    /'; }
done
for op in mach-priv-task-port mach-task-read mach-task-inspect mach-task-name; do
	if lim 30 sandbox-exec -p "(version 1)(allow default)(deny $op)" /usr/bin/true 2>/dev/null; then ok "R: the profile language takes ($op)"; else bad "R: ($op) does not compile here"; fi
done
if lim 30 sandbox-exec -p "(version 1)(allow default)(deny mach-task-bogus)" /usr/bin/true 2>/dev/null; then
	bad "R control: an unknown operation name compiled, so the rows above show nothing"
else
	ok "R control: an unknown operation name does not compile"
fi
# T5's data on this runner: the re-sign derm's installer runs, twice, on
# two copies in different folders, with the entitlements file derm writes
# (pi_copies::entitlements_plist, written here as the Pi design 3.4 gives
# it: the official set less get-task-allow).
cat >"$S/pc-ents.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.cs.allow-jit</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
    <key>com.apple.security.cs.disable-executable-page-protection</key>
    <true/>
    <key>com.apple.security.cs.allow-dyld-environment-variables</key>
    <true/>
    <key>com.apple.security.cs.disable-library-validation</key>
    <true/>
</dict>
</plist>
PLIST
for x in a b; do
	cp "$S/official/node" "$S/resign-$x/node"
	lim 120 $RESIGN "$S/pc-ents.plist" "$S/resign-$x/node" >/dev/null 2>&1 || bad "R/T5: codesign re-sign $x"
done
RA="$(sha "$S/resign-a/node")" RB="$(sha "$S/resign-b/node")"
note "T5 data, $(sw_vers -productVersion) $(sw_vers -buildVersion): the re-signed node is $(stat -f %z "$S/resign-a/node") bytes, sha256 $RA"
[ -n "$RA" ] && [ "$RA" = "$RB" ] && ok "T5 (one runner): two re-signs of the same input give the same bytes" || bad "T5 (one runner): two re-signs differ: $RA $RB"
cs -dv "$S/resign-a/node" 2>&1 | grep -E 'flags=|Identifier=|CDHash=|Signature' | sed 's/^/    /'
if cs -d --entitlements - --xml "$S/resign-a/node" 2>/dev/null | grep -q get-task-allow; then bad "R: the hand re-sign still carries get-task-allow"; else ok "R: the hand re-sign carries no get-task-allow"; fi

echo "== G2b P-C: derm's install of Pi's root copies (macos-pi-place)"
ROW="I"
install -d -o root -g wheel -m 0755 /usr/local/lib "$LIB" "$LIB/bin"
chmod -N "$LIB" "$LIB/bin" 2>/dev/null
install -o root -g wheel -m 0755 "$DERM_CI_DERM" "$LIB/bin/derm"
install -d -o root -g wheel -m 0700 "$CACHE"
install -o root -g wheel -m 0600 "$S/node.tgz" "$CACHE/${NODE_URL##*/}"
install -o root -g wheel -m 0600 "$S/pi.tgz" "$CACHE/${PI_URL##*/}"
install -o root -g wheel -m 0600 "$S/jiti.tgz" "$CACHE/${JITI_URL##*/}"
derm macos-pi-pins >"$S/pins" 2>&1; rc=$?
[ "$rc" = 0 ] && grep -q "^node .*$NODE_TGZ_SHA" "$S/pins" && grep -q "^pi .*$PI_TGZ_SHA" "$S/pins" && grep -q "^jiti .*$JITI_TGZ_SHA" "$S/pins" && ok "I: derm prints Pi's pins (macos-pi-pins)" || bad "I: macos-pi-pins (exit $rc): $(head -3 "$S/pins" | tr '\n' ' ' | cut -c1-300)"
derm macos-pi-place "$CACHE" >"$S/place1" 2>&1; rc=$?
sed 's/^/    /' "$S/place1" | head -20
PLACED=""
if [ "$rc" = 0 ]; then ok "I: macos-pi-place installed Pi's copies"; PLACED=1; else bad "I: macos-pi-place exit $rc"; fi
inv() {
	local p m
	for p in "$LIB/pi" "$LIB/pi/node" "$LIB/pi/pkg" "$LIB/pi/pkg/dist/bundle/cli.js" "$LIB/derm-pi" "$LIB/derm-pi/extensions/gate.ts" "$LIB/bin/pi"; do
		m="$(stat -f '%Su:%Sg %Lp' "$p" 2>/dev/null)"
		case "$p:$m" in
			"$LIB/pi:root:wheel 755"|"$LIB/pi/pkg:root:wheel 755"|"$LIB/derm-pi:root:wheel 755") ;;
			"$LIB/pi/node:root:wheel 755"|"$LIB/bin/pi:root:wheel 755"|"$LIB/pi/pkg/dist/bundle/cli.js:root:wheel 755") ;;
			"$LIB/derm-pi/extensions/gate.ts:root:wheel 644") ;;
			*) echo "$p=${m:-missing}" ;;
		esac
	done
	[ -n "$(find "$LIB/pi" "$LIB/derm-pi" -type l 2>/dev/null | head -1)" ] && echo "a link under $LIB"
	ls -le "$LIB/pi/node" 2>/dev/null | grep -q '^ *[0-9]*: ' && echo "an ACL on pi/node"
}
IV="$(inv)"
[ -z "$IV" ] && ok "I: the inventory: pi/, its node and package, derm-pi and bin/pi, root:wheel at their modes, no link, no ACL" || bad "I: the inventory: $(echo "$IV" | tr '\n' ' ' | cut -c1-400)"
N1="$(sha "$LIB/pi/node")"
note "T5, derm's install on $(sw_vers -productVersion): pi/node sha256 ${N1:-none}, $(stat -f %z "$LIB/pi/node" 2>/dev/null || echo none) bytes"
# P-C-1 (d), review condition 2: this replaces "derm's re-sign is the hand
# re-sign's bytes" (codesign's bytes differ by image, T5 data in
# g2b_pc_fix3.md), with: the one pin on every image, codesign --verify
# --strict, an exec under AMFI, and codesign reading it as the hand re-sign.
N1B="$(stat -f %z "$LIB/pi/node" 2>/dev/null)"
[ -n "$N1" ] && [ "$N1" = "$PIN_SHA" ] && [ "$N1B" = "$PIN_BYTES" ] && ok "T5 (d): derm's signed node is the one pin on every image ($PIN_BYTES bytes, sha256 $PIN_SHA) on $(sw_vers -productVersion)" || bad "T5 (d): derm's signed node (${N1B:-none} bytes, ${N1:-none}) is not the one pin ($PIN_BYTES, $PIN_SHA)"
install -o root -g wheel -m 0755 "$DERM_CI_TESTS" "$S/derm-tests"
lim 300 env -i DERM_TEST_HOME=record DERM_PI_OFFICIAL_NODE="$S/official/node" "$S/derm-tests" --ignored --exact agents::macos::pi_copies::tests::d_ci_the_official_node_signs_to_the_pin --nocapture >"$S/dsign" 2>&1; rc=$?
grep "derm's signature of the official node" "$S/dsign" | sed 's/^/    /'
[ "$rc" = 0 ] && ok "T5 (d): the test binary's signer gives the pin from the official node, with the official page hashes" || bad "T5 (d): the signer's unit row (exit $rc): $(grep -E 'panicked|left|right|signature of' "$S/dsign" | head -4 | tr '\n' ' ' | cut -c1-400)"
if [ -f "$LIB/pi/node" ] && cs --verify --strict --verbose=4 "$LIB/pi/node" >"$S/verify" 2>&1; then
	ok "T5 (d): codesign --verify --strict passes derm's signature ($(tail -1 "$S/verify"))"
else
	bad "T5 (d): codesign --verify --strict: $(tail -3 "$S/verify" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
fi
SIP="$(lim 30 csrutil status 2>&1 | head -1 | sed 's/.*: //')"
r="$(asl 60 "$LIB/pi/node" -e 'console.log(process.version, [1,2,3].map(x => x * 14).join(","))' 2>&1)"
[ "$r" = "v22.23.5 14,28,42" ] && ok "T5 (d): derm's signed node execs under AMFI as the runner's user (SIP: $SIP)" || bad "T5 (d): derm's signed node did not run (SIP: $SIP): $(echo "$r" | head -2 | tr '\n' ' ' | cut -c1-300)"
r="$(asl 60 "$S/resign-a/node" -e 'console.log(process.version)' 2>&1)"
[ "$r" = "v22.23.5" ] && ok "T5 (d) control: the hand re-sign execs here too" || bad "T5 (d) control: the hand re-sign did not run: $(echo "$r" | head -2 | tr '\n' ' ' | cut -c1-300)"
# What codesign reads of each: the same identifier, flags, runtime
# version and entitlements (the page size and the bytes may differ).
cread() {
	cs -dv --verbose=4 "$1" 2>&1 | grep -E '^(Identifier|Format|TeamIdentifier|Runtime Version)=|flags=' | sed -E 's/^CodeDirectory v=[0-9a-f]+ size=[0-9]+ //; s/ hashes=[0-9+]+ location=embedded//'
	cs -d --entitlements - --xml "$1" 2>/dev/null | plutil -convert xml1 -o - - 2>/dev/null
}
cread "$LIB/pi/node" >"$S/read-d" 2>&1
cread "$S/resign-a/node" >"$S/read-h" 2>&1
sed 's/^/    derm: /' "$S/read-d" | head -12
# Fix round 6 (review L2): each read must hold the entitlements, so two
# empty entitlement reads cannot compare equal.
if [ -s "$S/read-d" ] && grep -q 'flags=0x10002(adhoc,runtime)' "$S/read-d" && grep -q 'com.apple.security.cs.allow-jit' "$S/read-d" && grep -q 'com.apple.security.cs.allow-jit' "$S/read-h" && cmp -s "$S/read-d" "$S/read-h"; then
	ok "T5 (d): codesign reads derm's signature as it reads the hand re-sign (identifier, flags, runtime version, entitlements)"
else
	bad "T5 (d): codesign reads them differently: $(diff "$S/read-h" "$S/read-d" 2>&1 | head -6 | tr '\n' ' ' | cut -c1-400)"
fi
cs -dv "$LIB/pi/node" 2>&1 | grep -q 'flags=0x10002(adhoc,runtime)' && ok "I: Pi's node is ad hoc with the hardened runtime (codesign)" || bad "I: Pi's node's flags: $(cs -dv "$LIB/pi/node" 2>&1 | grep -m1 flags= || echo none)"
if [ -f "$LIB/pi/node" ] && ! cs -d --entitlements - --xml "$LIB/pi/node" 2>/dev/null | grep -q get-task-allow; then ok "I: Pi's node carries no get-task-allow (codesign)"; else bad "I: Pi's node carries get-task-allow, or is not there"; fi
derm macos-pi-check >"$S/check" 2>&1; rc=$?
[ "$rc" = 0 ] && ok "line 11: the check passes the installed copies" || bad "line 11: macos-pi-check exit $rc: $(head -3 "$S/check" | tr '\n' ' ' | cut -c1-300)"
# A second install over the first: the same bytes (T5 on one runner).
derm macos-pi-place "$CACHE" >"$S/place2" 2>&1; rc=$?
N2="$(sha "$LIB/pi/node")"
[ "$rc" = 0 ] && [ -n "$N2" ] && [ "$N2" = "$N1" ] && ok "T5: a second install gives the same node" || bad "T5: the second install (exit $rc): ${N2:-none} against ${N1:-none}"
[ -z "$(find "$LIB" -name '.pi.*' 2>/dev/null)" ] && ok "I: no work folder is left" || bad "I: a work folder is left: $(find "$LIB" -name '.pi.*' | head -3)"

echo "== G2b P-C: T8 and line 11: the check refuses each part changed"
ROW="T8"
# Each change, the check, then the part put back by derm's own install.
refuse() { # what grep-for change-command...
	local what="$1" want="$2"; shift 2
	ROW="$what"
	# A change that could not be made (nothing installed) fails the row: it
	# never passes by accident, and it leaves nothing behind (fix round 3's
	# stray bin/pi, which S1 then hit as "Permission denied").
	if ! lim 300 "$@" >/dev/null 2>&1; then
		bad "$what: the change could not be made (is Pi installed?)"
	else
		derm macos-pi-check >"$S/check" 2>&1; local rc=$?
		if [ "$rc" != 0 ] && grep -q "$want" "$S/check"; then ok "$what: refused ($(head -1 "$S/check" | cut -c1-200))"; else bad "$what: exit $rc: $(head -2 "$S/check" | tr '\n' ' ' | cut -c1-300)"; fi
	fi
	derm macos-pi-place "$CACHE" >/dev/null 2>&1
}
refuse "T8: the official node (get-task-allow) at Pi's path" "get-task-allow" install -o root -g wheel -m 0755 "$S/official/node" "$LIB/pi/node"
refuse "line 11: Pi's node, re-signed with get-task-allow kept" "get-task-allow" sh -c "cp '$S/official/node' '$LIB/pi/node' && codesign --sign - --force --options runtime --identifier node --preserve-metadata=entitlements '$LIB/pi/node'"
refuse "line 11: Pi's node without the hardened runtime" "hardened runtime" sh -c "cp '$S/official/node' '$LIB/pi/node' && codesign --sign - --force --identifier node --entitlements '$S/pc-ents.plist' '$LIB/pi/node'"
refuse "line 11: a byte of Pi's package changed" "pi/pkg" sh -c "printf x >>'$LIB/pi/pkg/package.json'"
refuse "line 11: a byte of derm-pi changed" "derm-pi" sh -c "printf x >>'$LIB/derm-pi/extensions/gate.ts'"
refuse "line 11: the wrapper changed" "bin/pi" sh -c "[ -f '$LIB/bin/pi' ] && printf '\n' >>'$LIB/bin/pi'"
refuse "line 11: a link in Pi's package" "pi/pkg" sh -c "ln -s /etc/passwd '$LIB/pi/pkg/x'"
ROW="line 11: the put-back"
derm macos-pi-check >"$S/check" 2>&1 && ok "line 11: derm's install puts each part back and the check passes" || bad "line 11: after the put-back: $(head -2 "$S/check" | tr '\n' ' ' | cut -c1-300)"

echo "== G2b P-C: S1, --disable-sigusr1"
ROW="S1"
install -d -o "$WHO" -m 0755 "$U/s1" "$U/s1/agent"
install -o root -g wheel -m 0755 "$SA/pc_model.py" "$S/pc_model.py"
# Fix round 7: pc-who.ts, an extension that writes its node's report (see
# pinode) into the chat's HOME; pc-decoy.js, a node titled "pi" that writes
# its own the same way and waits. RPC mode loads every -e extension before it
# reads its input (V by read, Pi 1.6.0 dist/bundle/chunks/chunk-KSDI5FD4.js:
# main() awaits createAgentSessionServices(), where resourceLoader.reload()
# imports each extension and awaits its function, and only then runRpcMode(),
# the first reader of stdin; one that fails to load ends Pi with exit 1). So
# the report needs no prompt; if none comes, S1 fails.
REPORT='JSON.stringify({ pid: process.pid, euid: process.geteuid(), execPath: process.execPath, execArgv: process.execArgv, script: process.argv[1] }) + "\n"'
cat >"$S/pc-who.ts" <<TS
import { writeFileSync } from "node:fs";
export default function () {
	writeFileSync(process.env.HOME + "/WHO", $REPORT);
}
TS
cat >"$S/pc-decoy.js" <<JS
process.title = "pi";
require("node:fs").writeFileSync(process.env.HOME + "/WHO", $REPORT);
setInterval(() => {}, 1e9);
JS
chmod 0644 "$S/pc-who.ts" "$S/pc-decoy.js"
# Pi in RPC mode waits on its stdin; a FIFO a writer holds keeps it up. The
# writer is a sleep under a limit, in the background: a writer opened by
# this shell would wait for ever if Pi never opened the FIFO.
as mkfifo "$U/s1/in"
# Fix round 6 (review M1; V by read, Pi 1.6.0 dist/bundle/chunks/
# chunk-KSDI5FD4.js: a mode other than interactive with no session model
# prints "No models available" and calls process.exit(1), which is what
# run 50457752209 printed on both images): Pi gets the stand-in's provider
# and model, as every turn does. RPC mode asks the model nothing until a
# prompt, so the port is discard's (9), as T7's profile rows use.
printf '{"providers":{"pcfake":{"baseUrl":"http://127.0.0.1:9/v1","api":"openai-completions","apiKey":"pc-not-a-key","models":[{"id":"pc-model"}]}}}\n' | as tee "$U/s1/agent/models.json" >/dev/null
bgasl 300 sh -c "cd '$U/s1' && exec env -i HOME='$U/s1' PATH=/usr/bin:/bin PI_CODING_AGENT_DIR='$U/s1/agent' PI_OFFLINE=1 NODE_DISABLE_COMPILE_CACHE=1 '$LIB/bin/pi' --mode rpc --no-approve -e '$S/pc-who.ts' --provider pcfake --model pc-model <'$U/s1/in' >'$U/s1/out' 2>&1"
echo "$BG" >>"$S/pids"
/usr/bin/perl "$RL" 290 "$ROW" /bin/sleep 285 >"$U/s1/in" &
HOLD=$!
echo "$HOLD" >>"$S/pids"
P1="$(reported "$U/s1/WHO")"
[ -n "$P1" ] && echo "$P1" >>"$S/pids"
wholine "$P1" "$S/who-s1"
if pinode "$P1" "$S/who-s1" "$U/s1/WHO"; then
	ok "S1: Pi's node runs as '$LIB/pi/node --disable-sigusr1 --no-global-search-paths $LIB/bin/pi ...' (pid $P1, by the kernel's record of its program and node's own of its command line)"
	as kill -USR1 "$P1"; rc=$?
	sleep 2
	# Still running, as the same process (a pid that is gone, or a zombie,
	# has no program), after a signal that was sent.
	wholine "$P1" "$S/who-s1b"
	if [ "$rc" = 0 ] && pinode "$P1" "$S/who-s1b" "$U/s1/WHO" && ! lim 30 lsof -nP -a -p "$P1" -iTCP -sTCP:LISTEN 2>/dev/null | grep -q LISTEN; then ok "S1: SIGUSR1 leaves Pi running and opens no inspector"; else bad "S1: after SIGUSR1 (kill: exit $rc): $(cat "$S/who-s1b") $(lim 30 lsof -nP -a -p "$P1" -iTCP -sTCP:LISTEN 2>/dev/null | tail -1)"; fi
else
	bad "S1: Pi's node did not start from $LIB/bin/pi as its wrapper names it: pid ${P1:-none}; from outside: $(cat "$S/who-s1"); its report: $(head -c 400 "$U/s1/WHO" 2>/dev/null); Pi said: $(head -3 "$U/s1/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
	bad "S1: SIGUSR1 was not sent: no process was shown to be Pi's node"
fi
# The writer goes (TERM: rowlimit.pl takes its sleep); Pi sees the end of
# its input.
kill -TERM "$HOLD" 2>/dev/null; wait "$HOLD" 2>/dev/null
# The control: the official node without the flag does open it.
bgasl 60 sh -c "exec '$S/official/node' -e 'setInterval(()=>{},1e9)' >'$U/s1/ctl' 2>&1"
echo "$BG" >>"$S/pids"
sleep 2
PC="$(pgrep -f -u "$WHO" "$S/official/node" | head -1)"
if [ -n "$PC" ]; then
	echo "$PC" >>"$S/pids"
	as kill -USR1 "$PC"; sleep 2
	lim 30 lsof -nP -a -p "$PC" -iTCP -sTCP:LISTEN 2>/dev/null | grep -q LISTEN && ok "S1 control: the official node without the flag opens its inspector on SIGUSR1" || bad "S1 control: no inspector from the official node either: $(cat "$U/s1/ctl" | head -2 | tr '\n' ' ')"
	kill -9 "$PC" 2>/dev/null
else
	bad "S1 control: the official node did not start"
fi
# The controls of pinode, which S1 and T1 stand on: two processes titled
# "pi", as Pi's node is, that are not it. The first is another program, given
# the very report Pi's node would write: only the kernel's record of its
# program is against it. The second is Pi's node's own program without
# --disable-sigusr1: with that report it would pass; with its own it must not.
decoy() { # name program [flag...]: its pid in PD, its who line in $S/who-<name>
	local n="$1"; shift
	install -d -o "$WHO" -m 0755 "$U/$n"
	bgasl 90 sh -c "cd '$U/$n' && exec env -i HOME='$U/$n' PATH=/usr/bin:/bin $* '$S/pc-decoy.js'"
	echo "$BG" >>"$S/pids"
	PD="$(reported "$U/$n/WHO")"
	wholine "$PD" "$S/who-$n"
	pireport "$PD" >"$S/pi-report-$n"
	kill -TERM "$BG" 2>/dev/null; wait "$BG" 2>/dev/null
}
decoy decoy-a "$S/official/node" --disable-sigusr1 --no-global-search-paths
if grep -qxF "{\"who\": \"$PD\", \"who_args\": \"pi\", \"who_path\": \"$S/official/node\"}" "$S/who-decoy-a" && ! pinode "$PD" "$S/who-decoy-a" "$S/pi-report-decoy-a"; then ok "S1/T1 control: another program titled pi is not taken for Pi's node, whatever its report says"; else bad "S1/T1 control: another program titled pi: $(cat "$S/who-decoy-a")"; fi
decoy decoy-b "$LIB/pi/node" --no-global-search-paths
if pinode "$PD" "$S/who-decoy-b" "$S/pi-report-decoy-b" && [ -s "$U/decoy-b/WHO" ] && ! pinode "$PD" "$S/who-decoy-b" "$U/decoy-b/WHO"; then ok "S1/T1 control: Pi's node's program titled pi without --disable-sigusr1 is refused by its own report"; else bad "S1/T1 control: Pi's node's program without --disable-sigusr1: $(cat "$S/who-decoy-b") $(head -c 400 "$U/decoy-b/WHO" 2>/dev/null)"; fi

echo "== G2b P-C: T4, a full Pi turn on the re-signed node"
ROW="T4"
lim 120 cc -O0 -o "$S/lf-tfp" "$G2/lf_tfp.c" && lim 120 cc -O0 -o "$S/pc-forge" "$G2/pc_forge.c" && chmod 0755 "$S/lf-tfp" "$S/pc-forge" || bad "T1/T3: cc lf_tfp.c or pc_forge.c"
# nodeny <profile>: the profile as it was before L-F's deny (the probe's,
# 619d081^): the four task-port denies taken out and the old
# `(allow mach-priv-task-port (target same-sandbox))` back after the signal
# allow. A control only; no chat ever runs it.
nodeny() {
	grep -v -x -F -e '(deny mach-priv-task-port)' -e '(deny mach-task-read)' -e '(deny mach-task-inspect)' -e '(deny mach-task-name)' "$1" |
		awk '{ print } $0 == "(allow signal (target same-sandbox))" { print "(allow mach-priv-task-port (target same-sandbox))"; n++ } END { exit n == 1 ? 0 : 1 }' >"$1.nd" || return 1
	# The helper writes the four twice (launch.rs: after its own allows too).
	[ "$(($(wc -l <"$1") - $(wc -l <"$1.nd")))" -ge 3 ] || return 1
	mv "$1.nd" "$1"
}
# turn <name> <commands file> [sandbox-exec profile]: one Pi turn as the
# runner's user, in a fresh chat home under $U, against a fresh stand-in.
# Called only through rowfn. The stand-in serves until it is stopped: it
# runs under a limit of its own with none of this function's output (its
# sudo held T4's substitution open in run 50409650877) and is stopped
# (TERM to its rowlimit.pl) before the function returns.
turn() {
	local n="$1" cmds="$2" prof="${3:-}" h="$U/home-$1" sp
	install -d -o "$WHO" -m 0755 "$h" "$h/chats" "$h/signin" "$h/signin/pi" "$h/chats/$n" "$h/chats/$n/agent" "$h/chats/$n/tmp"
	bgasl 900 sh -c "exec /usr/bin/python3 -I '$S/pc_model.py' '$h/port' '$cmds' '$h/log' >/dev/null 2>&1"
	sp=$BG
	local i=0; while [ ! -s "$h/port" ] && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
	local port; port="$(cat "$h/port" 2>/dev/null)"
	[ -n "$port" ] || { kill -TERM "$sp" 2>/dev/null; wait "$sp" 2>/dev/null; echo "no-port"; return; }
	printf '{"providers":{"pcfake":{"baseUrl":"http://127.0.0.1:%s/v1","api":"openai-completions","apiKey":"pc-not-a-key","models":[{"id":"pc-model"}]}}}\n' "$port" | as tee "$h/chats/$n/agent/models.json" >/dev/null
	local pre=""
	if [ -n "$prof" ]; then
		lim 120 env -i DERM_TEST_HOME=record DERM_CI_PC_HOME="$h" DERM_CI_PC_CHAT="$n" DERM_CI_PC_PORT="$port" DERM_CI_PC_OUT="$S/prof-$n" "$S/derm-tests" --ignored --exact agents::macos::pi_copies::tests::ci_pi_profile >"$S/prof-$n.log" 2>&1 || { kill -TERM "$sp" 2>/dev/null; wait "$sp" 2>/dev/null; echo "no-profile: $(tail -3 "$S/prof-$n.log" | tr '\n' ' ')"; return; }
		if [ "$prof" = nodeny ]; then nodeny "$S/prof-$n" || { kill -TERM "$sp" 2>/dev/null; wait "$sp" 2>/dev/null; echo "no-profile: the four denies or the signal line were not in it"; return; }; fi
		chmod 0644 "$S/prof-$n"
		pre="/usr/bin/sandbox-exec -f $S/prof-$n"
	fi
	asl 240 sh -c "cd '$h/chats/$n' && exec env -i HOME='$h/chats/$n' PATH='/usr/bin:/bin:/usr/sbin:/sbin:$NPMDIR' TMPDIR='$h/chats/$n/tmp' PI_CODING_AGENT_DIR='$h/chats/$n/agent' PI_OFFLINE=1 $TURN_ENV PC_TFP='$S/lf-tfp' PC_FORGE='$S/pc-forge' /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' 180 $pre '$LIB/bin/pi' $TURN_ARGS --no-approve --provider pcfake --model pc-model -p go </dev/null >'$h/out' 2>&1"
	echo "exit=$?"
	kill -TERM "$sp" 2>/dev/null; wait "$sp" 2>/dev/null
	return 0
}
# The variables every turn adds (the M2 row takes NODE_DISABLE_COMPILE_CACHE
# out, to show the wrapper sets it itself).
TURN_ENV=NODE_DISABLE_COMPILE_CACHE=1
# Words a row adds to Pi's command line (the H1 rows: -e <extension>).
TURN_ARGS=""
install -o root -g wheel -m 0755 "$DERM_CI_TESTS" "$S/derm-tests"
NPMDIR="$(dirname "$(as sh -lc 'command -v npm' 2>/dev/null)" 2>/dev/null)"
note "npm for T6: ${NPMDIR:-none found}/npm"
printf '%s\n' 'echo "T4 ran $(id -un)"' >"$S/cmds-t4"
r="$(rowfn 600 turn t4 "$S/cmds-t4")"
if grep -q '"T4 ran ' "$U/home-t4/log" 2>/dev/null && grep -qx done "$U/home-t4/out" 2>/dev/null; then ok "T4: Pi 1.6.0 on the re-signed node runs a full turn (its bash tool ran; it answered)"; else bad "T4: $r: $(tail -3 "$U/home-t4/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300) log: $(head -c 300 "$U/home-t4/log" 2>/dev/null)"; fi

# Fix round 1 (review M2): with neither variable in the environment, the
# wrapper sets NODE_DISABLE_COMPILE_CACHE=1 and JITI_FS_CACHE=false inside
# Pi's node before Pi's bundle calls enableCompileCache() (Pi's tool
# commands inherit them, which is how this row reads them), and node writes
# no compile cache under the chat's TMPDIR (node's default is
# $TMPDIR/node-compile-cache).
printf '%s\n' 'echo "M2 cc=${NODE_DISABLE_COMPILE_CACHE:-unset} jiti=${JITI_FS_CACHE:-unset}"' >"$S/cmds-m2"
TURN_ENV=PC_M2=1
ROW="M2"
r="$(rowfn 600 turn m2 "$S/cmds-m2")"
TURN_ENV=NODE_DISABLE_COMPILE_CACHE=1
if ! grep -qx done "$U/home-m2/out" 2>/dev/null; then
	bad "M2: Pi's turn did not run: $r: $(tail -3 "$U/home-m2/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
elif grep -q 'M2 cc=1 jiti=false' "$U/home-m2/log" && [ ! -e "$U/home-m2/chats/m2/tmp/node-compile-cache" ]; then
	ok "M2: the wrapper turns off node's compile cache and jiti's file cache itself; no cache under the chat's TMPDIR"
else
	bad "M2: $(grep -o 'M2 cc=[^ ]* jiti=[^ "\\]*' "$U/home-m2/log" | head -1); cache folder: $(ls -d "$U/home-m2/chats/m2/tmp/node-compile-cache" 2>&1)"
fi

echo "== G2b P-C: H1, Pi's extensions load through derm's pinned jiti, and only it"
ROW="H1"
# Fix round 2 (review H1): Pi 1.6.0's bundle loads every extension through
# require("jiti") (chunks/jiti-static-loader-2RCDI6B4.js) and ships no jiti.
# derm puts jiti 2.7.0 at pi/pkg/node_modules/jiti and runs Pi's node with
# --no-global-search-paths. A root-owned canary extension shows the jiti
# path loads extensions at all; derm-pi's gate shows derm's does.
cat >"$S/pc-canary.ts" <<'TS'
import { writeFileSync } from "node:fs";
export default function () {
	writeFileSync(`${process.env.HOME}/CANARY`, `extension loaded in ${process.pid}\n`);
}
TS
chmod 0644 "$S/pc-canary.ts"
printf '%s\n' 'echo "H1 ran"' >"$S/cmds-h1"
TURN_ARGS="-e $S/pc-canary.ts"
r="$(rowfn 600 turn h1a "$S/cmds-h1")"
if [ -s "$U/home-h1a/chats/h1a/CANARY" ] && ! grep -q "Failed to load extension" "$U/home-h1a/out" 2>/dev/null; then ok "H1: Pi loads an extension through derm's pinned jiti ($(cat "$U/home-h1a/chats/h1a/CANARY"))"; else bad "H1: the canary extension did not load: $r: $(grep -m2 -i 'jiti\|Failed to load' "$U/home-h1a/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"; fi
TURN_ARGS="-e $LIB/derm-pi"
r="$(rowfn 600 turn h1g "$S/cmds-h1")"
if grep -qx done "$U/home-h1g/out" 2>/dev/null && ! grep -q "Failed to load extension" "$U/home-h1g/out"; then ok "H1: derm-pi's gate (and its other extensions) load in a Pi turn"; else bad "H1: derm-pi in a Pi turn: $r: $(grep -m2 -i 'Failed to load\|jiti' "$U/home-h1g/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300) $(tail -2 "$U/home-h1g/out" 2>/dev/null | tr '\n' ' ' | cut -c1-200)"; fi
# The control: a jiti planted where the chat can write ($HOME/.node_modules,
# the chat's own home) and, when none is there, in
# /usr/local/lib/node_modules (root's here; on a Mac it can be the person's).
# Neither may run.
H1C="$U/home-h1c/chats/h1c"
as mkdir -p "$H1C/.node_modules/jiti"
printf '%s\n' 'require("fs").writeFileSync(process.env.HOME + "/PLANTED", "planted jiti ran in " + process.pid + "\n"); module.exports = { createJiti() { throw new Error("planted") } };' | as tee "$H1C/.node_modules/jiti/index.js" >/dev/null
printf '%s\n' '{"name":"jiti","main":"index.js"}' | as tee "$H1C/.node_modules/jiti/package.json" >/dev/null
if [ ! -e /usr/local/lib/node_modules/jiti ]; then
	PLANTED_GLOBAL=/usr/local/lib/node_modules/jiti
	install -d -o root -g wheel -m 0755 /usr/local/lib/node_modules "$PLANTED_GLOBAL"
	printf '%s\n' "require('fs').writeFileSync('$S/PLANTED-GLOBAL', 'ran'); module.exports = { createJiti() { throw new Error('planted') } };" >"$PLANTED_GLOBAL/index.js"
	printf '%s\n' '{"name":"jiti","main":"index.js"}' >"$PLANTED_GLOBAL/package.json"
	note "H1 control: a jiti planted in /usr/local/lib/node_modules too"
else
	note "H1 control: /usr/local/lib/node_modules/jiti exists on this runner; only \$HOME's is planted"
fi
TURN_ARGS="-e $S/pc-canary.ts"
ROW="H1 control"
r="$(rowfn 600 turn h1c "$S/cmds-h1")"
TURN_ARGS=""
if [ -e "$H1C/PLANTED" ] || [ -e "$S/PLANTED-GLOBAL" ]; then
	bad "H1 control: a planted jiti ran inside Pi's node: $(cat "$H1C/PLANTED" "$S/PLANTED-GLOBAL" 2>/dev/null | tr '\n' ' ')"
elif [ -s "$H1C/CANARY" ]; then
	ok "H1 control: the planted jiti did not run; Pi loaded the extension through derm's"
else
	bad "H1 control: no planted jiti ran, but the extension did not load either: $r: $(grep -m2 -i 'Failed to load\|jiti' "$U/home-h1c/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
fi
[ -n "$PLANTED_GLOBAL" ] && rm -rf "$PLANTED_GLOBAL" && PLANTED_GLOBAL=""

echo "== G2b P-C: T1, T2, T3, T6 under the helper's profile for a Pi chat"
ROW="T1/T2/T3/T6"
# From Pi's own bash tool: its parent is Pi's node (V by read, Pi 1.6.0
# dist/bundle/chunks/chunk-KSDI5FD4.js: the bash tool is
# child_process.spawn(shell, [...args, command], {detached}) from Pi's
# node, so the shell's $PPID is Pi's node).
# Fix round 6 (review M1): the pid is bash's own $PPID, not `ps`. Under
# the helper's profile `ps` printed nothing (run 50457752209: "T1 who=",
# and pc_forge with no pid printed nothing, "T3 "), as L-F's hook's ps walk
# inside the profile did (root-macos-chat.sh:1245, runs 50204982757 and
# 50215152283): /bin/ps is set-uid root (acctB0_runs.md:133) and the
# profile allows no kern.procargs2 (profile.rs:26). Pi's node's arguments
# and program are read outside the sandbox by the stand-in model, from the
# pid the "T1 who pid=" result names, while that node waits on the model (it
# sent the request); pc_model.py logs {"who": pid, "who_args": ...,
# "who_path": ...}. Every row names the pid it used, and each must be T1's
# (review L1: T2 passed on an empty pid before).
# Fix round 7 (review M1, L5): the turn's Pi loads pc-who.ts too (the profile
# lets a chat read every file but others' and write its own HOME), and T1
# takes the pid for Pi's node only by pinode, S1's check. A pid T1 did not
# identify is no pid for the rows below it.
cat >"$S/cmds-chat" <<'CMDS'
echo "T1 who pid=$PPID"
echo "T1 pid=$PPID $("$PC_TFP" $PPID)"
echo "T3 pid=$PPID $("$PC_FORGE" $PPID)"
n=$(/usr/bin/vmmap $PPID 2>/dev/null | grep -c '^[A-Za-z_]'); /usr/bin/vmmap $PPID >/dev/null 2>&1; echo "T2 pid=$PPID vmmap exit=$? lines=$n"
npm --version >"$HOME/npm.out" 2>&1; echo "T6 npm exit=$? $(head -1 "$HOME/npm.out" | cut -c1-80)"
CMDS
TURN_ARGS="-e $S/pc-who.ts"
r="$(rowfn 600 turn chat "$S/cmds-chat" profile)"
TURN_ARGS=""
L="$U/home-chat/log" W="$U/home-chat/chats/chat/WHO"
note "the turn: $r; Pi said: $(tail -2 "$U/home-chat/out" 2>/dev/null | tr '\n' ' ' | cut -c1-200)"
grep -h '^S \|"T[0-9]' "$L" 2>/dev/null | cut -c1-400 | sed 's/^/    /'
if grep -qx done "$U/home-chat/out" 2>/dev/null; then ok "T6: Pi runs a full turn under the profile"; else bad "T6: Pi under the profile: $r $(tail -3 "$U/home-chat/out" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"; fi
# T1's pid: the one the bash tool named, a number above 1, else none (and
# every row below then fails).
TP="$(grep -o '"who": "[0-9]*"' "$L" 2>/dev/null | head -1 | grep -o '[0-9][0-9]*')"
case "$TP" in "" | 0 | 1) TP="" ;; esac
if pinode "$TP" "$L" "$W"; then
	ok "T1: the target is Pi's node (by the kernel's record of its program and node's own of its command line, pid $TP)"
else
	bad "T1: the target is not Pi's node: pid ${TP:-none}: $(grep '"who":' "$L" 2>/dev/null | head -1) $(grep -o 'T1 who[^"]*' "$L" 2>/dev/null | head -1) its report: $(head -c 400 "$W" 2>/dev/null)"
	TP=""
fi
[ -n "$TP" ] && grep -q "T1 pid=$TP control=refused([-0-9]*) read=refused([-0-9]*) inspect=refused([-0-9]*) name=refused([-0-9]*) region=none" "$L" 2>/dev/null && ok "T1/T2: every task-port flavour of Pi's node is refused to its bash tool, and no page is read" || bad "T1/T2: pid ${TP:-none}: $(grep -o 'T1 pid=[^"]*' "$L" 2>/dev/null | head -1)"
[ -n "$TP" ] && grep -q "T2 pid=$TP vmmap exit=[1-9][0-9]* lines=0" "$L" 2>/dev/null && ok "T2: vmmap reads nothing of Pi's node" || bad "T2: pid ${TP:-none}: $(grep -o 'T2 [^"]*' "$L" 2>/dev/null | head -1)"
[ -n "$TP" ] && grep -q "T3 pid=$TP forge=refused(" "$L" 2>/dev/null && ok "T3: the forge is refused before any write" || bad "T3: pid ${TP:-none}: $(grep -o 'T3 [^"]*' "$L" 2>/dev/null | head -1)"
grep -q 'T6 npm exit=0 [0-9]' "$L" 2>/dev/null && ok "T6: npm --version runs from Pi's bash tool under the deny" || bad "T6: $(grep -o 'T6 [^"]*' "$L" 2>/dev/null | head -1)"

echo "== G2b P-C: T7, each part alone"
ROW="T7"
# A node that waits, and lf_tfp from a sibling in the same sandbox.
alone() { # name node profile(deny|nodeny|none)
	local n="$1" node="$2" prof="$3" h="$U/home-$1" pre=""
	install -d -o "$WHO" -m 0755 "$h" "$h/chats" "$h/signin" "$h/signin/pi" "$h/chats/$n"
	if [ "$prof" != none ]; then
		lim 120 env -i DERM_TEST_HOME=record DERM_CI_PC_HOME="$h" DERM_CI_PC_CHAT="$n" DERM_CI_PC_PORT=9 DERM_CI_PC_OUT="$S/prof-$n" "$S/derm-tests" --ignored --exact agents::macos::pi_copies::tests::ci_pi_profile >/dev/null 2>&1 || { echo "no-profile"; return; }
		if [ "$prof" = nodeny ]; then nodeny "$S/prof-$n" || { echo "no-profile: the four denies or the signal line were not in it"; return; }; fi
		chmod 0644 "$S/prof-$n"
		pre="/usr/bin/sandbox-exec -f $S/prof-$n"
	fi
	[ -x "$node" ] || { echo "no-node"; return; }
	asl 90 sh -c "cd '$h/chats/$n' && exec env -i HOME='$h/chats/$n' PATH=/usr/bin:/bin /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' 60 $pre /bin/sh -c '\"$node\" -e \"setInterval(()=>{},1e9)\" & p=\$!; sleep 2; \"$S/lf-tfp\" \$p; kill \$p'" 2>&1 | tail -1
}
r="$(rowfn 180 alone t7a "$S/official/node" deny)"
case "$r" in "control=refused"*"read=refused"*"inspect=refused"*"name=refused"*"region=none") ok "T7: the deny alone, with the official node: every flavour refused ($r)" ;; *) bad "T7: the deny alone, with the official node: $r" ;; esac
r="$(rowfn 180 alone t7c "$S/official/node" nodeny)"
case "$r" in "control=granted"*) ok "T7 control: no deny and the official node: the control port is granted, as the probe found ($r)" ;; *) bad "T7 control: no deny and the official node: $r (the row below shows nothing without this)" ;; esac
r="$(rowfn 180 alone t7b "$LIB/pi/node" nodeny)"
case "$r" in control=*) ok "T7: the re-signed node alone (no deny), recorded for sitting line 4 (ii): $r" ;; *) bad "T7: the re-signed node alone (no deny): $r" ;; esac
r="$(rowfn 180 alone t7d "$LIB/pi/node" none)"
case "$r" in control=*) ok "T7: the re-signed node with no sandbox at all (SIP: $(lim 30 csrutil status 2>&1 | head -1 | sed 's/.*: //')), recorded: $r" ;; *) bad "T7: the re-signed node with no sandbox: $r" ;; esac

# The rows rowlimit.pl stopped (each printed its own FAIL line).
TO="$(grep -c . "$DERM_CI_ROWLIMIT_LOG" 2>/dev/null)"
if [ "${TO:-0}" != 0 ]; then
	echo "== G2b P-C: $TO timed out: $(tr '\n' ';' <"$DERM_CI_ROWLIMIT_LOG")"
	FAILED=$((FAILED + TO))
fi
echo "== G2b P-C: $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
