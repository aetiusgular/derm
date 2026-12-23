#!/bin/bash
# CI's root-macos job (plans/autonomous_build_plan.md 3.5): the macOS facts
# the B lanes build on, checked as root on a throwaway macos-26 runner, so the
# Mac milestone keeps only what a screen shows. Each check is a fact B0 found
# by run on Tony's Mac (plans/parallel/acctB0.md, step named per check); here
# it is checked again on the runner's macOS, every push.
#
#   sudo DERM_ROOT_MACOS_TEST=1 scripts/auto/ci/root-macos.sh
#
# It makes a group and two accounts, a sudoers file, a pf anchor and a cron
# deny line, and removes every one of them at the end (a trap). Never run it
# on a person's Mac. Written for /bin/bash 3.2. Exit 0 when every check passed.
# The blocks between "# g2b-mac: begin" and "end" marks, and nothing else of it,
# also run in g2b-mac.sh, on the Mac too (g2b/cut.sh).
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] || { echo "macOS only" >&2; exit 2; }
# derm's test-home guard (S-8): a debug derm in a Cargo build folder, or one
# such a program started, stops unless DERM_TEST_HOME says which home is
# meant. These checks mean the runner's real home: DERM_TEST_HOME=record. The
# root helper gets no variable through sudo (its rule has no SETENV), so the
# builds run from copies outside the build folder, which the guard leaves be.
export DERM_TEST_HOME=record

G=derm-ci GID=4911 A=derm-cia AU=611 B=derm-cib BU=612
S=/private/tmp/derm-ci          # root's: what root runs or trusts
T=/private/tmp/derm-ci-t        # files the accounts may read
SUDOERS=/private/etc/sudoers.d/ci-derm
ANCHOR=com.apple/derm-ci
CRONDENY=/usr/lib/cron/cron.deny ATDENY=/usr/lib/cron/at.deny
SSHDROP=/private/etc/ssh/sshd_config.d/100-derm.conf # contract C9's file
PASSED=0 FAILED=0 TOKEN=""
# derm's root helper and run-as (p3c's three root-macos blocks): a fourth
# account in the real group name and C3's home shape, derm's root copy, the
# registry and C5's sudoers rule for the person who ran sudo.
DG=derm-agents DGID=4912 C=derm-cic CU=613 CSLUG=cic
CH=/private/var/lib/derm/agents/$CSLUG
LIB=/usr/local/lib/derm REGDIR=/private/etc/derm
HSUDOERS=/private/etc/sudoers.d/ci-derm-helper
# M1-1: the account derm's own installer makes and its undo removes.
ISLUG=cim I=derm-cim
# G2a line 4: CI's checked-in stand-in harnesses (S5) and the root-only
# folder of the pinned tarballs the workflow fetched once (C1); without it
# each install fetches them itself.
SA="$(cd "$(dirname "$0")" && pwd)/standin"
HC="${DERM_CI_HARNESS_CACHE:-}"
HCARGS=()
[ -n "$HC" ] && HCARGS=(--harness-cache "$HC")
IPLIST=/Library/LaunchDaemons/io.github.aetiusgular.derm.agents-pf.plist
# G2a line 6 fix 3 (takeback_block): the account, and what it plants.
TB_SLUG=cit TB_RULE=/private/etc/sudoers.d/derm-zzci TB_TAB=/usr/lib/cron/tabs/derm-cit

for x in "$A" "$B" "$C" "$I" "${I}b"; do id "$x" >/dev/null 2>&1 && { echo "$x exists; this test starts from none" >&2; exit 2; }; done
for g in "$G" "$DG"; do dscl . -read "/Groups/$g" >/dev/null 2>&1 && { echo "$g exists" >&2; exit 2; }; done
for d in "$LIB" "$REGDIR" /private/var/lib/derm; do [ -e "$d" ] && { echo "$d exists; this test starts from none" >&2; exit 2; }; done
for f in "$TB_RULE" "$TB_TAB"; do { [ -e "$f" ] || [ -L "$f" ]; } && { echo "$f exists; this test plants it and removes it" >&2; exit 2; }; done

ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
as() { local u="$1"; shift; sudo -n -H -u "$u" "$@"; }

cleanup() {
	set +e
	echo "== clean up"
	# undo_block's locks and lines, if a stop left them.
	[ -e "$S/at.deny.away" ] && mv -f "$S/at.deny.away" "$ATDENY"
	chflags nouchg "$CRONDENY" "$ATDENY" >/dev/null 2>&1
	[ -e "$SSHDROP" ] && chflags noschg "$SSHDROP" >/dev/null 2>&1
	if grep -qx "$I" "$ATDENY" 2>/dev/null; then grep -vx "$I" "$ATDENY" >"$S/at.deny.clean"; cat "$S/at.deny.clean" >"$ATDENY"; fi
	[ -n "$TOKEN" ] && pfctl -X "$TOKEN" >/dev/null 2>&1
	pfctl -a "$ANCHOR" -F all >/dev/null 2>&1
	rm -f "$SUDOERS" "$HSUDOERS"
	id "$C" >/dev/null 2>&1 && sysadminctl -deleteUser "$C" >/dev/null 2>&1
	# M1-1: only what a failed installer block left.
	[ -f "$S/policy.before" ] && pwpolicy -setaccountpolicies "$S/policy.before" >/dev/null 2>&1
	if [ -f "$S/policy.before" ]; then
		pwpolicy -getaccountpolicies 2>/dev/null | sed '1d' | cmp -s - "$S/policy.before" || echo "  LEFT: the test's password policy"
	fi
	chflags nouchg /private/var/db/derm/pf.token >/dev/null 2>&1
	for x in "$I" "${I}b"; do id "$x" >/dev/null 2>&1 && sysadminctl -deleteUser "$x" >/dev/null 2>&1; done
	if [ -e "$IPLIST" ]; then
		launchctl bootout system/io.github.aetiusgular.derm.agents-pf >/dev/null 2>&1
		pfctl -a com.apple/derm-agents -F all >/dev/null 2>&1
		rm -f "$IPLIST"
	fi
	rm -rf /private/var/db/derm
	rm -f "/private/etc/sudoers.d/derm-${SUDO_USER:-none}" /private/etc/ssh/sshd_config.d/100-derm.conf
	# Fix 3's plants (takeback_block), if a stop left one.
	rm -f "$TB_RULE" "$TB_TAB"
	dseditgroup -o delete "$DG" >/dev/null 2>&1
	# p5e: a uchg/uappnd entry a failed check left would stop rm -rf.
	[ -e /private/var/lib/derm ] && chflags -R -P nouchg,nouappnd /private/var/lib/derm >/dev/null 2>&1
	rm -rf "$LIB" "$REGDIR" /private/var/lib/derm
	id "$C" >/dev/null 2>&1 && echo "  LEFT: $C"
	for d in "$LIB" "$REGDIR" /private/var/lib/derm "$HSUDOERS"; do [ -e "$d" ] && echo "  LEFT: $d"; done
	[ -f "$S/cron.deny.before" ] && cp "$S/cron.deny.before" "$CRONDENY"
	[ -f "$S/cron.deny.absent" ] && rm -f "$CRONDENY"
	crontab -r -u "$A" >/dev/null 2>&1
	for x in "$A" "$B"; do id "$x" >/dev/null 2>&1 && sysadminctl -deleteUser "$x" >/dev/null 2>&1; done
	dseditgroup -o delete "$G" >/dev/null 2>&1
	rm -rf "$S" "$T"
	for x in "$A" "$B"; do id "$x" >/dev/null 2>&1 && echo "  LEFT: $x"; done
	[ -e "$SUDOERS" ] && echo "  LEFT: $SUDOERS"
}
trap cleanup EXIT

sw_vers
install -d -o root -g wheel -m 0755 "$S"
install -d -m 0755 "$T"
# G2a line 4 (review C5): the folders the ACL rule walks, before anything
# relies on it. An allow entry here goes back to the research note.
echo "== the folders the harness check walks, with their ACLs and flags"
ls -ldeO / /usr /usr/local /usr/local/lib /private /private/etc /private/var /private/var/root 2>&1 | sed 's/^/    /'
if ls -lde / /usr /usr/local /usr/local/lib /private /private/etc /private/var /private/var/root 2>/dev/null | awk '/^ [0-9]+: /{f=($3=="inherited")?$4:$3; if (f!="deny") x=1} END{exit !x}'; then
	note "AN ACL ENTRY THAT IS NOT A DENY is on a folder above: back to the note (review C5)"
fi

echo "== accounts (acctB0 phase 2, steps 2, 7)"
dseditgroup -o create -i "$GID" "$G" || { bad "group $G"; exit 1; }
for pair in "$A:$AU" "$B:$BU"; do
	u="${pair%%:*}" uid="${pair##*:}"
	sysadminctl -addUser "$u" -UID "$uid" -password "$(openssl rand -hex 16)" -home "/Users/$u" -shell /bin/bash >/dev/null 2>&1
	id "$u" >/dev/null 2>&1 && ok "sysadminctl -addUser $u, no -adminUser" || { bad "sysadminctl -addUser $u"; exit 1; }
	createhomedir -c -u "$u" >/dev/null 2>&1
	dseditgroup -o edit -a "$u" -t user "$G"
done
note "home mode as made: $(stat -f '%Lp %Su:%Sg' "/Users/$A")"
chmod 0750 "/Users/$B"
as "$A" ls "/Users/$B" >/dev/null 2>&1 && note "at 0750 $A lists $B's home (step 7 saw the same)" || note "at 0750 $A cannot list $B's home"
chmod 0700 "/Users/$A" "/Users/$B"
as "$A" ls "/Users/$B" >/dev/null 2>&1 && bad "at 0700 $A lists $B's home" || ok "at 0700 $A cannot list $B's home"

echo "== sudoers: a root rule without SETENV (step 14)"
# No `case` inside $(...): macOS's /bin/sh (bash 3.2) cannot parse it (CI run
# 47189069805).
cat >"$S/envcheck.sh" <<'EOF'
#!/bin/sh
evil=
case ":$PATH:" in *:/private/tmp/derm-ci-evil:*) evil=set ;; esac
echo "euid=$(id -u) bash_env=${BASH_ENV:+set} pythonpath=${PYTHONPATH:+set} evil_path=$evil"
EOF
chown root:wheel "$S/envcheck.sh" && chmod 0755 "$S/envcheck.sh"
echo "$B ALL=(root) NOPASSWD: $S/envcheck.sh" >"$S/sudoers"
visudo -cf "$S/sudoers" >/dev/null && ok "visudo accepts the NOPASSWD rule" || bad "visudo refused the rule"
install -o root -g wheel -m 0440 "$S/sudoers" "$SUDOERS"
out="$(as "$B" env PATH="/private/tmp/derm-ci-evil:/usr/bin:/bin" BASH_ENV=/x PYTHONPATH=/y /usr/bin/sudo -n "$S/envcheck.sh" 2>&1)"
# macOS's sudoers sets no secure_path, so env_reset keeps the caller's PATH
# even without SETENV (macOS 26.7.2, CI run 47193444187): a root helper must
# set its own PATH and call programs by absolute path, as B0 says.
case "$out" in
"euid=0 bash_env= pythonpath= evil_path="*) ok "without SETENV: root runs it; no BASH_ENV or PYTHONPATH of the caller" ;;
*) bad "without SETENV: $out" ;;
esac
case "$out" in
*evil_path=set*) note "without SETENV the caller's PATH still reaches root (no secure_path on macOS)" ;;
*) note "without SETENV the caller's PATH does not reach root" ;;
esac
out="$(as "$B" env BASH_ENV=/x /usr/bin/sudo -n -E "$S/envcheck.sh" 2>&1)"
case "$out" in
*"bash_env=set"*) bad "without SETENV, sudo -E passed BASH_ENV" ;;
*) ok "without SETENV, sudo -E passes nothing (${out%%$'\n'*})" ;;
esac
echo "$B ALL=(root) NOPASSWD:SETENV: $S/envcheck.sh" >"$S/sudoers"
install -o root -g wheel -m 0440 "$S/sudoers" "$SUDOERS"
out="$(as "$B" env BASH_ENV=/x PYTHONPATH=/y /usr/bin/sudo -n -E "$S/envcheck.sh" 2>&1)"
note "with SETENV and -E: $out (step 14 saw BASH_ENV and PYTHONPATH pass)"
rm -f "$SUDOERS"

echo "== Seatbelt (steps 8, 10, 11)"
# B0's step 10 saw exit 71 inside srt's own profile; under an outer
# `(allow default)` macOS 26.7.2 ran the inner one (exit 0, CI run
# 47189069805). Which outer rule refuses it is not read, so this is recorded,
# not judged; srt itself is not on the runner.
as "$A" sandbox-exec -p '(version 1)(allow default)' sandbox-exec -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1
note "a sandbox-exec nested in (allow default) exits $? (B0 under srt's profile: 71)"
install -d -o "$A" -m 0755 "$T/store"
echo secret-ish >"$T/store/f" && chown "$A" "$T/store/f"
prof="(version 1)(allow default)(deny file-read* (require-all (subpath \"$T/store\") (require-not (process-path \"/bin/cat\"))))"
as "$A" sandbox-exec -p "$prof" /bin/cat "$T/store/f" >/dev/null 2>&1 && ok "require-all: /bin/cat reads the store" || bad "require-all: /bin/cat refused"
as "$A" sandbox-exec -p "$prof" /usr/bin/head -c1 "$T/store/f" >/dev/null 2>&1 && bad "require-all: head read the store" || ok "require-all: any other program is refused"
as "$A" sandbox-exec -p "$prof" /bin/ls / >/dev/null 2>&1 && ok "require-all: reads outside the store go on" || bad "require-all: ls / refused"

echo "== pf (steps 12, 13)"
cat >"$T/anchor.pf" <<EOF
pass out quick on lo0 all user $AU
pass out quick on lo0 all group $GID
block return out quick proto { tcp udp } all user $AU
block return out quick proto { tcp udp } all group $GID
EOF
pfctl -vnf "$T/anchor.pf" >/dev/null 2>&1 && ok "the anchor parses" || bad "the anchor does not parse"
# The main ruleset must reach com.apple/* (/etc/pf.conf has the line; B0's
# Mac had it loaded). A runner may boot with no main ruleset: load the stock one.
if ! pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
	note "no main ruleset reaches com.apple/*: loading /etc/pf.conf"
	pfctl -f /etc/pf.conf >/dev/null 2>&1 || bad "/etc/pf.conf did not load"
fi
pfctl -a "$ANCHOR" -f "$T/anchor.pf" >/dev/null 2>&1 || bad "the anchor did not load"
TOKEN="$(pfctl -E 2>&1 | sed -n 's/^Token : //p')"
start=$(date +%s)
as "$A" /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ >/dev/null 2>&1 && bad "$A reached the network with the anchor loaded" || {
	took=$(($(date +%s) - start))
	[ "$took" -le 3 ] && ok "$A's TCP is refused fast (${took}s)" || bad "$A's TCP took ${took}s to fail"
}
/usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ && ok "root still reaches the network" || note "root could not reach the network either (runner's own network)"
[ -n "$TOKEN" ] && pfctl -X "$TOKEN" >/dev/null 2>&1
TOKEN=""
pfctl -a "$ANCHOR" -F all >/dev/null 2>&1

echo "== cron (step 15b)"
if [ -f "$CRONDENY" ]; then cp "$CRONDENY" "$S/cron.deny.before"; else touch "$S/cron.deny.absent"; fi
echo '0 0 1 1 * /usr/bin/true' | as "$A" crontab - >/dev/null 2>&1 && note "before the deny line: $A installs a crontab" || note "before the deny line: $A cannot install a crontab"
crontab -r -u "$A" >/dev/null 2>&1
echo "$A" >>"$CRONDENY"
echo '0 0 1 1 * /usr/bin/true' | as "$A" crontab - >/dev/null 2>&1 && bad "cron.deny did not stop $A" || ok "cron.deny stops $A"
# With neither of its files at is root's alone (system_cmds at/perm.c:98), so an
# install makes no at.deny (contract C2 (2)). The images' own is empty.
as "$A" at -l >"$S/at.said" 2>&1 && out=open || out=refused
mv "$ATDENY" "$S/at.deny.away"
as "$A" at -l >>"$S/at.said" 2>&1 && out="$out, open" || out="$out, refused"
mv "$S/at.deny.away" "$ATDENY"
[ "$out" = "open, refused" ] && ok "at, for $A: open with an empty at.deny, refused with none" || bad "at, for $A, with an empty at.deny and with none: $out: $(tr '\n' ' ' <"$S/at.said" | cut -c1-300)"

echo "== derm's own installer and undo, under the Mac's password policy (M1-1)"
# The runner's stock policy lets an empty password through
# ('^$|.{4,}+', com.apple.defaultpasswordpolicy); a Mac with FileVault has
# '.{4,}+' (com.apple.defaultpasswordpolicy.fde, Tony's Mac, M1), under which
# sysadminctl -addUser with an empty password exits 0 and makes no record.
# So this sets the Mac's, and puts the runner's back.
set_policy() {
	printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		"<plist version=\"1.0\"><dict><key>policyCategoryPasswordContent</key><array><dict><key>policyContent</key><string>policyAttributePassword matches '$1'</string><key>policyIdentifier</key><string>com.apple.defaultpasswordpolicy.fde</string></dict></array></dict></plist>" >"$S/policy.plist"
	pwpolicy -setaccountpolicies "$S/policy.plist" >/dev/null 2>&1
	pwpolicy -getaccountpolicies 2>/dev/null | grep -Fq "matches '$1'"
}
installer_block() {
	local P="${SUDO_USER:-}" out code pkg
	[ -x "${DERM_CI_DERM:-}" ] || { bad "DERM_CI_DERM must name the built derm"; return; }
	pkg="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
	note "audit user of this run: $(id -A 2>&1 | tr '\n' ' '); person: $P $(id -u "$P")"
	pwpolicy -getaccountpolicies 2>/dev/null | sed '1d' >"$S/policy.before"
	# A policy no password of derm's meets: the real 5402 and exit 0.
	set_policy '.{200,}' || { bad "the test policy was not set"; return; }
	out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes 2>&1)"; code=$?
	case "$code:$out" in
	1:*"(5402)"*"uninstall.sh --account $ISLUG"*)
		case "$out" in *"no record"*) ok "a refused password stops the install at the read-back, 5402 named" ;; *) bad "the install went past a refused password" ;; esac ;;
	*) bad "install under a policy that refuses: exit $code" ;;
	esac
	printf '%s\n' "$out" | tail -12 | sed 's/^/    /'
	installer_undo "after the stopped install"
	set_policy '.{4,}+' || { bad "the Mac's policy was not set"; return; }
	# G2a line 4, test 6 (R3): a .curlrc in the person's home, which sudo
	# hands root as HOME, must not reach the installer's curl. This install
	# takes no cache, so curl runs.
	curlrc_plant "$P"
	out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$DERM_CI_DERM" --yes 2>&1)"; code=$?
	[ "$code" = 0 ] && ok "install.sh under the Mac's policy: exit 0" || bad "install.sh under the Mac's policy: exit $code"
	printf '%s\n' "$out" | tail -16 | sed 's/^/    /'
	curlrc_check "$P"
	harness_copies "after the install"
	out="$(dscl . -read "/Users/$I" RealName NFSHomeDirectory UserShell 2>&1 | tr '\n' ' ')"
	case "$out" in *"/private/var/lib/derm/agents/$ISLUG"*"derm agent $ISLUG"*"/usr/bin/false"*) ok "the record is the one asked for" ;; *) bad "the record: $out" ;; esac
	out="$(dsmemberutil checkmembership -U "$I" -G com.apple.access_disabled 2>&1)"
	[ "$out" = "user is a member of the group" ] && ok "the account is in com.apple.access_disabled" || bad "access_disabled: $out"
	out="$(dscl . -authonly "$I" "" 2>&1)"
	id "$I" >/dev/null 2>&1 || out="no account $I"
	case "$out" in *eDSAuthAccountDisabled*|*eDSAuthFailed*) ok "an empty password does not sign in (${out%%$'\n'*})" ;; *) bad "an empty password: $out" ;; esac
	# The wall the install leaves: the anchor's block rules, the LaunchDaemon's
	# -E token (it runs on its own, so up to 10 s), and the account's refusal.
	for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q '^Token' /private/var/db/derm/pf.token 2>/dev/null && break; sleep 1; done
	grep -q '^Token' /private/var/db/derm/pf.token 2>/dev/null && ok "derm's LaunchDaemon took its pf -E token" || bad "no pf token: $(ls -ld /private/var/db /private/var/db/derm 2>&1 | tr '\n' ' ')"
	out="$(pfctl -a com.apple/derm-agents -s rules 2>/dev/null | grep -c '^block return out')"
	[ "$out" -ge 2 ] && ok "the anchor holds its block rules ($out)" || bad "the anchor's block rules: $out"
	if /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ 2>/dev/null; then
		as "$I" /usr/bin/true || bad "$I runs nothing through sudo, so the next check shows nothing"
		as "$I" /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ >/dev/null 2>&1 && bad "$I reached the network after derm's install" || ok "$I does not reach the network, root does"
	else
		note "root could not reach the network (runner's own network)"
	fi
	starts_block "$P" "$pkg"
	installer_undo "after the install"
	# R1: the token cannot be written (a locked file with no token in it, as
	# a failed pfctl -E leaves one): the install stops and makes no account.
	install -d -o root -g wheel -m 0755 /private/var/db/derm
	: >/private/var/db/derm/pf.token && chflags uchg /private/var/db/derm/pf.token
	out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes 2>&1)"; code=$?
	case "$code:$out" in
	*"is set up"*) bad "the install says \"is set up\" with no pf token" ;;
	1:*"pf is not up"*"uninstall.sh --account $ISLUG"*) ok "no pf token: the install stops and names the undo" ;;
	*) bad "the install with no pf token: exit $code" ;;
	esac
	printf '%s\n' "$out" | tail -3 | sed 's/^/    /'
	id "$I" >/dev/null 2>&1 && bad "the install made $I with no pf token" || ok "no pf token: no account made"
	chflags nouchg /private/var/db/derm/pf.token
	installer_undo "after the install with no pf token"
	pwpolicy -setaccountpolicies "$S/policy.before" >/dev/null 2>&1 || note "the runner's policy was not put back"
}
# R1, R2 (M1-1's review): the helper, through the rule derm installed, starts
# a sign-in and a chat only with pf up and the account closed. The harness is
# a root-owned copy of CI's echo stand-in under codex's name (G2a S5: a
# checked-in file the test build pins as codex): what is checked is whether
# the helper lets it run.
starts_block() {
	local P="$1" pkg="$2" h="/private/var/lib/derm/agents/$ISLUG" helper="$LIB/bin/derm-macos-account"
	local label=system/io.github.aetiusgular.derm.agents-pf t0 out code
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
	printf 'TERM=xterm\n' >"$T/lplan" && printf 'DERM_CHAT_TOKEN=ci-not-a-token-0123456789abcdef\n' >"$T/cplan"
	chown "$P" "$T/lplan" "$T/cplan" && chmod 0600 "$T/lplan" "$T/cplan"
	login() { as "$P" /usr/bin/sudo -n -- "$helper" --login --account "$I" --home "$h" --store "$h/signin/codex" --plan "$T/lplan" -- "$LIB/bin/codex" login --device-auth 2>&1; }
	# G2b PA-6 (changed set-up, recorded): a Codex chat has its project's home
	# and its own Codex home among its write roots, as every Codex chat
	# `derm run` starts has; the helper refuses one with no Codex home. By $h,
	# as the rest of the line: other blocks call this with their own.
	# G2b decision 40 (b) (L-F; changed set-up, recorded): the project's write
	# root is its working folder, never its home, which the helper refuses.
	# Changed set-up (G2b L-F round 3, decision 40 (b)), recorded (L-F fix
	# round 5, round 3 review M-1): a chat of a project has its cache folder
	# among its write roots, as every chat `derm run` starts has; the helper
	# refuses one without it (helper.rs run_steps), and makes it, as the
	# account's at 0700, with the chat's other folders before that check.
	# chat_nocache is the same line without it, for the refusal's own check.
	chat() { as "$P" /usr/bin/sudo -n -- "$helper" --account "$I" --home "$h" --chat ci-m12 --chat-dir "$h/chats/ci-m12" --write-root "$h/projects/0123456789abcdef/work" --write-root "$h/projects/0123456789abcdef/codex" --write-root "$h/projects/0123456789abcdef/cache" --store "$h/signin/codex" --plan "$T/cplan" -- "$LIB/bin/codex" chat-started 2>&1; }
	chat_nocache() { as "$P" /usr/bin/sudo -n -- "$helper" --account "$I" --home "$h" --chat ci-m12 --chat-dir "$h/chats/ci-m12" --write-root "$h/projects/0123456789abcdef/work" --write-root "$h/projects/0123456789abcdef/codex" --store "$h/signin/codex" --plan "$T/cplan" -- "$LIB/bin/codex" chat-started 2>&1; }
	starts() { # $1 what, $2 run|refuse, $3 the refusal's words
		local out code m want
		for m in login chat; do
			[ "$m" = login ] && want="login --device-auth" || want="chat-started"
			out="$($m)"; code=$?
			case "$2:$code:$out" in
			run:0:"$want") ok "$1: a $m starts" ;;
			refuse:0:*) bad "$1: a $m started" ;;
			refuse:1:*"derm-macos-account: refused: "*"${3:-}"*) ok "$1: a $m is refused (${3:-})" ;;
			*) bad "$1: a $m: exit $code: $(printf '%s' "$out" | tr '\n' ';' | cut -c1-500)" ;;
			esac
		done
	}
	starts "pf up" run
	# The cache folder's refusal, through sudo (a chat only: a sign-in has no
	# project). It must refuse with the helper's own words, and start nothing.
	out="$(chat_nocache)"; code=$?
	case "$code:$out" in
	*chat-started*) bad "a Codex chat of a project with no cache folder started" ;;
	1:*"derm-macos-account: refused: a chat of a project needs its own cache folder"*) ok "a Codex chat of a project with no cache folder is refused (decision 40 (b))" ;;
	*) bad "a Codex chat of a project with no cache folder: exit $code: $(printf '%s' "$out" | tr '\n' ';' | cut -c1-500)" ;;
	esac
	login_folder
	t0="$(perl -MTime::HiRes=time -e 'print time')"; login >/dev/null; note "one sign-in start, every check with it: $(perl -MTime::HiRes=time -e 'printf "%.0f ms", (time - $ARGV[0]) * 1000' "$t0")"
	pfctl -d >/dev/null 2>&1
	starts "pf turned off" refuse "pf is not up"
	pfctl -e >/dev/null 2>&1
	starts "pf on again, derm's reference gone" refuse "pf is not up"
	launchctl kickstart -k "$label" >/dev/null 2>&1; sleep 1
	starts "after the line the refusal names" run
	pfctl -F rules >/dev/null 2>&1
	starts "the main ruleset flushed" refuse "pfctl -f /etc/pf.conf"
	pfctl -f /etc/pf.conf >/dev/null 2>&1
	pfctl -a com.apple/derm-agents -F rules >/dev/null 2>&1
	starts "derm's anchor flushed" refuse "pf is not up"
	pfctl -a com.apple/derm-agents -f "$REGDIR/pf.anchor" >/dev/null 2>&1
	pwpolicy -u "$I" -enableuser >/dev/null 2>&1
	starts "the account enabled" refuse "not disabled"
	pwpolicy -u "$I" -disableuser >/dev/null 2>&1
	dseditgroup -o edit -a "$I" -t user com.apple.access_ssh
	starts "the account in com.apple.access_ssh" refuse "com.apple.access_ssh"
	dseditgroup -o edit -d "$I" -t user com.apple.access_ssh
	dscl . -create "/Users/$I" UserShell /bin/zsh
	starts "another shell" refuse "UserShell"
	dscl . -create "/Users/$I" UserShell /usr/bin/false
	starts "all put back" run
	pin_block "$P" "$h" "$helper"
	earlier_anchors
	# A second account's install with pf off starts the daemon again.
	pfctl -d >/dev/null 2>&1
	sh "$pkg/install.sh" --account "${ISLUG}b" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes >"$S/second.out" 2>&1 && ok "a second account's install with pf off: exit 0" || { bad "a second account's install with pf off"; tail -4 "$S/second.out" | sed 's/^/    /'; }
	pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' && ok "and pf is on after it" || bad "pf is off after the second install"
	# G2a line 5, test 5 (H3, a verification): the second account cannot
	# read the first's project home, by the mode bits alone.
	for d in "$h/projects" "$h/projects/0123456789abcdef" "$h/projects/0123456789abcdef/home"; do [ -d "$d" ] || install -d -o "$I" -g "$(id -g "$I")" -m 0700 "$d"; done
	out="$(as "${I}b" /bin/ls "$h/projects/0123456789abcdef/home" 2>&1)" && bad "${I}b read $I's project home" || { case "$out" in *"Permission denied"*) ok "${I}b cannot read $I's project home (test 5)" ;; *) bad "${I}b and $I's project home: $out" ;; esac; }
	# install.sh put derm's copies in again, and the real codex over the
	# stand-in (S4: it keeps only real pins); the stand-in goes back.
	harness_copies "after a second account's install"
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
	starts "the first account after it" run
	"$LIB/agent-user/uninstall.sh" --account "${ISLUG}b" --yes >"$S/second.out" 2>&1 && ok "the second account's undo: exit 0" || { bad "the second account's undo"; tail -4 "$S/second.out" | sed 's/^/    /'; }
	harness_copies "after the second account's undo"
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
	starts "the first account after that undo" run
	# An upgrade: install.sh again on an account that is set up.
	out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes 2>&1)"; code=$?
	case "$code:$out" in
	1:*"undo with"*|1:*"uninstall.sh --account"*) bad "an upgrade names the undo" ;;
	1:*"in the registry already"*"root copies are updated"*"no undo is needed"*) ok "an upgrade: refused as before, the account kept, no undo named" ;;
	*) bad "an upgrade: exit $code" ;;
	esac
	printf '%s\n' "$out" | tail -2 | sed 's/^/    /'
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
	starts "after the upgrade" run
}
# g2b-mac: begin harness-copies
# G2a line 4: the harnesses' root copies (lane_2_rootcopies_research.md).
# Each pinned copy as derm's root copy prints it: root:wheel 0755, no ACL,
# the pinned sha256, and codesign's verdict and team (read, never run).
harness_copies() { # $1 when
	local p f pins want have
	pins="$(/usr/bin/env -i "$LIB/bin/derm" agents macos-harness-pins 2>&1)"
	for p in claude codex; do
		f="$LIB/bin/$p"
		want="$(printf '%s\n' "$pins" | awk -v p="$p" '$1 == p {print $8}')"
		[ -f "$f" ] && [ ! -L "$f" ] || { bad "$1: no $f"; continue; }
		have="$(shasum -a 256 "$f" | cut -d' ' -f1)"
		[ -n "$want" ] && [ "$have" = "$want" ] && ok "$1: $p is its pin" || {
			[ "$p" = codex ] && [ "$have" = "$(shasum -a 256 "$SA/codex-echo.sh" | cut -d' ' -f1)" ] && { note "$1: codex is CI's stand-in"; continue; }
			bad "$1: $p's sha256 $have, pinned ${want:-none}"
		}
		[ "$(stat -f '%Su:%Sg %Lp' "$f")" = "root:wheel 755" ] && ok "$1: $p is root:wheel 0755" || bad "$1: $p is $(stat -f '%Su:%Sg %Lp' "$f")"
		[ -z "$(ls -le "$f" | sed 1d)" ] && ok "$1: $p has no ACL" || bad "$1: $p's ACL: $(ls -le "$f" | sed 1d | tr '\n' ';')"
		note "$1: $p: $(codesign --verify --strict "$f" 2>&1 | tr '\n' ' ')$(codesign -dv "$f" 2>&1 | grep -E '^(Identifier|TeamIdentifier)=' | tr '\n' ' ')"
	done
	[ -n "$(work_left)" ] && bad "$1: a harness work file is left: $(work_left)"
}
# The install's harness work files (its folder, a bin/.<program>.new).
work_left() {
	local f
	for f in "$LIB"/.harness.* "$LIB"/bin/.*.new; do [ -e "$f" ] && printf '%s ' "$f"; done
}
# g2b-mac: end harness-copies
curlrc_plant() { # $1 the person
	local ph
	ph="$(dscl . -read "/Users/$1" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
	[ -e "$ph/.curlrc" ] && { note "the person has a .curlrc: test 6 skipped"; return; }
	printf 'output = "/private/tmp/derm-ci-curlrc-hit"\n' >"$ph/.curlrc" && chown "$1" "$ph/.curlrc"
	rm -f /private/tmp/derm-ci-curlrc-hit
}
curlrc_check() {
	local ph
	ph="$(dscl . -read "/Users/$1" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')"
	[ -e /private/tmp/derm-ci-curlrc-hit ] && bad "the person's .curlrc reached root's curl (R3)" || ok "the person's .curlrc did not reach root's curl (R3)"
	rm -f "$ph/.curlrc" /private/tmp/derm-ci-curlrc-hit
}
# The pin check through the helper, as root before the drop (tests 4, 5, 7;
# E1): a copy that is not its pin, ACL allow entries on the copy and on
# bin/, a deny entry then an allow entry, a deny entry alone, and Pi (no
# pin) through the chat line, which takes bin/pi.
pin_block() { # $1 the person, $2 the account's home, $3 the helper
	local P="$1" h="$2" helper="$3" out code
	{ cat "$SA/codex-echo.sh"; echo "# one more line"; } >"$S/codex.other"
	install -o root -g wheel -m 0755 "$S/codex.other" "$LIB/bin/codex"
	starts "a codex copy that is not its pin (test 4)" refuse "is not the pinned copy of codex"
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
	chmod +a "$P allow write" "$LIB/bin/codex"
	starts "the stand-in with an ACL allow entry for $P (test 5a)" refuse "ACL"
	chmod -N "$LIB/bin/codex"
	chmod +a "$P deny delete" "$LIB/bin/codex" && chmod +a "$P allow write" "$LIB/bin/codex"
	note "deny then allow: $(ls -le "$LIB/bin/codex" | sed 1d | tr '\n' ';')"
	starts "a deny entry then an allow entry (test 5, E1)" refuse "ACL"
	chmod -N "$LIB/bin/codex"
	chmod +a "$P deny delete" "$LIB/bin/codex"
	starts "a deny entry alone (test 5)" run
	chmod -N "$LIB/bin/codex"
	chmod +a "$P allow add_file" "$LIB/bin"
	starts "an ACL allow entry on bin/ (test 5b)" refuse "ACL"
	chmod -N "$LIB/bin"
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/pi"
	out="$(as "$P" /usr/bin/sudo -n -- "$helper" --account "$I" --home "$h" --chat ci-pi --chat-dir "$h/chats/ci-pi" --store "$h/signin/pi" --plan "$T/cplan" -- "$LIB/bin/pi" chat-started 2>&1)"; code=$?
	case "$code:$out" in
	1:*"derm-macos-account: refused: "*"no pinned copy of pi"*) ok "Pi, no pin, through the chat line is refused (test 7)" ;;
	*) bad "Pi through the chat line: exit $code: $(printf '%s' "$out" | tr '\n' ';' | cut -c1-400)" ;;
	esac
	rm -f "$LIB/bin/pi"
}
# The open item (note section 12): install.sh reads --derm once. A --derm
# that, when the gate asks it, puts other bytes at its own path: the root
# copy must be the bytes the gate asked, and no ask folder is left.
once_block() {
	local d=/private/tmp/derm-ci-once pkg out code want have
	echo "== install.sh reads --derm once (G2a line 4)"
	pkg="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
	install -d -o root -g wheel -m 0755 "$d"
	printf '%s\n' '#!/bin/sh' \
		'if [ "$*" = "agents macos-accounts-test" ]; then' \
		"	printf '#!/bin/sh\\necho swapped\\n' >$d/derm" \
		'	echo macos-accounts-test' \
		'	exit 0' \
		'fi' \
		'exit 1' >"$d/derm"
	chmod 0755 "$d/derm"
	want="$(shasum -a 256 <"$d/derm" | cut -d' ' -f1)"
	# Changed set-up (review F1), recorded: this --derm prints no pins, so the
	# install stops in step 1b, and a run that made $LIB takes step 1 back.
	# $LIB made first, as an upgrade finds it, keeps step 1's copy to read.
	install -d -o root -g wheel -m 0755 "$LIB"
	out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$d/derm" ${HCARGS[@]+"${HCARGS[@]}"} --yes 2>&1)"; code=$?
	have="$(shasum -a 256 <"$LIB/bin/derm" 2>/dev/null | cut -d' ' -f1)"
	[ "$have" = "$want" ] && ok "the root copy is the bytes the gate asked" || bad "the root copy is not what the gate asked (${have:-none}; exit $code): $(printf '%s' "$out" | tail -3 | tr '\n' ';')"
	ls -d /private/var/root/.derm-ask.* >/dev/null 2>&1 && bad "an ask folder is left: $(ls -d /private/var/root/.derm-ask.*)" || ok "no ask folder is left"
	rm -rf "$LIB" "$REGDIR" "$d" /private/etc/ssh/sshd_config.d/100-derm.conf
}
# Test 3 (C1): a cache whose claude tarball has one byte changed, then one
# whose codex tarball is one byte short. The install stops before tar, says
# which, prints no digest, and leaves no copy of that harness and no work
# file. Cleaned up by hand: the stop is after derm's own copy (step 1) and
# before any account step.
cache_block() {
	local pkg bad_hc out code f x
	echo "== a harness tarball that is not its pin (G2a line 4, test 3)"
	[ -n "$HC" ] || { note "no DERM_CI_HARNESS_CACHE: test 3 skipped"; return; }
	pkg="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
	bad_hc=/private/var/root/derm-ci-badcache
	for f in claude codex; do
		rm -rf "$bad_hc" && install -d -o root -g wheel -m 0700 "$bad_hc" && chmod -N "$bad_hc"
		cp "$HC"/*.tgz "$bad_hc/" && chmod 0600 "$bad_hc"/*.tgz
		if [ "$f" = claude ]; then
			x="$(echo "$bad_hc"/claude-*.tgz)"
			printf 'x' | dd of="$x" bs=1 seek=4096 conv=notrunc 2>/dev/null
		else
			x="$(echo "$bad_hc"/codex-*.tgz)"
			head -c "$(($(stat -f %z "$x") - 1))" "$x" >"$x.s" && mv "$x.s" "$x"
		fi
		out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$DERM_CI_DERM" --harness-cache "$bad_hc" --yes 2>&1)"; code=$?
		case "$code:$out" in
		1:*"does not match the pin for $f"*) ok "a $f tarball that is not its pin stops the install" ;;
		*) bad "a $f tarball that is not its pin: exit $code: $(printf '%s' "$out" | tail -4 | tr '\n' ';' | cut -c1-500)" ;;
		esac
		printf '%s\n' "$out" | grep -E '[0-9a-f]{64}' | grep -v "^   [$]" | grep -q . && bad "a digest was printed for the cache file (C1)" || ok "no digest printed for the cache file"
		[ -e "$LIB/bin/$f" ] && bad "$LIB/bin/$f was installed from it" || ok "no $f copy was installed"
		[ -n "$(work_left)" ] && bad "a harness work file is left: $(work_left)" || ok "no harness work file is left"
		id "$I" >/dev/null 2>&1 && bad "the install made $I"
		# Review F1: this run made $LIB, so the stop takes step 1 back too:
		# no root copy, no undo and no install.sha256 left for an undo that
		# has no registry to work from.
		if [ -e "$LIB" ] || [ -e "$REGDIR" ]; then
			bad "a stop in step 1b left: $(find "$LIB" "$REGDIR" 2>/dev/null | tr '\n' ' ')"
		else
			ok "a stop in step 1b leaves no root copy and no install.sha256 (F1)"
		fi
		rm -rf "$LIB" "$REGDIR" "$bad_hc" /private/etc/ssh/sshd_config.d/100-derm.conf
	done
}
# G2a line 6 fix round 3 (the driver's call 2, review of fix 2): a stop in
# install.sh's step 4 before derm's registry is written makes no account, and
# derm's undo then refuses ("no registry"), so install.sh takes back its own
# steps 1, 1b and 2 and agents.lock (run m-20261219-0142 stranded them on
# Tony's Mac). Two such stops: (a) other_rules, a derm-* file in sudoers.d
# that is not the person's (root_cmd.rs, the run's cause 1), and (b) a later
# one, cron_left, a crontab left for the account's name (cron.rs
# nothing_left), the last check before the registry. derm's checks are not
# changed; each plant is root's and removed right after.
takeback_block() {
	local pkg out code why planted want left x dropin=/private/etc/ssh/sshd_config.d/100-derm.conf
	echo "== a stop in step 4 before derm's registry takes install.sh's steps 1, 1b and 2 back (G2a line 6 fix 3)"
	pkg="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
	for why in other_rules cron_left; do
		if [ -e "$LIB" ] || [ -e "$REGDIR" ] || [ -e "$dropin" ] || [ -L "$dropin" ]; then
			bad "$why: derm's folders or $dropin are there before the install: $(ls -d "$LIB" "$REGDIR" "$dropin" 2>/dev/null | tr '\n' ' ')"
			continue
		fi
		id "derm-$TB_SLUG" >/dev/null 2>&1 && { bad "$why: a user derm-$TB_SLUG is there"; continue; }
		case "$why" in
		other_rules) planted="$TB_RULE" want="$TB_RULE is not ${SUDO_USER:-}'s rule" ;;
		cron_left) planted="$TB_TAB" want="derm-$TB_SLUG has a crontab, $TB_TAB" ;;
		esac
		if [ -e "$planted" ] || [ -L "$planted" ]; then bad "$why: $planted is there before the plant"; continue; fi
		# An empty file of root's: an empty sudoers.d file is no rule, and an
		# empty crontab for a user who does not exist runs nothing.
		(umask 077; : >"$planted") && chown root:wheel "$planted" && chmod 0440 "$planted" || { bad "$why: could not plant $planted"; rm -f "$planted"; continue; }
		out="$(sh "$pkg/install.sh" --account "$TB_SLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes </dev/null 2>&1)"; code=$?
		rm -f "$planted"
		case "$code:$out" in
		1:*"== 4. the account derm-$TB_SLUG"*"$want"*"nothing changed"*) ok "$why: install.sh stops in step 4 before the registry ($want)" ;;
		*) bad "$why: install.sh: exit $code: $(printf '%s' "$out" | tail -4 | tr '\n' ';' | cut -c1-600)" ;;
		esac
		case "$out" in *"   DenyGroups derm-agents"*) ;; *) note "$why: step 2 wrote no $dropin on this image: $(printf '%s' "$out" | grep 'NOT INSTALLED' | head -1)" ;; esac
		left=""
		for x in "$LIB" "$REGDIR" "$dropin"; do { [ -e "$x" ] || [ -L "$x" ]; } && left="$left $x"; done
		if [ -z "$left" ]; then
			ok "$why: nothing of derm's is left after install.sh exits $code: no root copy, no harness copy, no install.sha256, no agents.lock, no $dropin"
		else
			bad "$why: left after install.sh exits $code:$left: $(find "$LIB" "$REGDIR" "$dropin" 2>/dev/null | tr '\n' ' ' | cut -c1-600)"
		fi
		id "derm-$TB_SLUG" >/dev/null 2>&1 && bad "$why: the install made derm-$TB_SLUG"
		rm -rf "$LIB" "$REGDIR" "$dropin"
	done
}
# g2b-mac: begin login-folder
# M1-3: where a sign-in's harness runs when the person runs derm in a folder
# of their own: 0700, and one open to all below it, which an inherited
# working folder would hand the account past the 0700. The harness is a
# script that says where it is, what it reads there and whether a
# descriptor of the caller's is open in it.
login_folder() {
	local D="$T/persons" d out
	# G2b stage 1, B2 (review M2; changed set-up, recorded): the person's own
	# hand makes what is in the person's folder; root writes nothing there.
	install -d -o "$P" -m 0700 "$D"
	as "$P" /bin/sh -c 'umask 022; mkdir "$1/open" && echo persons-file | tee "$1/f" >"$1/open/f"' _ "$D" || bad "the person's folder"
	install -o root -g wheel -m 0755 "$SA/codex-where.sh" "$LIB/bin/codex"
	for d in "$D" "$D/open"; do
		out="$(as "$P" /bin/sh -c 'cd "$1" && shift && exec 9<. && exec "$@"' sh "$d" /usr/bin/sudo -n -- "$helper" --login --account "$I" --home "$h" --store "$h/signin/codex" --plan "$T/lplan" -- "$LIB/bin/codex" login --device-auth 2>&1)"
		case "$out" in
		"cwd=/private/var/empty list= file="*"No such file"*" write=no fd9=closed") ok "a sign-in run from ${d#"$T/"}: $out" ;;
		*) bad "a sign-in run from ${d#"$T/"}: $(printf '%s' "$out" | tr '\n' ';' | cut -c1-600)" ;;
		esac
	done
	note "$(ls -ldeO /private/var/empty | tr '\n' ';')"
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
}
# g2b-mac: end login-folder
# M12-1: pf ends at a "quick" rule in an anchor the main ruleset names before
# com.apple/*, as Cisco's VPN is reported to write one. Real rulesets, with
# the stock one put back.
earlier_anchors() {
	local V=cisco.anyconnect.vpn
	main() { printf 'scrub-anchor "com.apple/*"\n%s\nanchor "com.apple/*"\n' "$1" | pfctl -f - >/dev/null 2>&1 || bad "the test's main ruleset did not load: $1"; }
	inside() { printf '%s\n' "$1" | pfctl -a "$V" -f - >/dev/null 2>&1 || bad "the test's anchor did not load: $1"; }
	main "anchor \"$V\""
	note "an empty earlier anchor reads: $(pfctl -a "$V" -s rules 2>&1 | tr '\n' ';')"
	starts "an empty anchor first" run
	inside 'block in quick proto tcp from any to any port 9
pass out all'
	starts "an anchor with no pass quick first" run
	as "$I" /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ >/dev/null 2>&1 && bad "$I reached the network behind a harmless anchor" || ok "$I does not reach the network behind a harmless anchor"
	inside 'pass out quick all'
	as "$I" /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ >/dev/null 2>&1 && note "V: with 'pass out quick all' in an earlier anchor $I reaches the network" || note "with 'pass out quick all' in an earlier anchor $I does not reach the network"
	starts "an anchor with pass out quick first" refuse "$V"
	inside 'anchor "sub"'
	starts "an anchor in an anchor first" refuse "$V"
	# M12-1b: a quick anchor with a plain pass inside.
	main "anchor \"$V\" quick"
	inside 'pass out all'
	note "pfctl prints a quick anchor as: $(pfctl -s rules 2>/dev/null | grep "$V")"
	as "$I" /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ >/dev/null 2>&1 && note "V: behind a quick anchor with 'pass out all' $I reaches the network" || note "behind a quick anchor with 'pass out all' $I does not reach the network"
	starts "a quick anchor with a plain pass first" refuse "$V"
	main "anchor \"$V\" out quick on en0"
	note "and one with a direction and an interface as: $(pfctl -s rules 2>/dev/null | grep "$V")"
	starts "a quick anchor on en0 first" refuse "$V"
	pfctl -a "$V" -F rules >/dev/null 2>&1
	# M12-6: a translation rule with "pass" skips every filter rule.
	note "pfctl -s nat with a main ruleset of no nat anchor: $(pfctl -s nat 2>/dev/null | tr '\n' ';')"
	main 'nat pass on en0 inet from any to any -> (en0)'
	note "pfctl prints it as: $(pfctl -s nat 2>/dev/null | tr '\n' ';')"
	as "$I" /usr/bin/curl -sS -m 10 -o /dev/null https://www.apple.com/ >/dev/null 2>&1 && note "V: with 'nat pass on en0' $I reaches the network" || note "with 'nat pass on en0' $I does not reach the network"
	starts "nat pass on en0" refuse "nat pass"
	main 'rdr pass on lo0 inet proto tcp from any to any port 80 -> 127.0.0.1 port 8080'
	note "pfctl prints it as: $(pfctl -s nat 2>/dev/null | tr '\n' ';')"
	starts "rdr pass on lo0, as in web development" run
	main 'anchor "vpn/*"'
	starts "a wildcard anchor first" refuse 'vpn/*'
	main 'pass out quick proto tcp from any to any port 443'
	starts "pass quick in the main ruleset" refuse "VPN"
	pfctl -f /etc/pf.conf >/dev/null 2>&1
	note "the stock pfctl -s nat: $(pfctl -s nat 2>/dev/null | tr '\n' ';')"
	starts "the stock ruleset again" run
}
installer_undo() {
	local out code left="" x
	if [ ! -x "$LIB/agent-user/uninstall.sh" ]; then bad "$1: no undo at $LIB/agent-user/uninstall.sh"; return; fi
	out="$("$LIB/agent-user/uninstall.sh" --account "$ISLUG" --yes 2>&1)"; code=$?
	dscl . -read "/Users/$I" UniqueID 2>&1 | grep -q eDSRecordNotFound || left="$left $I"
	dscl . -read "/Groups/$DG" PrimaryGroupID 2>&1 | grep -q eDSRecordNotFound || left="$left $DG"
	for x in "$LIB" "$REGDIR" /private/var/lib/derm /private/var/db/derm "$IPLIST" "/private/etc/sudoers.d/derm-${SUDO_USER:-}" /private/etc/ssh/sshd_config.d/100-derm.conf; do
		[ -e "$x" ] && left="$left $x"
	done
	for x in "$CRONDENY" "$ATDENY"; do grep -qx "$I" "$x" && left="$left $I in $x"; done
	if [ "$code" = 0 ] && [ -z "$left" ]; then ok "$1: the one undo command leaves nothing"; else
		bad "$1: the undo: exit $code, left:$left"
		printf '%s\n' "$out" | tail -12 | sed 's/^/    /'
	fi
}
# G2a line 2 (M1-5): the last account's undo. macOS names a program that asks
# for a protected place by its path, so derm's undo takes its cron and at lines
# and the SSH file out while its own program is still there, and what it cannot
# take out leaves all that a second run needs. These images have SIP off, so
# macOS's own refusal never shows here (apply_tests.rs has a stand-in for it):
# a lock on the file stands for any refusal.

# scripts/auto/mac/lib/inventory.sh gets the next two as well: source it here in their place once it has them.
#
# Files as a compare of before and after reads them, given by path. For each: one
# line with its mode, owner, group, size, flags and sha256, then a line for every
# flag, for every extended attribute, by name, and for every entry of its access
# list. The flags are there as a number too, since stat(1) names only those it
# knows; the bit of `compressed` (32) is left out of it, so that flag has its own
# line alone, for same_lists.
deny_files() {
	for _f in "$@"; do
		if [ ! -e "$_f" ] && [ ! -L "$_f" ]; then
			printf '%s absent\n' "$_f"
			continue
		fi
		_s=$(stat -f '%Sp %Su:%Sg %z %f %Sf' "$_f") && _h=$(shasum -a 256 <"$_f") && _x=$(ls -lde@ "$_f") || _s=""
		# shellcheck disable=SC2086 # stat's five words, on purpose
		set -- $_s
		[ $# = 5 ] && [ "$4" -ge 0 ] 2>/dev/null || {
			printf '%s not read\n' "$_f"
			continue
		}
		printf '%s %s %s %s bytes, flags %s, sha256 %s\n' "$_f" "$1" "$2" "$3" "$(($4 & -33))" "${_h%% *}"
		# Apple's ls -e@ (file_cmds ls/print.c): the file's line; then a tab, the
		# name, a tab and the size for each attribute; then the access list.
		printf '%s\n%s\n' "$5" "$_x" | LC_ALL=C awk '
			NR == 1 { n = split($0, w, ","); for (i = 1; i <= n; i++) if (w[i] != "-") print "flag " w[i]; next }
			NR == 2 { next }
			sub(/^\t/, "") { sub(/\t[^\t]*$/, ""); print "attribute " $0; next }
			{ sub(/^ */, ""); print "access " $0 }' | LC_ALL=C tr -c ' -~\n' '?' | LC_ALL=C sort | sed "s|^|$_f |"
	done
}

# Whether two of these lists, files, are the same. Each line that came or went is
# printed as diff has it, and then the answer is no. Of a deny file two things,
# by these names and no others, are a note instead, since macOS itself changes
# them in a file that is written, whoever writes it.
# - The flag compressed says only how macOS stored the bytes. A write drops it,
#   and chflags(2) cannot set it (xnu bsd/sys/stat.h, decmpfs.c).
# - The attribute com.apple.provenance comes with a file that a program started
#   from an app writes or renames, and xattr -d leaves it there (read on macOS
#   27.2.1 with SIP on; no source of Apple's was found).
same_lists() { # <before> <after>
	_bad=0
	cmp -s "$1" "$2" || diff "$1" "$2" | LC_ALL=C awk '
		!/^[<>] / { next }
		{ seen = 1; what = substr($0, length($1 $2) + 3) }
		$2 ~ /\/(cron|at)\.deny$/ && (what == "flag compressed" || what == "attribute com.apple.provenance") {
			print "note: " $2 ": " what ($1 == "<" ? " went" : " came") " (macOS\047s own, not compared)"
			next
		}
		{ print "diff " $0; bad = 1 }
		END { exit (bad || !seen) }' || _bad=1
	# Unread before and after is not the same.
	grep -hE '^/[^ ]+ not read$' "$1" "$2" && _bad=1
	return "$_bad"
}

# The compare's own check, with macOS's own tools on a made-up deny file:
# whatever else comes, goes or changes shows, and the two things that macOS
# changes itself are a note each and no difference.
compare_check() {
	local d="$S/compare" f="$S/compare/cron.deny" first change missed="" rewrite plain packed marked how
	looks() { # $1 a line run before the first look, $2 one run between the two
		rm -rf "$d"; mkdir "$d"; echo Guest >"$f"
		eval "$1"; deny_files "$f" >"$S/compare.was"
		eval "$2"; deny_files "$f" >"$S/compare.is"
		same_lists "$S/compare.was" "$S/compare.is"
	}
	while IFS='|' read -r first change; do
		(looks "$first" "$change") </dev/null >/dev/null && missed="$missed; $change"
	done <<'EOF'
:|xattr -w derm.test x "$f"
:|xattr -w com.apple.provenance.x x "$f"
xattr -w derm.test x "$f"|xattr -d derm.test "$f"
:|chflags uappnd "$f"
:|chflags hidden "$f"
:|chmod +a "everyone deny write" "$f"
xattr -w derm.test x "$f"|chmod +a "everyone deny write" "$f"
:|chmod 0600 "$f"
:|chown daemon "$f"
:|chgrp staff "$f"
:|echo Guest >>"$f"
:|echo Guesu >"$f"
:|rm "$f"
EOF
	rewrite='cat "$f" >"$f.new"; mv "$f.new" "$f"'
	plain='cat /private/etc/services >"$f"'
	packed='rm "$f"; ditto --hfsCompression /private/etc/services "$f"'
	# The two are left out of the two deny files alone.
	f="$d/100-other.conf"
	(looks "$packed" "$rewrite") >/dev/null && missed="$missed; the flag compressed of another file"
	f="$d/cron.deny"
	(looks : 'stat() { command stat "$@" | sed "s/ 0 -\$/ 64 -/"; }') >/dev/null && missed="$missed; a flag that stat has no word for"
	(looks 'stat() { return 1; }' :) >/dev/null && missed="$missed; a file it cannot read"
	[ -z "$missed" ] && ok "another attribute, flag, access list, mode, owner, group, size or text, or a file it cannot read: the compare shows it" || bad "the compare does not show: ${missed#; }"
	missed=""
	# As xattr writes it or, where macOS lets nobody, as a stand-in of ls names it.
	marked='xattr -wx com.apple.provenance 0102000102030405060708 "$f" 2>/dev/null
		xattr "$f" | grep -qx com.apple.provenance || ls() { command ls "$@"; printf "\tcom.apple.provenance\t  11 \n"; }'
	how="$(rm -rf "$d"; mkdir "$d"; echo Guest >"$f"; eval "$marked"; [ "$(type -t ls)" = function ] && echo "a stand-in of ls names it, since macOS lets nobody write it here" || echo "xattr wrote it")"
	notes() { # $1 the note, $2 and $3 the lines looks takes
		local said
		said="$(looks "$2" "$3")" && [ "$said" = "note: $f: $1 (macOS's own, not compared)" ] || missed="$missed; $1"
	}
	f="$d/100-other.conf"
	(looks : "$marked") >/dev/null && missed="$missed; com.apple.provenance let off in another file"
	f="$d/cron.deny"
	notes "flag compressed went" "$packed" "$rewrite"
	notes "flag compressed came" "$plain" "$packed"
	notes "attribute com.apple.provenance came" : "$marked"
	notes "attribute com.apple.provenance went" "$marked" "unset -f ls; $rewrite"
	[ -z "$missed" ] && ok "the flag compressed and com.apple.provenance: the compare notes each and finds no difference" || bad "the compare does more or less than note: ${missed#; }"
	note "com.apple.provenance in that check: $how"
	rm -rf "$d"
}
# What an install changes and its undo puts back, as one text: the users, the
# groups, derm's five folders, sudoers.d, sshd_config.d, both deny files, what
# cron and at keep, the LaunchDaemons and pf. deny_files reads sshd's files too;
# of those same_lists leaves nothing out.
undo_inventory() {
	local d
	echo "users:"; dscl . -list /Users UniqueID | sort
	echo "groups:"; dscl . -list /Groups PrimaryGroupID | sort
	echo "derm's folders:"
	for d in "$LIB" "$REGDIR" /private/var/lib/derm /private/var/lib/derm/agents /private/var/db/derm; do
		if [ -e "$d" ] || [ -L "$d" ]; then echo "$d there"; else echo "$d absent"; fi
	done
	echo "sudoers.d:"; ls -1A /private/etc/sudoers.d
	echo "sshd_config.d and the deny files:"
	deny_files /private/etc/ssh/sshd_config.d/* "$CRONDENY" "$ATDENY"
	echo "cron and at:"; ls -1A /usr/lib/cron/ /usr/lib/cron/tabs/ /usr/lib/cron/jobs/ 2>&1
	echo "LaunchDaemons:"; ls -1A /Library/LaunchDaemons
	if launchctl print system/io.github.aetiusgular.derm.agents-pf >/dev/null 2>&1; then echo "derm's is loaded"; else echo "derm's is not loaded"; fi
	echo "pf:"; pfctl -s info 2>/dev/null | sed -n 's/^Status: \([A-Za-z]*\).*/\1/p'
	pfctl -s rules 2>/dev/null; pfctl -s nat 2>/dev/null
	echo "derm's anchor:"; pfctl -a com.apple/derm-agents -s rules 2>/dev/null
	echo "references held: $(pfctl -s References 2>/dev/null | grep -c ' pfctl ')"
}
undo_compare() { # $1 when, $2 the inventory before the install
	local said
	printf '%s\n' "$2" >"$S/undo.was"
	printf '%s\n' "$(undo_inventory)" >"$S/undo.is"
	if said="$(same_lists "$S/undo.was" "$S/undo.is")"; then
		ok "$1: the inventory is the one before the install"
	else
		bad "$1: the inventory is not the one before the install (< before, > now)"
	fi
	[ -z "$said" ] || printf '%s\n' "$said" | head -20 | sed 's/^/  /'
}
undo_install() { # $1 what it is for
	local pkg out code
	pkg="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
	out="$(sh "$pkg/install.sh" --account "$ISLUG" --subscription CI --derm "$DERM_CI_DERM" ${HCARGS[@]+"${HCARGS[@]}"} --yes </dev/null 2>&1)"; code=$?
	[ "$code" = 0 ] && grep -qx "$I" "$CRONDENY" && { [ -e "$S/at.deny.away" ] || grep -qx "$I" "$ATDENY"; } && [ -f "$SSHDROP" ] && return 0
	bad "$1: the install: exit $code, or a deny line or $SSHDROP is not there"
	printf '%s\n' "$out" | tail -8 | sed 's/^/    /'
	return 1
}
undo_run() { "$LIB/agent-user/uninstall.sh" --account "$ISLUG" --yes </dev/null 2>&1; }
# What an undo left goes by hand, so that the next round starts clean, and
# each thing is named.
undo_mend() {
	local f left=""
	chflags nouchg "$CRONDENY" "$ATDENY" 2>/dev/null
	[ -e "$SSHDROP" ] && chflags noschg "$SSHDROP" 2>/dev/null
	[ -x "$LIB/agent-user/uninstall.sh" ] && undo_run >/dev/null && left=" derm's undo, once more"
	for f in "$CRONDENY" "$ATDENY"; do
		grep -qx "$I" "$f" 2>/dev/null || continue
		grep -vx "$I" "$f" >"$S/deny.mend"
		cat "$S/deny.mend" >"$f" && left="$left $f"
	done
	[ -e "$SSHDROP" ] && rm -f "$SSHDROP" && left="$left $SSHDROP"
	for f in "$LIB" "$REGDIR" /private/var/lib/derm /private/var/db/derm; do [ -e "$f" ] && rm -rf "$f" && left="$left $f"; done
	[ -n "$left" ] && note "taken out by the test, for the next round:$left"
	return 0
}
# An undo with $1 locked by the flag $2, then unlocked and run again; $3 the
# inventory before the install.
undo_locked() {
	local f="$1" flag="$2" out code x left
	undo_install "before an undo with $f locked" || { undo_mend; return; }
	chflags "$flag" "$f" || bad "chflags $flag $f"
	out="$(undo_run)"; code=$?
	case "$code:$out" in
	1:*"$f"*"Operation not permitted"*"sudo $LIB/agent-user/uninstall.sh --account $ISLUG"*) ok "$f locked ($flag): the undo stops, names it and the command that runs it again" ;;
	*) bad "$f locked ($flag): the undo: exit $code: $(printf '%s' "$out" | tail -5 | tr '\n' ';' | cut -c1-900)" ;;
	esac
	left=""
	for x in "$LIB/bin/derm" "$LIB/bin/derm-macos-account" "$LIB/agent-user/uninstall.sh" "$REGDIR/install.sha256" "$REGDIR/agents.json"; do [ -f "$x" ] || left="$left $x"; done
	[ -z "$left" ] && ok "$f locked: all that a second run needs is there" || bad "$f locked: gone with the undo that stopped:$left"
	left=""
	dscl . -read "/Users/$I" UniqueID 2>&1 | grep -q eDSRecordNotFound || left="$left $I"
	for x in "$CRONDENY" "$ATDENY"; do [ "$x" != "$f" ] && grep -qx "$I" "$x" && left="$left $x"; done
	[ "$f" != "$SSHDROP" ] && [ -e "$SSHDROP" ] && left="$left $SSHDROP"
	[ -z "$left" ] && ok "$f locked: the account and the other files went in that run" || bad "$f locked: left too:$left"
	[ -e "$f" ] && { chflags "no$flag" "$f" || bad "chflags no$flag $f"; }
	if [ -x "$LIB/agent-user/uninstall.sh" ]; then
		out="$(undo_run)"; code=$?
		[ "$code" = 0 ] && ok "$f unlocked: the second run finishes" || bad "$f unlocked: the second run: exit $code: $(printf '%s' "$out" | tail -5 | tr '\n' ';' | cut -c1-900)"
	else
		bad "$f unlocked: there is no undo left to run again"
	fi
	undo_compare "$f unlocked, after the second run" "$3"
	undo_mend
}
undo_block() {
	local before n out code pkg
	echo "== the last account's undo: the deny files and the SSH file before derm's own program (G2a line 2, M1-5)"
	[ -x "${DERM_CI_DERM:-}" ] || { bad "DERM_CI_DERM must name the built derm"; return; }
	compare_check
	before="$(undo_inventory)"
	undo_locked "$CRONDENY" uchg "$before"
	# root's rm takes uchg off by itself (file_cmds-479 rm/rm.c:444), not schg.
	undo_locked "$SSHDROP" schg "$before"
	for n in "round 1 of 2" "round 2 of 2, with no at.deny"; do
		case "$n" in *"no at.deny")
			mv "$ATDENY" "$S/at.deny.away"
			before="$(undo_inventory)"
			;;
		esac
		undo_install "$n" || { undo_mend; continue; }
		out="$(undo_run)"; code=$?
		[ "$code" = 0 ] && ok "$n: an install, then its undo: exit 0" || bad "$n: the undo: exit $code: $(printf '%s' "$out" | tail -5 | tr '\n' ';' | cut -c1-900)"
		undo_compare "$n" "$before"
		undo_mend
	done
	rm -f "$ATDENY" && mv "$S/at.deny.away" "$ATDENY"
	before="$(undo_inventory)"
	# What an undo of the older order left on a Mac that refused its write:
	# derm's folders gone, the lines and the SSH file there. uninstall.sh from
	# derm's package prints a command for each, and those commands put it back.
	pkg="$(cd "$(dirname "$0")/../../.." && pwd)/packaging/macos/agent-user"
	echo "$I" >>"$CRONDENY"; echo "$I" >>"$ATDENY"; echo "DenyGroups $DG" >"$SSHDROP"
	out="$(sh "$pkg/uninstall.sh" --account "$ISLUG" --yes </dev/null 2>&1)"; code=$?
	printf '%s\n' "$out" | sed -n 's/^ *\(sudo .*\)$/\1/p' >"$S/way-out.sh"
	# launchctl and pfctl have nothing of derm's to show here, and that is an answer.
	[ "$code" = 1 ] && [ "$(grep -c . "$S/way-out.sh")" = 3 ] && ! printf '%s\n' "$out" | grep 'could not be' && ok "derm's folders gone, two lines and the SSH file left: the undo prints three commands" || bad "derm's folders gone, two lines and the SSH file left: exit $code: $(printf '%s' "$out" | tail -8 | tr '\n' ';' | cut -c1-900)"
	sh "$S/way-out.sh" 2>&1 | sed 's/^/    /'
	undo_compare "those commands, run" "$before"
	undo_mend
}
once_block
cache_block
takeback_block
installer_block
undo_block

echo "== derm's root helper and run-as (p3c's root-macos blocks; contract C5)"
# DERM_CI_DERM: the built derm; DERM_CI_TESTS: derm-cli's unit-test binary
# (the workflow builds both as the runner's user before this script).
derm_blocks() {
	local P="${SUDO_USER:-}" out code
	{ [ -x "${DERM_CI_DERM:-}" ] && [ -x "${DERM_CI_TESTS:-}" ]; } || { bad "DERM_CI_DERM and DERM_CI_TESTS must name the built derm and its test binary"; return; }
	{ [ -n "$P" ] && [ "$P" != root ]; } || { bad "no person ran this through sudo (SUDO_USER)"; return; }
	# derm's root copy (C6): root's folders, the helper a copy under its own name.
	install -d -o root -g wheel -m 0755 "$LIB" "$LIB/bin"
	install -o root -g wheel -m 0755 "$DERM_CI_DERM" "$LIB/bin/derm"
	install -o root -g wheel -m 0755 "$DERM_CI_DERM" "$LIB/bin/derm-macos-account"
	# The test binary from a copy (the guard, above).
	install -o root -g wheel -m 0755 "$DERM_CI_TESTS" "$S/derm-tests" || { bad "copy $DERM_CI_TESTS"; return; }
	# The account (C2's group name, C3's home) and the folders the installer makes.
	dseditgroup -o create -i "$DGID" "$DG" || { bad "group $DG"; return; }
	sysadminctl -addUser "$C" -UID "$CU" -password "$(openssl rand -hex 16)" -home "$CH" -shell /usr/bin/false >/dev/null 2>&1
	id "$C" >/dev/null 2>&1 || { bad "sysadminctl -addUser $C with the home $CH"; return; }
	dseditgroup -o edit -a "$C" -t user "$DG"
	install -d -o root -g wheel -m 0755 /private/var/lib/derm /private/var/lib/derm/agents
	for d in "$CH" "$CH/signin" "$CH/signin/codex" "$CH/Library" "$CH/Library/Keychains"; do
		install -d -o "$C" -g "$DG" -m 0700 "$d"
	done
	# The registry (C1): root's file in root's folder.
	install -d -o root -g wheel -m 0755 "$REGDIR"
	printf '{"version":1,"group":"%s","gid":%s,"accounts":[{"name":"%s","uid":%s,"subscription":"CI","home":"%s"}]}\n' \
		"$DG" "$DGID" "$C" "$CU" "$CH" >"$REGDIR/agents.json"
	chown root:wheel "$REGDIR/agents.json" && chmod 0644 "$REGDIR/agents.json"

	# 1. FreshDrop -> the root copy's run-as: the installer's command as the
	# account, any other refused (run_as_tests.rs, ignored in the plain run).
	# 3. Lane B2's keychain recipe through FreshDrop reads 36 (C10).
	for t in fresh_drop_runs_the_installers_command_as_the_account_and_refuses_any_other \
		keychain_recipe_through_fresh_drop_reads_36; do
		out="$(env -i PATH="$PATH" DERM_ROOT_MACOS_TEST=1 DERM_TEST_HOME=record DERM_CI_ACCOUNT="$C" "$S/derm-tests" --ignored --exact "run::user::macos::run_as::tests::$t" 2>&1)"
		if printf '%s\n' "$out" | grep -Fxq "test run::user::macos::run_as::tests::$t ... ok" &&
			printf '%s\n' "$out" | grep -Eq '^test result: ok\. 1 passed; 0 failed; '; then
			ok "$t"
		else
			bad "$t"
			printf '%s\n' "$out" | tail -25 | sed 's/^/    /'
		fi
	done
	# G2b L-A (design lane_3_g2b_design.md section 6): PA-3's forced Codex
	# preference (PR-6d's steps) and PA-16's harness running itself as rg
	# (PR-14b's), each as root against the real profile and the real run-as.
	cc -O0 -o "$S/g2b-reader" "$SA/../g2b/reader.c" && chmod 0755 "$S/g2b-reader" || bad "cc the G2b reader"
	for t in g2b_a_a_forced_codex_preference_refuses_the_chat g2b_a_the_harness_program_may_run_itself_as_rg; do
		out="$(env -i PATH="$PATH" DERM_ROOT_MACOS_TEST=1 DERM_TEST_HOME=record DERM_CI_ACCOUNT="$C" DERM_CI_READER="$S/g2b-reader" "$S/derm-tests" --ignored --exact "run::user::macos::g2b_root_tests::$t" 2>&1)"
		if printf '%s\n' "$out" | grep -Fxq "test run::user::macos::g2b_root_tests::$t ... ok" &&
			printf '%s\n' "$out" | grep -Eq '^test result: ok\. 1 passed; 0 failed; '; then
			ok "$t"
		else
			bad "$t"
			printf '%s\n' "$out" | tail -25 | sed 's/^/    /'
		fi
	done
	# Where `security` keeps the account's default (fix 2): the file, or why not.
	note "after the recipe: $(ls -ld "$CH/Library/Preferences" "$CH/Library/Preferences/com.apple.security.plist" 2>&1 | tr '\n' ';')"
	# The run-as is root's alone: the person gets a refusal.
	out="$(as "$P" "$LIB/bin/derm" agents macos-run-as --uid "$CU" -- /usr/bin/security default-keychain -d user 2>&1)"
	case "$out" in *"only root runs this"*) ok "the run-as refuses the person" ;; *) bad "the run-as as the person: $out" ;; esac

	# 2. --present and --sweep-only through C5's rule (no SETENV), as the person.
	printf '# derm CI (contract C5)\n%s ALL=(root) NOPASSWD: %s\n' "$P" "$LIB/bin/derm-macos-account" >"$S/hsudoers"
	visudo -cf "$S/hsudoers" >/dev/null || { bad "visudo refused C5's rule"; return; }
	install -o root -g wheel -m 0440 "$S/hsudoers" "$HSUDOERS"
	# g2b-mac: begin sweep
	local helper=(/usr/bin/sudo -n -- "$LIB/bin/derm-macos-account")
	local rel=signin/codex/auth.json
	out="$(as "$P" "${helper[@]}" --present --account "$C" --home "$CH" -- "$rel" 2>&1)"; code=$?
	[ "$code" = 3 ] && ok "--present: no store file, exit 3" || bad "--present with no file: exit $code: $out"
	# G2b stage 1, B2 (review M2; changed set-up, recorded): what this block
	# plants in the account's home is made and removed as the account.
	as "$C" /bin/sh -c 'umask 077; : >"$1"' _ "$CH/$rel" || bad "the store file"
	out="$(as "$P" "${helper[@]}" --present --account "$C" --home "$CH" -- "$rel" 2>&1)"; code=$?
	[ "$code" = 0 ] && ok "--present: the store file, exit 0" || bad "--present with the file: exit $code: $out"
	out="$(as "$P" "${helper[@]}" --present --account "$C" --home "$CH" -- /etc/master.passwd 2>&1)"; code=$?
	case "$code:$out" in 1:*"not a sign-in store file"*) ok "--present refuses a path outside the table" ;; *) bad "--present /etc/master.passwd: exit $code: $out" ;; esac
	# P3B-R1: the ended chats' folders, as the helper makes them (the
	# account's, 0700), with a token file and two links out of the home.
	printf keep >"$S/keep"
	as "$C" /bin/sh -c 'umask 077; mkdir -p "$1/c1/tmp" "$1/c2" && printf x >"$1/c1/token" && ln -s "$2/keep" "$1/c1/filelink" && ln -s "$2" "$1/dirlink"' _ "$CH/chats" "$S" || bad "the ended chats' folders"
	# p5e (review 2 L2): a chat's own uchg file and uappnd folder, which
	# stop even root's unlink until the helper clears them by descriptor.
	as "$C" /bin/sh -c 'umask 077; printf x >"$1/c1/locked" && printf x >"$1/c2/f" && /usr/bin/chflags uchg "$1/c1/locked" && /usr/bin/chflags uappnd "$1/c2"' _ "$CH/chats" || bad "chflags uchg/uappnd as the account"
	out="$(as "$P" "${helper[@]}" --sweep-only --account "$C" --home "$CH" 2>/dev/null)"; code=$?
	case "$code:$out" in 0:*"\"uid\":$CU"*) ok "--sweep-only: exit 0, one Swept line ($out)" ;; *) bad "--sweep-only: exit $code: $out" ;; esac
	if [ -d "$CH/chats" ] && [ ! -L "$CH/chats" ] && [ -z "$(ls -A "$CH/chats")" ] && [ "$(cat "$S/keep" 2>/dev/null)" = keep ] && [ -d "$S" ]; then
		ok "--sweep-only emptied $CH/chats (a uchg file and a uappnd folder too) and followed no link (P3B-R1, p5e)"
	else
		bad "--sweep-only and the chat folders: $(ls -lAO "$CH/chats" 2>&1 | tr '\n' ';') keep: $(cat "$S/keep" 2>&1)"
	fi
	# p5e: a tree past the walk's bound (32 below chats) is swept and left,
	# named, with its own exit (2), never "did not finish" (1).
	d="$CH/chats/deep" i=0
	while [ "$i" -lt 34 ]; do
		d="$d/d" i=$((i + 1))
	done
	as "$C" /bin/sh -c 'umask 077; mkdir -p "$1"' _ "${d%/d}" || bad "the deep tree"
	out="$(as "$P" "${helper[@]}" --sweep-only --account "$C" --home "$CH" 2>&1 >/dev/null)"; code=$?
	case "$code:$out" in
	2:*"swept; 1 entries left in $CH/chats"*"deeper than 32 folders below chats, left"*)
		[ -d "$CH/chats/deep" ] && ok "--sweep-only past the bound: exit 2, swept, the deep tree named and left" || bad "--sweep-only removed the deep tree's top: $out"
		;;
	*) bad "--sweep-only past the bound: exit $code: $out" ;;
	esac
	as "$C" /bin/rm -rf "$CH/chats/deep"
	as "$C" /bin/rm -f "$CH/$rel"
	out="$(as "$P" "${helper[@]}" agents macos-run-as --uid "$CU" -- /usr/bin/security -i 2>&1)"; code=$?
	case "$code:$out" in 1:*"run-as is not the helper's"*) ok "the helper refuses the run-as's words" ;; *) bad "helper with the run-as words: exit $code: $out" ;; esac
	# I-6: a start's own sweep (--idle). Past the sweep the start may refuse;
	# only its log entry is read below. G2a line 4 (changed set-up, recorded):
	# the helper now checks the harness's pin before anything else, so a start
	# with no codex here is refused before its sweep and logs none; CI's echo
	# stand-in, which the test build pins as codex, lets the start reach it.
	install -o root -g wheel -m 0755 "$SA/codex-echo.sh" "$LIB/bin/codex"
	printf 'DERM_CHAT_TOKEN=ci-not-a-token-0123456789abcdef\n' >"$T/plan" && chown "$P" "$T/plan" && chmod 0600 "$T/plan"
	out="$(as "$P" "${helper[@]}" --account "$C" --home "$CH" --chat ci-i6 --chat-dir "$CH/chats/ci-i6" --store "$CH/signin/codex" --plan "$T/plan" --idle -- "$LIB/bin/codex" 2>&1)"; code=$?
	note "a start with --idle: exit $code: $(printf '%s' "$out" | tr '\n' ';' | cut -c1-600)"
	i6_log
	# g2b-mac: end sweep
	rm -f "$HSUDOERS"
}

# g2b-mac: begin sweep-log
# I-6: each sweep's entry in the system log, read by the contract's command
# (C2 (6), "The sweep's record") for up to 30 s: root's, and its text in
# clear. Not by program path: macOS 26 gives the helper's entries the path of
# its identical copy bin/derm (CI run 47681287894). A control written as root
# tells a log that gives nothing back (a note) from a missing entry (a fail).
i6_log() {
	local m code n=0 until=$(($(date +%s) + 30))
	/usr/bin/logger "derm sweep control $$"
	while :; do
		n=$((n + 1))
		/usr/bin/log show --last 5m --style ndjson --predicate 'eventMessage BEGINSWITH "derm sweep"' >"$S/log.out" 2>"$S/log.err"; code=$?
		grep '"formatString":"derm sweep ' "$S/log.out" | grep '"userID":0,' >"$S/log.ours"
		grep -q "derm sweep control $$" "$S/log.out" && grep -Fq 'mode=\"sweep-only\" account=\"'"$C" "$S/log.ours" && grep -Fq 'mode=\"start ci-i6\" account=\"'"$C" "$S/log.ours" && break
		[ "$(date +%s)" -ge "$until" ] && break
		sleep 3
	done
	note "log show: exit $code, $n read(s), $(wc -l <"$S/log.ours" | tr -d ' ') of the helper's entries"
	for m in sweep-only "start ci-i6"; do
		if grep -Fq 'mode=\"'"$m"'\" account=\"'"$C"'\" refused=\"no\" bootout=\"' "$S/log.ours"; then
			ok "the system log holds the sweep of \"$m\", uid 0, its text in clear"
		elif grep -q "derm sweep control $$" "$S/log.out"; then
			bad "the system log gave the control back and no readable entry of \"$m\""
		else
			note "NOT CHECKED: the system log gave not even the control back (\"$m\")"
		fi
	done
	[ "$(grep -c 'mode=' "$S/log.ours")" -ge 2 ] || { head -5 "$S/log.err"; cut -c1-1200 "$S/log.out" | head -8; } | sed 's/^/    /'
}
# g2b-mac: end sweep-log
derm_blocks

echo "== the network probes under pf (M1-2)"
# XNU returns EJUSTRETURN (-2) from connect(2) when pf blocks an IPv6 SYN, so
# the call hands back its first argument, the descriptor, and no error: std
# reads a connection (run 47684932419; note auto_A3_m13). The real probe, with
# IPv6 going out of a feth interface, since the runner has no IPv6 route.
m13_block() {
	local D="$T/derm-m13" V6=2606:4700:4700::1111 out mode pid
	[ -x "${DERM_CI_DERM:-}" ] || { bad "DERM_CI_DERM must name the built derm"; return; }
	install -m 0755 "$DERM_CI_DERM" "$D"
	# Controls, no pf: a target that answers, and one that takes the
	# connection and resets it at once, both read as answered.
	ifconfig lo0 inet6 "$V6" prefixlen 128 alias
	for mode in hold reset; do
		/usr/bin/python3 -c '
import socket, struct, sys
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 443)); s.listen(64); held = []
while True:
    c = s.accept()[0]
    if sys.argv[2] == "hold": held.append(c); continue
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); c.close()
' "$V6" "$mode" & pid=$!
		sleep 2
		out="$(as "$A" "$D" agents macos-probe 2>&1)"
		case "$out" in *"derm-probes "*" tcp6=1 "*) ok "no pf, an IPv6 target ($mode): answered" ;; *) bad "no pf, an IPv6 target ($mode): $out" ;; esac
		printf '%s\n' "$out" | sed 's/^/    /'
		kill "$pid"; wait "$pid" 2>/dev/null
	done
	ifconfig lo0 inet6 "$V6" -alias
	ifconfig feth7 create && ifconfig feth8 create && ifconfig feth7 peer feth8 && ifconfig feth8 up && ifconfig feth7 inet6 fd13::1/64 up || bad "feth7"
	sleep 3
	route -n add -inet6 "$V6" fd13::2 >/dev/null || bad "no IPv6 route through feth7"
	pfctl -a "$ANCHOR" -f "$T/anchor.pf" >/dev/null 2>&1 || bad "the anchor did not load"
	TOKEN="$(pfctl -E 2>&1 | sed -n 's/^Token : //p')"
	for mode in 1 2 3 4 5; do
		out="$(as "$A" "$D" agents macos-probe 2>&1)"
		case "$out" in *"derm-probes tcp4=0 tcp6=0 udp=0 dns-udp=0 dns-tcp=0"*) ok "pf blocks $A: every probe reads blocked ($mode)" ;; *) bad "pf blocks $A, the probe: $out" ;; esac
	done
	printf '%s\n' "$out" | sed 's/^/    /'
	out="$(pfctl -a "$ANCHOR" -vs rules 2>/dev/null | grep -A1 "^block.* tcp .*user = $AU" | sed -n 's/.*Packets: \([0-9]*\).*/\1/p')"
	[ "${out:-0}" -ge 15 ] && ok "pf's own counter: $out TCP packets blocked, three a probe run" || bad "pf counted ${out:-no} blocked TCP packets, not 15: pf did not answer every probe"
	[ -n "$TOKEN" ] && pfctl -X "$TOKEN" >/dev/null 2>&1
	TOKEN=""
	pfctl -a "$ANCHOR" -F all >/dev/null 2>&1
	route -n delete -inet6 "$V6" >/dev/null 2>&1
	ifconfig feth7 destroy; ifconfig feth8 destroy
}
m13_block

echo "== sysadminctl -deleteUser (step 19)"
sysadminctl -deleteUser "$A" >/dev/null 2>&1
id "$A" >/dev/null 2>&1 && bad "$A still there" || ok "$A deleted"
[ -e "/Users/$A" ] && bad "/Users/$A still there" || ok "its home removed"

echo
echo "root-macos: $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
