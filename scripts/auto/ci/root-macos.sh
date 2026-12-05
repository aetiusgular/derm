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
set -u
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
[ "${DERM_ROOT_MACOS_TEST:-}" = 1 ] || { echo "set DERM_ROOT_MACOS_TEST=1: this test changes the system" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] || { echo "macOS only" >&2; exit 2; }

G=derm-ci GID=4911 A=derm-cia AU=611 B=derm-cib BU=612
S=/private/tmp/derm-ci          # root's: what root runs or trusts
T=/private/tmp/derm-ci-t        # files the accounts may read
SUDOERS=/private/etc/sudoers.d/derm-ci
ANCHOR=com.apple/derm-ci
CRONDENY=/usr/lib/cron/cron.deny
PASSED=0 FAILED=0 TOKEN=""

for x in "$A" "$B"; do id "$x" >/dev/null 2>&1 && { echo "$x exists; this test starts from none" >&2; exit 2; }; done
dscl . -read "/Groups/$G" >/dev/null 2>&1 && { echo "$G exists" >&2; exit 2; }

ok() { echo "  pass: $*"; PASSED=$((PASSED + 1)); }
bad() { echo "  FAIL: $*"; FAILED=$((FAILED + 1)); }
note() { echo "  note: $*"; }
as() { local u="$1"; shift; sudo -n -H -u "$u" "$@"; }

cleanup() {
	set +e
	echo "== clean up"
	[ -n "$TOKEN" ] && pfctl -X "$TOKEN" >/dev/null 2>&1
	pfctl -a "$ANCHOR" -F all >/dev/null 2>&1
	rm -f "$SUDOERS"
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

echo "== sysadminctl -deleteUser (step 19)"
sysadminctl -deleteUser "$A" >/dev/null 2>&1
id "$A" >/dev/null 2>&1 && bad "$A still there" || ok "$A deleted"
[ -e "/Users/$A" ] && bad "/Users/$A still there" || ok "its home removed"

echo
echo "root-macos: $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
