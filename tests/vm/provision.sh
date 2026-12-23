#!/bin/bash
# Builds the test VM's clean state, once, as root inside the VM (rig-setup.sh
# step 11). Environment: HOST_KERNEL (the rig's `uname -r`), PIN_CLAUDE,
# PIN_CODEX, PIN_PI. The VM matches the box: Ubuntu 26.04, the host's kernel,
# AppArmor on, bubblewrap, auditd, nftables, the harnesses at their pins.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C

# The host's kernel: linux-image and linux-modules of it, each checked in the
# VM's archive first. Ubuntu 26.04's 7.0 kernels have no separate extra-modules
# package (T2 at 2d1ed83 stopped on one); every module the suite needs is in
# linux-modules or built in (overlay, vsock and its virtio transport, 9p,
# virtiofs, nf_tables; Landlock, AppArmor, audit, user namespaces, FUSE, ramfs
# and the ACLs: /boot/config-7.0.0-44-generic and dpkg -L on the rig).
kernel_packages() {
	local p missing=()
	for p in "linux-image-${HOST_KERNEL:?}" "linux-modules-$HOST_KERNEL"; do
		apt-cache show "$p" >/dev/null 2>&1 || missing+=("$p")
	done
	if [ "${#missing[@]}" -gt 0 ]; then
		echo "provision: the VM's archive has no ${missing[*]} (the rig runs $HOST_KERNEL)." >&2
		echo "provision: the VM cannot get the rig's kernel; nothing was installed. Check apt in the VM, or" >&2
		echo "provision: update the rig to a kernel the archive has, reboot, then rig-setup.sh --rebuild-vm." >&2
		return 1
	fi
	printf '%s\n' "linux-image-$HOST_KERNEL" "linux-modules-$HOST_KERNEL"
}
# The test person. The image ships its own user at UID 1000 (T2 at 21c5c3c:
# "useradd: UID 1000 is not unique"); it is left alone, and the person gets
# UID and GID 2000: derm's installer needs a person's uid >= 1000
# (packaging/linux/agent-user/install.sh), creates its accounts with
# `useradd --system` (a free system uid), and nothing in the suite needs the
# rig's own uid: the VM shares no files with the host by uid.
PERSON=tester
PERSON_UID=2000
PERSON_GID=2000

# Every uid, gid and name the person needs is free (or is already exactly
# ours); otherwise say which entry holds it and create nothing.
person_ids_free() {
	local e bad=0
	e="$(getent passwd "$PERSON" || true)"
	if [ -n "$e" ]; then
		[ "$(printf '%s\n' "$e" | cut -d: -f3,4)" = "$PERSON_UID:$PERSON_GID" ] && return 0
		echo "provision: the user $PERSON already exists in the image at another UID or GID: $e" >&2
		bad=1
	fi
	e="$(getent passwd "$PERSON_UID" || true)"
	[ -z "$e" ] || { echo "provision: UID $PERSON_UID is taken in the image: $e" >&2; bad=1; }
	e="$(getent group "$PERSON_GID" || true)"
	[ -z "$e" ] || { echo "provision: GID $PERSON_GID is taken in the image: $e" >&2; bad=1; }
	e="$(getent group "$PERSON" || true)"
	[ -z "$e" ] || { echo "provision: the group $PERSON already exists in the image: $e" >&2; bad=1; }
	if [ "$bad" = 1 ]; then
		echo "provision: nothing was created for $PERSON. Set PERSON_UID and PERSON_GID in tests/vm/provision.sh" >&2
		echo "provision: to numbers free in the image, then rig-setup.sh --rebuild-vm." >&2
		return 1
	fi
}
# The harnesses' npm packages, root's alone (A1's F-A1-6). derm runs a
# harness on an agent account only from a package every entry of which is
# root's and closed to group and other writes (closed_package,
# crates/derm-cli/src/run/user/chat.rs). npm run as root keeps each tarball
# entry's owner: Ubuntu 26.04's npm is 9.2.0 (Launchpad, resolute
# 9.2.0~ds1-3build2), whose pacote ^15.0.7 calls tar.x with no uid
# (pacote 15.0.7 lib/fetcher.js, [_tarxOptions]), and node-tar ^6.1.13 then
# keeps the owner when run as root (tar 6.1.13 lib/unpack.js:172-174,
# "default true for root"; pacote 17.0.0 passes preserveOwner: false). Pi
# 1.6.0's tree holds isexe 2.0.0, whose tarball entries are 501/20
# (r-20261204-2136 r05q: "isexe/LICENSE is uid 501's, not root's"). Each
# entry not root's, or writable by group or others, is put right; a link is
# chowned as itself and never followed, nor chmodded (its mode means
# nothing). Then checked: anything left wrong stops with its path.
# Also run by run-suite.sh's setup, as root in the VM, for a `clean`
# snapshot provisioned before this (`rig-setup.sh --rebuild-vm` makes that
# call redundant).
NPM_ROOT=/usr/local/lib/node_modules
HARNESS_PACKAGES=(@anthropic-ai/claude-code @openai/codex @earendil-works/pi-coding-agent)
# shellcheck disable=SC2120 # the tests pass a folder; the VM uses $NPM_ROOT
harness_packages_root() {
	local root="${1:-$NPM_ROOT}" p d up m bad rc=0
	root="${root%/}"
	for p in "${HARNESS_PACKAGES[@]}"; do
		d="$root/$p"
		if [ ! -d "$d" ] || [ -L "$d" ]; then
			echo "provision: $d is not an installed package folder" >&2
			rc=1
			continue
		fi
		find "$d" \( ! -user 0 -o ! -group 0 \) -exec chown -h 0:0 {} + || rc=1
		find "$d" ! -type l -perm /022 -exec chmod go-w {} + || rc=1
		bad="$(find "$d" \( ! -user 0 -o ! -group 0 -o \( ! -type l -perm /022 \) \) -print -quit)"
		if [ -n "$bad" ]; then
			echo "provision: $bad in $p is not root's alone ($(stat -c '%u:%g %a' "$bad")); derm runs no harness from it" >&2
			rc=1
		fi
		# The folders above it, up to the npm root: root's, closed to writes.
		up="${d%/*}"
		while :; do
			m="$(stat -c %a "$up")"
			if [ "$(stat -c %u "$up")" != 0 ] || (( 8#$m & 022 )); then
				echo "provision: $up is not root's alone ($(stat -c '%u:%g %a' "$up")); derm runs no harness below it" >&2
				rc=1
			fi
			[ "$up" = "$root" ] && break
			up="${up%/*}"
			[ -n "$up" ] || break
		done
	done
	return "$rc"
}
# derm's Pi package, root's alone, from the commit under test (A2 suite
# round 1; r-20261205-1725 r05q). derm runs a Pi chat on an agent account
# only with its gate, which Pi loads by `-e` from a root-owned copy at
# /usr/local/lib/derm/derm-pi, and refuses the chat when there is none
# (lane/acct-A4 c9197fd: crates/derm-cli/src/run/user/project.rs PI_PACKAGE
# and pi_package, chat.rs pi_gate_decision; contracts/projects.md, "A Pi
# account chat needs derm's gate"). The install is derm's own line from that
# refusal. The package has no build step and no dependencies
# (packages/derm-pi/README.md: "No runtime dependencies"; package.json names
# its .ts extensions, which Pi loads itself). derm takes the copy only when
# the folder and every folder above it are root's and closed to group and
# other writes, every entry under it the same with no link, and its
# package.json is @aetiusgular/derm-pi (pi_package). cp run as root makes
# each copy root's; its mode follows the source's under the umask, so group
# and other writes are taken off after, as harness_packages_root does. Then
# checked as derm checks; anything wrong stops with its path. A copy already
# there is replaced whole, so the copy is the commit's. Run by
# run-suite.sh's setup on every run (the `clean` snapshot has no derm
# source). The tests pass a folder and the top of the walk above it.
DERM_PI=/usr/local/lib/derm/derm-pi
# shellcheck disable=SC2120 # the tests pass the folder and the top; the VM uses $DERM_PI and /
derm_pi_package() {
	local src="${1:?derm_pi_package needs the derm source}" dest="${2:-$DERM_PI}" top="${3:-/}" pkg up bad
	pkg="$src/packages/derm-pi"
	if [ ! -f "$pkg/package.json" ] || [ -L "$pkg" ]; then
		echo "provision: no derm Pi package at $pkg" >&2
		return 1
	fi
	rm -rf -- "$dest" || return 1
	install -d -o root -g root -m 0755 "$dest" && cp -r "$pkg/." "$dest/" || return 1
	find "$dest" \( ! -user 0 -o ! -group 0 \) -exec chown -h 0:0 {} + || return 1
	find "$dest" ! -type l -perm /022 -exec chmod go-w {} + || return 1
	bad="$(find "$dest" \( -type l -o ! \( -type f -o -type d \) -o ! -user 0 -o ! -group 0 -o -perm /022 \) -print -quit)"
	if [ -n "$bad" ]; then
		echo "provision: $bad in derm's Pi package is a link, not a file or a folder, or not root's alone; derm takes no Pi package with it" >&2
		return 1
	fi
	top="${top%/}"
	up="$dest"
	while :; do
		up="${up%/*}"
		[ -n "$up" ] || up=/
		if [ "$(stat -c %u "$up")" != 0 ] || (( 8#$(stat -c %a "$up") & 022 )) || [ -L "$up" ]; then
			echo "provision: $up is not root's alone ($(stat -c '%u:%g %a' "$up")); derm takes no Pi package below it" >&2
			return 1
		fi
		[ "$up" = "${top:-/}" ] && break
		[ "$up" != / ] || break
	done
	python3 -I -c 'import json,sys;sys.exit(json.load(open(sys.argv[1])).get("name")!="@aetiusgular/derm-pi")' "$dest/package.json" ||
		{ echo "provision: $dest/package.json is not derm's Pi package" >&2; return 1; }
}
# Sourced by tests/auto/test_provision.py for the functions above only.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

: "${HOST_KERNEL:?}" "${PIN_CLAUDE:?}" "${PIN_CODEX:?}" "${PIN_PI:?}"
echo "provision: the image's own UID 1000: $(getent passwd 1000 || echo none)"
person_ids_free || exit 1  # before the long installs, so a clash fails fast
timedatectl set-timezone UTC
apt-get update -q
mapfile -t KERNEL_PKGS < <(kernel_packages)
[ "${#KERNEL_PKGS[@]}" = 2 ] || exit 1
apt-get install -y -q "${KERNEL_PKGS[@]}" \
	build-essential pkg-config git curl ca-certificates python3 sudo tmux acl bubblewrap \
	auditd nftables apparmor nodejs npm util-linux-extra unzip strace
# Boot the host's kernel by default.
sed -i "s|^GRUB_DEFAULT=.*|GRUB_DEFAULT=\"Advanced options for Ubuntu>Ubuntu, with Linux $HOST_KERNEL\"|" /etc/default/grub
update-grub
# Rust at the repository's pin (rust-toolchain.toml), for root.
curl -fsSL https://sh.rustup.rs -o /root/rustup-init.sh
sh /root/rustup-init.sh -y -q --default-toolchain none --profile minimal
/root/.cargo/bin/rustup toolchain install 1.97.0 --profile minimal -c rustfmt,clippy
rm /root/rustup-init.sh
ln -sf /root/.cargo/bin/cargo /usr/local/bin/cargo
ln -sf /root/.cargo/bin/rustup /usr/local/bin/rustup
# The harnesses, root-owned, at their pins.
npm install -g --prefix /usr/local "@anthropic-ai/claude-code@$PIN_CLAUDE" "@openai/codex@$PIN_CODEX" \
	"@earendil-works/pi-coding-agent@$PIN_PI"
harness_packages_root || exit 1
# The person whose chats run as the account.
# Checked again: the packages above may have added users.
person_ids_free || exit 1
if ! id "$PERSON" >/dev/null 2>&1; then
	groupadd --gid "$PERSON_GID" "$PERSON"
	useradd --uid "$PERSON_UID" --gid "$PERSON_GID" --create-home --shell /bin/bash "$PERSON"
fi
loginctl enable-linger "$PERSON"
# The audit feed runs as the person and reads /var/log/audit/audit.log through
# the adm group (docs/install/linux.md), as on the box. The VM restarts before
# its snapshot, so the person's user manager starts with the group.
usermod -aG adm "$PERSON"
# Rust for the person too: r01 runs `cargo test` as the person, and root's
# toolchain under /root (0700) is out of the person's reach (S0-5, 18:49).
runuser -u "$PERSON" -- env HOME="/home/$PERSON" bash -c 'curl -fsSL https://sh.rustup.rs -o "$HOME/rustup-init.sh" && sh "$HOME/rustup-init.sh" -y -q --default-toolchain none --profile minimal && rm "$HOME/rustup-init.sh"'
runuser -u "$PERSON" -- env HOME="/home/$PERSON" "/home/$PERSON/.cargo/bin/rustup" toolchain install 1.97.0 --profile minimal
install -d -m 0755 /srv/agents
echo "provisioned: $(uname -r) now, $HOST_KERNEL after the restart"
