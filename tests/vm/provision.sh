#!/bin/bash
# Builds the test VM's clean state, once, as root inside the VM (rig-setup.sh
# step 11). Environment: HOST_KERNEL (the rig's `uname -r`), PIN_CLAUDE,
# PIN_CODEX, PIN_PI. The VM matches the box: Ubuntu 26.04, the host's kernel,
# AppArmor on, bubblewrap, auditd, nftables, the harnesses at their pins.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
: "${HOST_KERNEL:?}" "${PIN_CLAUDE:?}" "${PIN_CODEX:?}" "${PIN_PI:?}"
timedatectl set-timezone UTC
apt-get update -q
apt-get install -y -q "linux-image-$HOST_KERNEL" "linux-modules-extra-$HOST_KERNEL" \
	build-essential pkg-config git curl ca-certificates python3 sudo tmux acl bubblewrap \
	auditd nftables apparmor nodejs npm util-linux-extra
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
# The person whose chats run as the account.
id tester >/dev/null 2>&1 || useradd --create-home --uid 1000 --shell /bin/bash tester
loginctl enable-linger tester
install -d -m 0755 /srv/agents
echo "provisioned: $(uname -r) now, $HOST_KERNEL after the restart"
