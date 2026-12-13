# shellcheck shell=sh
# The Mac runner's inventory (goal G2a, acceptance 1 (e)): everything the
# one-time root block can add or change, as names, ids, modes and hashes.
# No file's content, no password and no key leaves this: a key file is listed
# by its sha256 only. Sourced by the block (before it changes anything) and by
# the undo (after it removed everything); the two lists must be equal.
# For /bin/sh and /bin/bash 3.2; macOS only; run as root.
inventory() {
	printf '== users\n'
	dscl . -list /Users UniqueID | awk '{print $1, $2}' | sort
	printf '== groups\n'
	dscl . -list /Groups PrimaryGroupID | awk '{print $1, $2}' | sort
	printf '== remote login members\n'
	if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
		dscl . -read /Groups/com.apple.access_ssh GroupMembership NestedGroups 2>/dev/null | tr ' ' '\n' |
			grep -v -e '^$' -e ':$' | sort
	else
		printf 'no com.apple.access_ssh group\n'
	fi
	printf '== remote login\n'
	systemsetup -getremotelogin 2>&1 </dev/null
	printf '== share points\n'
	sharing -l 2>/dev/null </dev/null | sed -n 's/^name:[[:space:]]*//p' | sort
	for d in /private/etc/sudoers.d /private/etc/ssh/sshd_config.d /usr/local/lib/derm-auto /usr/local/etc/derm-auto \
		/Library/LaunchDaemons /Users; do
		printf '== %s\n' "$d"
		if [ -d "$d" ]; then
			# Names, owner, mode; a file's sha256 only in the config folders.
			depth=3
			case $d in /Users | /Library/LaunchDaemons) depth=1 ;; esac
			# Never into a person's home: /Users is read one level deep.
			find "$d" -maxdepth "$depth" 2>/dev/null | sort | while IFS= read -r p; do
				m=$(stat -f '%Sp %Su:%Sg' "$p" 2>/dev/null)
				case $d:$p in
				/private/etc/*:* | /usr/local/*:*)
					[ -f "$p" ] && m="$m $(shasum -a 256 "$p" | awk '{print $1}')" ;;
				esac
				printf '%s %s\n' "$p" "$m"
			done
		else
			printf 'absent\n'
		fi
	done
	printf '== sshd_config\n'
	shasum -a 256 /private/etc/ssh/sshd_config | awk '{print $1}'
}
