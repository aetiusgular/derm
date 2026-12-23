"""The VM's kernel packages (Tony, 3 Dec 16:55): T2 at 2d1ed83 stopped in
provision.sh with "Unable to locate package linux-modules-extra-7.0.0-44-generic".
On the rig, 7.0.0-44-generic is linux-image-<ver> plus linux-modules-<ver>
(dpkg -l, apt-cache policy, read on the rig); no linux-modules-extra exists.
Every module the suite needs is in linux-modules or built in (overlay, vsock,
vmw_vsock_virtio_transport, 9p, 9pnet_virtio, virtiofs, nf_tables and nft_*
in linux-modules; Landlock, AppArmor, audit, user namespaces, seccomp, FUSE,
ramfs and the ext4 and tmpfs ACLs built in: /boot/config-7.0.0-44-generic and
dpkg -L on the rig). So provision.sh installs exactly those two, checks each
is in the VM's archive first, and stops with a clear message if one is not."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PROVISION = REPO / "tests" / "vm" / "provision.sh"
K = "7.0.0-44-generic"

# `apt-cache show <pkg>` as the VM's archive answers: 0 for a package it has,
# 100 and Ubuntu's own message for one it lacks.
APT_CACHE = """#!/bin/sh
[ "$1" = show ] || exit 2
case " %s " in
*" $2 "*) echo "Package: $2"; exit 0 ;;
esac
echo "E: No packages found" >&2
exit 100
"""


def kernel_packages(archive):
    with tempfile.TemporaryDirectory() as d:
        stub = Path(d) / "apt-cache"
        stub.write_text(APT_CACHE % " ".join(archive))
        stub.chmod(0o755)
        env = dict(os.environ, PATH=d + ":/usr/bin:/bin", HOST_KERNEL=K)
        return subprocess.run(["bash", "-c", 'source "$1"; kernel_packages', "_", str(PROVISION)],
                              env=env, capture_output=True, text=True, timeout=30)


class Provision(unittest.TestCase):
    def test_the_kernel_is_linux_image_and_linux_modules(self):
        p = kernel_packages(["linux-image-" + K, "linux-modules-" + K])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.split(), ["linux-image-" + K, "linux-modules-" + K])

    def test_nothing_named_modules_extra(self):
        self.assertNotIn("modules-extra", PROVISION.read_text())

    def test_a_package_the_archive_lacks_stops_with_its_name_and_the_kernel(self):
        p = kernel_packages(["linux-image-" + K])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("linux-modules-" + K, p.stderr)
        self.assertIn("rig-setup.sh", p.stderr)
        self.assertEqual(p.stdout.strip(), "")

    def test_the_image_missing_stops_too(self):
        p = kernel_packages(["linux-modules-" + K])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("linux-image-" + K, p.stderr)

    def test_the_install_line_takes_the_checked_list(self):
        text = PROVISION.read_text()
        self.assertIn('"${KERNEL_PKGS[@]}"', text)
        self.assertLess(text.index("mapfile -t KERNEL_PKGS < <(kernel_packages)"),
                        text.index('apt-get install -y -q "${KERNEL_PKGS[@]}"'))

    def test_the_install_line_installs_strace_and_unzip(self):
        """The VM step si1probe (docs si1_signin_research.md section 6, R2-L3)
        traces derm's sign-in verbs with strace and never runs apt-get
        itself: without strace in the clean snapshot it exits 78. So the
        one apt-get install line, read across its continuations, names
        strace as a package; and unzip, which the gate's tests of the Mac
        runner run (gate.py installs it in an older snapshot)."""
        lines = PROVISION.read_text().splitlines()
        starts = [i for i, x in enumerate(lines) if x.lstrip().startswith("apt-get install ")]
        self.assertEqual(len(starts), 1, starts)
        i, words = starts[0], []
        while True:
            words += lines[i].rstrip("\\").split()
            if not lines[i].endswith("\\"):
                break
            i += 1
        self.assertIn("strace", words)
        self.assertIn("unzip", words)

    def test_sourcing_runs_nothing_else(self):
        p = kernel_packages(["linux-image-" + K, "linux-modules-" + K])
        self.assertNotIn("provisioned", p.stdout + p.stderr)


# getent as the VM answers: "<db> <key>" lines mapped to an entry; anything
# else is not found (exit 2, as getent(1) says for a missing key).
GETENT = """#!/bin/sh
while IFS='|' read -r k v; do
	[ "$k" = "$1 $2" ] && { echo "$v"; exit 0; }
done <<'T'
%s
T
exit 2
"""
IMAGE = ["passwd 1000|ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash", "group 1000|ubuntu:x:1000:"]


def person_ids(table):
    with tempfile.TemporaryDirectory() as d:
        stub = Path(d) / "getent"
        stub.write_text(GETENT % "\n".join(table))
        stub.chmod(0o755)
        env = dict(os.environ, PATH=d + ":/usr/bin:/bin", HOST_KERNEL=K)
        return subprocess.run(["bash", "-c", 'source "$1"; person_ids_free', "_", str(PROVISION)],
                              env=env, capture_output=True, text=True, timeout=30)


class PersonIds(unittest.TestCase):
    """T2 at 21c5c3c (Tony, 17:44): "useradd: UID 1000 is not unique". The
    image ships its own user at 1000; the test person `tester` is created at
    UID and GID 2000 (derm's installer needs a person's uid >= 1000), after a
    check that both numbers and both names are free."""

    def test_the_images_user_at_1000_is_no_conflict(self):
        p = person_ids(IMAGE)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_a_taken_uid_stops_with_its_entry(self):
        p = person_ids(IMAGE + ["passwd 2000|someone:x:2000:2000::/home/someone:/bin/sh"])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("UID 2000", p.stderr)
        self.assertIn("someone", p.stderr)

    def test_a_taken_gid_stops_with_its_entry(self):
        p = person_ids(IMAGE + ["group 2000|staff2:x:2000:"])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("GID 2000", p.stderr)

    def test_the_name_taken_at_another_uid_stops(self):
        p = person_ids(IMAGE + ["passwd tester|tester:x:1000:1000::/home/tester:/bin/bash"])
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("tester", p.stderr)

    def test_creation_uses_the_checked_numbers_after_the_check(self):
        text = PROVISION.read_text()
        self.assertNotIn("--uid 1000", text)
        check = text.index("person_ids_free ||", text.index("apt-get install"))
        self.assertLess(check, text.index('groupadd --gid "$PERSON_GID"'))
        self.assertLess(text.index('groupadd --gid "$PERSON_GID"'), text.index('useradd --uid "$PERSON_UID"'))
        # Checked once before the long installs as well, so a clash fails fast.
        self.assertLess(text.index("person_ids_free ||"), text.index("apt-get update"))

    def test_the_suite_reads_the_persons_uid_instead_of_assuming_1000(self):
        lib = (REPO / "tests" / "vm" / "lib.sh").read_text()
        self.assertNotIn("/run/user/1000", lib)
        self.assertIn('"XDG_RUNTIME_DIR=/run/user/$(id -u "$PERSON")"', lib)


if __name__ == "__main__":
    unittest.main()
