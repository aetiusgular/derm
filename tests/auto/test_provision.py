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

    def test_sourcing_runs_nothing_else(self):
        p = kernel_packages(["linux-image-" + K, "linux-modules-" + K])
        self.assertNotIn("provisioned", p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
