"""Tony, 4 Dec 00:00: kdump off, the panic's text kept by pstore instead.
After an unplanned boot the boot record reads systemd-pstore's archive
(/var/lib/systemd/pstore/<id>/<count>/dmesg.txt, systemd src/pstore/pstore.c:
path_join(arg_archivedir, subdir1, subdir2, "dmesg.txt")) and the watcher's
recovery alert names the panic's first line, scrubbed.

Read on the rig at 00:00: efi_pstore loaded and on (pstore_disable N,
CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE not set, backend efi_pstore);
systemd-pstore.service enabled, skipped by ConditionDirectoryNotEmpty with
an empty /sys/fs/pstore: the 23:47 panic left no record. With kdump loaded
the kernel kexecs before it dumps kmsg to pstore (kernel/panic.c: crash
kexec before kmsg_dump unless crash_kexec_post_notifiers; I until the
drill shows a record with kdump off)."""

import json
import os

from helpers import AutoCase, REPO
from autolib import recover, watch
from standins.http import FireServer

DMESG = """Panic#1 Part1
<6>[   41.212000] sysrq: Trigger a crash
<0>[   41.212140] Kernel panic - not syncing: sysrq triggered crash
<4>[   41.212190] CPU: 3 UID: 0 PID: 5120 Comm: tee Not tainted 7.0.0-44-generic #44-Ubuntu
"""


# The rig, 4 Dec 00:15 (systemd 259, efi_pstore on 7.0): the record came as
# parts named dmesg-efi_pstore-<id><part><count>, and systemd-pstore wrote no
# dmesg.txt beside them. Part 01 holds the newest lines, the panic's among them.
PARTS = {"dmesg-efi_pstore-179637211301001": DMESG,
         "dmesg-efi_pstore-179637211302001": "Panic#1 Part2\n<6>[   40.100000] wlp8s0: associated\n"}


class Pstore(AutoCase):
    def parts(self, rid="1796372113", count="001", parts=None):
        d = self.tmp / "pstore" / rid / count
        d.mkdir(parents=True)
        for name, text in (parts or PARTS).items():
            (d / name).write_text(text)
        return self.tmp / "pstore"

    def test_the_rigs_part_files_with_no_dmesg_txt_are_read(self):
        root = self.parts()
        paths, line = recover.pstore_panic(root, [])
        self.assertEqual(line, "Kernel panic - not syncing: sysrq triggered crash")
        self.assertEqual(recover.pstore_panic(root, paths)[1], None)

    def tree(self, text=DMESG, rid="1796371234", count="001"):
        d = self.tmp / "pstore" / rid / count
        d.mkdir(parents=True)
        (d / "dmesg.txt").write_text(text)
        return self.tmp / "pstore"

    def test_the_first_panic_line_is_read_without_its_prefix(self):
        root = self.tree()
        paths, line = recover.pstore_panic(root, [])
        self.assertEqual(line, "Kernel panic - not syncing: sysrq triggered crash")
        self.assertEqual(len(paths), 1)

    def test_a_record_already_seen_is_not_read_again(self):
        root = self.tree()
        paths, _ = recover.pstore_panic(root, [])
        _, line = recover.pstore_panic(root, paths)
        self.assertIsNone(line)

    def test_the_line_is_scrubbed(self):
        root = self.tree(DMESG.replace("sysrq triggered crash", "token sk-ant-oat01-" + "A" * 40))
        _, line = recover.pstore_panic(root, [])
        self.assertNotIn("A" * 40, line)

    def boot(self, pstore):
        rs = self.tmp / "rs"
        rs.mkdir(exist_ok=True)
        self.write_cfg(root_state=str(rs), pstore_dir=str(pstore), bins={"journalctl": "/nonexistent"})
        return recover.boot(recover.load_cfg(), lambda *a, **k: True), rs

    def test_the_boot_report_names_the_panic(self):
        report, rs = self.boot(self.tree())
        self.assertTrue(report["unplanned"])
        self.assertEqual(report["panic"], "Kernel panic - not syncing: sysrq triggered crash")
        self.assertTrue(report["cause"].startswith("kernel panic"))
        again, _ = self.boot(self.tmp / "pstore")
        self.assertNotIn("panic", again)

    def test_the_recovery_alert_names_the_panic(self):
        rs = self.tmp / "rootstate"
        rs.mkdir()
        (rs / "boot-report.json").write_text(json.dumps(
            {"bootId": "b9", "at": "2026-12-04T08:10:20Z", "unplanned": True, "cause": "kernel panic",
             "panic": "Kernel panic - not syncing: sysrq triggered crash", "prevTail": []}))
        os.chmod(rs / "boot-report.json", 0o644)
        self.write_cfg(root_state=str(rs), ci_api="")
        sent = []
        with FireServer() as srv:
            self.secret("fire-token", srv.token)
            self.write_cfg(fire_url=srv.url + "/v1/claude_code/routines/{trigger}/fire")
            watch.run_check(watch.load_cfg(), health=lambda cfg: [], probe=lambda k: False,
                            alert=lambda key, line, **kw: sent.append(line) or True)
        boots = [s for s in sent if "rebooted" in s]
        self.assertEqual(len(boots), 1)
        self.assertIn("Kernel panic - not syncing: sysrq triggered crash", boots[0])
        self.assertLessEqual(len(boots[0]), 200)

    def test_the_boot_record_runs_after_systemd_pstore(self):
        unit = (REPO / "scripts/auto/units/derm-auto-boot.service").read_text()
        self.assertRegex(unit, r"(?m)^After=.*systemd-pstore\.service")
