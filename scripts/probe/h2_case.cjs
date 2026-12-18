// Throwaway probe (G2b H2 settling run). Never merged. The node form of
// h2_case.sh: the control is spawned as Pi's bash tool spawns its shell
// (bash -c, detached: true, so its own session), then 10 spawnSync of
// /usr/bin/true 0.3 s apart once "go" exists.
const { spawn, spawnSync } = require("child_process");
const fs = require("fs");
const d = process.argv[2];
const nap = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const CTL = 'while [ ! -e "$1/go" ]; do sleep 0.1; done; for i in 1 2 3 4 5 6 7 8 9 10; do /usr/bin/true; sleep 0.3; done';
const c = spawn("/bin/bash", ["-c", CTL, "_", d], { detached: true, stdio: "ignore" });
fs.writeFileSync(d + "/ctl", String(c.pid) + "\n");
fs.writeFileSync(d + "/pid.new", String(process.pid) + "\n");
fs.renameSync(d + "/pid.new", d + "/pid");
while (!fs.existsSync(d + "/go")) nap(100);
for (let i = 0; i < 10; i++) { spawnSync("/usr/bin/true"); nap(300); }
if (c.exitCode === null) c.on("exit", () => process.exit(0));
