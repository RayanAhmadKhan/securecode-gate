// JS003 positives: shell commands built from strings.
// Test fixture only - never executed or imported. `// expect: <RULE>` marks each line the
// engine must report.
import { execSync as run } from "child_process";

const { exec } = require("child_process");
const cp = require("node:child_process");

function ping(host) {
  exec("ping -c 1 " + host); // expect: JS003
}

function archive(name) {
  cp.execSync(`tar czf ${name}.tgz data`); // expect: JS003
}

function list(req) {
  run("ls " + req.query.dir); // expect: JS003
}

function convert(file) {
  const cmd = "convert " + file + " out.png";
  require("child_process").exec(cmd); // expect: JS003
}
