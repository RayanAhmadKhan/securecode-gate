// Safe look-alikes for JS003 - must produce ZERO findings. Never executed or imported.
const { exec, execFile, spawn } = require("child_process");

function list(dir) {
  execFile("ls", ["-l", dir]);
}

function status() {
  spawn("git", ["status"]);
}

function constantCommand() {
  exec("ls -l"); // fixed command
}

function matchAll(pattern, input) {
  return pattern.exec("prefix-" + input); // RegExp.exec, not child_process
}
