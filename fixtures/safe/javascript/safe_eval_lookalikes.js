// Safe look-alikes for JS001 - must produce ZERO findings. Never executed or imported.

function parse(text) {
  return JSON.parse(text);
}

function constant() {
  return eval("1 + 1"); // string literal: not attacker-controlled
}

function refreshLater() {
  setTimeout(() => refresh(), 100);
  setTimeout(refresh, 100);
  setInterval(function tick() { refresh(); }, 1000);
}

const poll = () => refresh();
setInterval(poll, 5000);

function refresh() {
  return true;
}

const getGlobal = new Function("return this"); // constant body
