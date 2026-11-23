// JS002 positives: HTML injection sinks.
// Test fixture only - never executed or imported. `// expect: <RULE>` marks each line the
// engine must report.

function render(el, name) {
  el.innerHTML = "<b>" + name + "</b>"; // expect: JS002
}

function show(comment) {
  document.getElementById("c").innerHTML = comment; // expect: JS002
}

function replaceAll(el) {
  el.outerHTML = `<div>${location.hash}</div>`; // expect: JS002
}

function legacy(msg) {
  document.write(msg); // expect: JS002
}

function append(list, item) {
  list.insertAdjacentHTML("beforeend", "<li>" + item + "</li>"); // expect: JS002
}

function grow(el, extra) {
  el.innerHTML += extra; // expect: JS002
}
