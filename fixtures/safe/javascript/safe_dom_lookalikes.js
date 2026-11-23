// Safe look-alikes for JS002 - must produce ZERO findings. Never executed or imported.

function render(el, name) {
  el.textContent = name;
  el.setAttribute("title", name);
}

function reset(el) {
  el.innerHTML = "";
  el.innerHTML = "<b>Static markup</b>";
  el.innerHTML += "<br>";
}

function banner() {
  document.write("<p>Static notice</p>");
}

function divider(list) {
  list.insertAdjacentHTML("beforeend", "<hr>");
}

function build(parent, text) {
  const item = document.createElement("li");
  item.textContent = text;
  parent.append(item);
}

function renderComment(el, userHtml) {
  el.innerHTML = DOMPurify.sanitize(userHtml); // sanitized with a vetted library
  const clean = sanitizeHtml(userHtml);
  el.insertAdjacentHTML("beforeend", clean);
}
