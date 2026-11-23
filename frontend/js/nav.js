// Shared header/navigation and page bootstrap.
// Links are shown or hidden by role for convenience only; the server enforces every permission.

import { friendlyMessage, logout, me } from "./api.js";
import { el, replace, showMessage } from "./dom.js";

const ALL_ROLES = ["admin", "analyst", "viewer"];

const LINKS = [
  { href: "dashboard.html", label: "Dashboard", roles: ALL_ROLES },
  { href: "upload.html", label: "Upload", roles: ["admin", "analyst"] },
  { href: "admin.html", label: "Admin", roles: ["admin"] },
];

function currentPage() {
  const page = window.location.pathname.split("/").pop();
  return page || "index.html";
}

export function renderNav(user) {
  const header = document.getElementById("site-header");
  if (!header) {
    return;
  }
  header.className = "site-header";

  const page = currentPage();
  const links = LINKS.filter((link) => link.roles.includes(user.role)).map((link) =>
    el(
      "li",
      {},
      el("a", { href: link.href, "aria-current": link.href === page ? "page" : null }, link.label),
    ),
  );

  const logoutButton = el("button", { type: "button", class: "btn btn-small btn-header" }, "Sign out");
  logoutButton.addEventListener("click", async () => {
    logoutButton.disabled = true;
    try {
      await logout();
    } catch {
      // Even if the server call fails, leave the page; the session will expire on its own.
    }
    window.location.replace("index.html");
  });

  replace(
    header,
    el(
      "div",
      { class: "inner" },
      el("a", { class: "brand", href: "dashboard.html" }, "SecureCode Gate"),
      el("nav", { "aria-label": "Main" }, el("ul", { class: "nav-links" }, links)),
      el(
        "div",
        { class: "user-area" },
        el("span", {}, el("span", { class: "visually-hidden" }, "Signed in as "), user.username),
        el("span", { class: "role-badge", title: "Your role" }, user.role),
        logoutButton,
      ),
    ),
  );
}

/**
 * Run at the top of every logged-in page.
 * - Not logged in  -> redirect to the login page.
 * - Role not in `allowedRoles` -> show a permission message instead of the page content.
 * Returns the user, or null when the page should not continue.
 */
export async function initPage({ allowedRoles = ALL_ROLES, deniedTitle = "Access denied", deniedMessage = null } = {}) {
  const main = document.getElementById("main");
  let user;
  try {
    user = await me();
  } catch (error) {
    if (error.code === "AUTH_REQUIRED") {
      window.location.replace("index.html");
      return null;
    }
    if (main) {
      showMessage(main, "error", friendlyMessage(error), error.code);
    }
    return null;
  }

  renderNav(user);

  if (!allowedRoles.includes(user.role)) {
    if (main) {
      replace(
        main,
        el("h1", {}, deniedTitle),
        el(
          "div",
          { class: "alert alert-warning", role: "status" },
          deniedMessage || `Your role (${user.role}) can't use this page.`,
          " ",
          el("a", { href: "dashboard.html" }, "Go to the scan history"),
        ),
      );
    }
    return null;
  }
  return user;
}
