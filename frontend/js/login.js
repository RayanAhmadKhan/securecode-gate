// Login page. Already-signed-in users go straight to the dashboard.

import { friendlyMessage, login, me } from "./api.js";
import { clearMessage, showMessage } from "./dom.js";

const form = document.getElementById("login-form");
const username = document.getElementById("username");
const password = document.getElementById("password");
const button = document.getElementById("login-button");
const message = document.getElementById("login-message");

function markInvalid(input, invalid) {
  if (invalid) {
    input.setAttribute("aria-invalid", "true");
  } else {
    input.removeAttribute("aria-invalid");
  }
}

async function redirectIfLoggedIn() {
  try {
    await me();
    window.location.replace("dashboard.html");
  } catch {
    username.focus(); // not logged in: stay here
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearMessage(message);

  const name = username.value.trim();
  const secret = password.value;
  markInvalid(username, !name);
  markInvalid(password, !secret);
  if (!name || !secret) {
    showMessage(message, "error", "Please enter your username and password.");
    (name ? password : username).focus();
    return;
  }

  button.disabled = true;
  button.textContent = "Signing in…";
  try {
    await login(name, secret);
    window.location.replace("dashboard.html");
  } catch (error) {
    password.value = "";
    showMessage(message, "error", friendlyMessage(error), error.code);
    password.focus();
  } finally {
    button.disabled = false;
    button.textContent = "Sign in";
  }
});

redirectIfLoggedIn();
