// Fetch wrapper for the SecureCode Gate API.
//
// Security notes:
// - The session cookie is HttpOnly, so JavaScript never sees it; `credentials: "same-origin"`
//   lets the browser send it.
// - The CSRF token is kept in memory only (never localStorage) and sent as X-CSRF-Token on
//   every POST/PUT/PATCH/DELETE. It comes from /api/auth/login or /api/auth/me.
// - Everything here is convenience. The server enforces authentication, roles, CSRF and limits.

// Development only: when true, endpoints that still answer 501 NOT_IMPLEMENTED return sample
// data from mocks.js so the UI can be built before the backend. Must stay false in commits.
export const MOCK_MODE = false;

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const CSRF_HEADER = "X-CSRF-Token";

// Stable error codes from docs/contracts.md -> what we show to people.
const MESSAGES = {
  AUTH_REQUIRED: "Your session has ended. Please sign in again.",
  INVALID_CREDENTIALS: "Incorrect username or password.",
  // True for a lockout after wrong passwords and for an admin-disabled account (never says which).
  ACCOUNT_LOCKED: "This account is locked. Try again later, or ask an administrator.",
  FORBIDDEN: "You don't have permission to do that.",
  CSRF_FAILED: "Your session security token expired. Reload the page and try again.",
  RATE_LIMITED: "Too many attempts. Please wait a moment and try again.",
  NOT_FOUND: "We couldn't find what you were looking for.",
  VALIDATION_ERROR: "Some of the information you entered isn't valid. Please check it and try again.",
  UPLOAD_NOT_ZIP: "That file isn't a ZIP archive. Please upload a .zip file.",
  UPLOAD_TOO_LARGE: "The file is too large. ZIPs must be 10 MB or less (50 MB uncompressed).",
  ZIP_BOMB_SUSPECTED: "The ZIP was rejected because it expands to a suspiciously large size (possible zip bomb).",
  ZIP_PATH_TRAVERSAL: "The ZIP was rejected because it contains unsafe file paths (like ../ or absolute paths).",
  ZIP_SYMLINK: "The ZIP was rejected because it contains symbolic links.",
  ZIP_TOO_MANY_FILES: "The ZIP contains too many files (the limit is 2,000).",
  ZIP_CORRUPT: "The ZIP file is damaged and couldn't be read.",
  NO_SUPPORTED_FILES: "The ZIP has no Python or JavaScript files to scan (.py, .js, .mjs, .cjs).",
  INTERNAL_ERROR: "Something went wrong on the server. Please try again later.",
  NOT_IMPLEMENTED: "This feature isn't available yet.",
  NETWORK_ERROR: "Couldn't reach the server. Check your connection and try again.",
};

export class ApiError extends Error {
  constructor(status, code, serverMessage = "", retryAfter = null) {
    super(MESSAGES[code] || serverMessage || "Something went wrong. Please try again.");
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.serverMessage = serverMessage || "";
  }
}

/**
 * Like friendlyMessage, but for VALIDATION_ERROR show the server's own text ("That username is
 * already taken.", "This finding is already suppressed."). Those messages name the problem
 * without echoing input values, so they are safe to show and more useful than the generic text.
 */
export function detailedMessage(error) {
  if (error instanceof ApiError && error.code === "VALIDATION_ERROR" && error.serverMessage) {
    return error.serverMessage;
  }
  return friendlyMessage(error);
}

/** User-facing text for a stable error code (e.g. a scan's stored error_code). */
export function messageForCode(code) {
  return MESSAGES[code] || "The request could not be processed.";
}

/** User-facing text for any error thrown by this module (or anything else). */
export function friendlyMessage(error) {
  if (!(error instanceof ApiError)) {
    return MESSAGES.INTERNAL_ERROR;
  }
  if (error.code === "RATE_LIMITED" && error.retryAfter) {
    return `Too many attempts. Please wait ${error.retryAfter} seconds and try again.`;
  }
  return error.message;
}

let csrfToken = null;
let currentUser = null;

async function readBody(response) {
  if (response.status === 204) {
    return null;
  }
  const type = response.headers.get("Content-Type") || "";
  if (!type.includes("application/json")) {
    return null;
  }
  try {
    return await response.json();
  } catch {
    return null;
  }
}

async function ensureCsrfToken() {
  if (!csrfToken) {
    await me({ refresh: true });
  }
  return csrfToken;
}

/**
 * Send a request to the API.
 * @param {string} method  HTTP method
 * @param {string} path    path starting with /api/
 * @param {{json?: any, body?: BodyInit, retry?: boolean}} options
 *   json: serialised as JSON; body: sent as-is (e.g. FormData for uploads)
 */
export async function request(method, path, { json, body, retry = true } = {}) {
  const upper = method.toUpperCase();
  const headers = { Accept: "application/json" };
  let payload = body;
  if (json !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(json);
  }
  if (UNSAFE_METHODS.has(upper) && path !== "/api/auth/login") {
    const token = await ensureCsrfToken();
    if (token) {
      headers[CSRF_HEADER] = token;
    }
  }

  let response;
  try {
    response = await fetch(path, {
      method: upper,
      headers,
      body: payload,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR");
  }

  const data = await readBody(response);
  if (response.ok) {
    return data;
  }

  const code = data?.error?.code || (response.status >= 500 ? "INTERNAL_ERROR" : "UNKNOWN_ERROR");

  if (code === "CSRF_FAILED" && retry) {
    // The token may have rotated (e.g. re-login in another tab): fetch a fresh one, retry once.
    csrfToken = null;
    return request(method, path, { json, body, retry: false });
  }
  if (code === "NOT_IMPLEMENTED" && MOCK_MODE) {
    const { mockResponse } = await import("./mocks.js");
    const mock = mockResponse(upper, path);
    if (mock !== undefined) {
      return mock;
    }
  }
  if (code === "AUTH_REQUIRED") {
    csrfToken = null;
    currentUser = null;
  }
  throw new ApiError(response.status, code, data?.error?.message, response.headers.get("Retry-After"));
}

export const api = {
  get: (path) => request("GET", path),
  post: (path, json) => request("POST", path, { json }),
  put: (path, json) => request("PUT", path, { json }),
  del: (path) => request("DELETE", path),
  upload: (path, formData) => request("POST", path, { body: formData }),
};

/**
 * GET a file (report export). Returns {blob, disposition}; errors become ApiError like request().
 * A fetch + Blob (instead of a plain link) lets the page show a friendly message on 403/404/422
 * rather than navigating to a raw JSON error.
 */
export async function download(path) {
  let response;
  try {
    response = await fetch(path, { method: "GET", credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR");
  }
  if (!response.ok) {
    const data = await readBody(response);
    const code = data?.error?.code || (response.status >= 500 ? "INTERNAL_ERROR" : "UNKNOWN_ERROR");
    if (code === "AUTH_REQUIRED") {
      csrfToken = null;
      currentUser = null;
    }
    throw new ApiError(response.status, code, data?.error?.message, response.headers.get("Retry-After"));
  }
  return { blob: await response.blob(), disposition: response.headers.get("Content-Disposition") || "" };
}

/** The logged-in user ({id, username, role}); throws ApiError AUTH_REQUIRED if not logged in. */
export async function me({ refresh = false } = {}) {
  if (currentUser && !refresh) {
    return currentUser;
  }
  const data = await request("GET", "/api/auth/me");
  csrfToken = data.csrf_token;
  currentUser = data.user;
  return currentUser;
}

export async function login(username, password) {
  const data = await request("POST", "/api/auth/login", { json: { username, password } });
  csrfToken = data.csrf_token;
  currentUser = data.user;
  return currentUser;
}

export async function logout() {
  try {
    await request("POST", "/api/auth/logout");
  } finally {
    csrfToken = null;
    currentUser = null;
  }
}
