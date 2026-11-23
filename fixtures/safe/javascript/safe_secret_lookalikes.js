// Safe look-alikes for GEN001 - must produce ZERO findings. Never executed or imported.

const apiKey = process.env.API_KEY; // loaded at runtime
const token = "changeme-before-deploying"; // placeholder
const password = "<your-password>"; // placeholder
const apiUrl = "https://api.example.com/v1/items"; // URL without credentials
const sortKey = "createdAtDescending"; // weak name, no digits
const keyName = "settings.theme.primary-color"; // weak name, one character class
const CSRF_HEADER = "X-CSRF-Token"; // name is not secret-like
const headers = { Authorization: `Bearer ${token}` }; // template with substitution
const config = { secretName: "short" }; // too short

module.exports = { apiKey, password, apiUrl, sortKey, keyName, CSRF_HEADER, headers, config };
