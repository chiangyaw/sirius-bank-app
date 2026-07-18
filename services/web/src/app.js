// Sirius Bank web UI — talks to the api service via the /api path (nginx proxies it).
const API = "/api";

const $ = (id) => document.getElementById(id);
let currentUser = null;

function money(v) {
  const n = Number(v || 0);
  return n.toLocaleString("en-US", { style: "currency", currency: "USD" });
}

function showAccount(data) {
  $("login-view").classList.add("hidden");
  $("account-view").classList.remove("hidden");
  $("greeting").textContent = `Welcome, ${data.fullName}`;
  $("account-number").textContent = `Account ${data.accountNumber}`;
  $("balance").textContent = money(data.balance);
}

async function refreshBalance() {
  if (!currentUser) return;
  const res = await fetch(`${API}/balance?username=${encodeURIComponent(currentUser)}`);
  const data = await res.json();
  if (data.ok) $("balance").textContent = money(data.balance);
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("username").value.trim();
  const password = $("password").value;
  const body = new URLSearchParams({ username, password });
  const res = await fetch(`${API}/login`, { method: "POST", body });
  const data = await res.json();
  if (data.ok) {
    currentUser = data.username;
    $("login-error").classList.add("hidden");
    showAccount(data);
  } else {
    $("login-error").textContent = data.error || "Login failed";
    $("login-error").classList.remove("hidden");
  }
});

$("transfer-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const amount = $("amount").value;
  const to = $("to").value.trim() || "external";
  const body = new URLSearchParams({ username: currentUser, amount, to });
  const res = await fetch(`${API}/transfer`, { method: "POST", body });
  const data = await res.json();
  if (data.ok) {
    $("transfer-msg").textContent = `Transferred ${money(data.transferred)}. New balance ${money(data.balance)}.`;
    $("balance").textContent = money(data.balance);
  } else {
    $("transfer-msg").textContent = data.error || "Transfer failed";
  }
});

$("logout").addEventListener("click", () => {
  currentUser = null;
  $("account-view").classList.add("hidden");
  $("login-view").classList.remove("hidden");
});

// Refresh balance periodically so the "drain" is visible live during the demo.
setInterval(refreshBalance, 4000);
