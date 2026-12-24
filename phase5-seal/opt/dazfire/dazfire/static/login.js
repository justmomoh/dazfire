"use strict";
// Dazfire login. Rendered with textContent only, like the dashboard.
const form = document.getElementById("login-form");
const msg = document.getElementById("login-msg");
const btn = document.getElementById("login-btn");

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  btn.disabled = true;
  msg.classList.add("hidden");
  try {
    const r = await fetch("/api/login", {
      method: "POST", cache: "no-store", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Dazfire-Request": "1" },
      body: JSON.stringify({ password: document.getElementById("password").value }),
    });
    let data = {};
    try { data = await r.json(); } catch (e) { /* non-JSON */ }
    if (r.ok) { location.replace("/" + (/^#\/[\w\/:%.-]*$/.test(location.hash) ? location.hash : "")); return; }
    msg.textContent = data.error || ("Login failed (HTTP " + r.status + ")");
  } catch (e) {
    msg.textContent = "Can't reach Dazfire: " + e.message;
  }
  msg.classList.remove("hidden");
  document.getElementById("password").select();
  btn.disabled = false;
});
