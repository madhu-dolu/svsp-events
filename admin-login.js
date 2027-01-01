// Apply the tab layout even when an older stylesheet is cached.
const loginTabStyle = document.createElement("style");
loginTabStyle.textContent = ".login-tabs{display:grid;grid-template-columns:1fr 1fr;border-bottom:1px solid rgba(23,32,51,.18);margin:20px 0 24px}.login-tab{border:0;background:transparent;color:#435064;padding:13px 10px;cursor:pointer;font:inherit;font-weight:700}.login-tab.active{color:#c7834b;border-bottom:3px solid #c7834b}";
document.head.appendChild(loginTabStyle);

// Update the visible title when the visitor chooses User or Admin login.
document.querySelectorAll("[data-login-type]").forEach(tab => tab.addEventListener("click", () => {
  document.querySelectorAll("[data-login-type]").forEach(item => item.classList.remove("active"));
  tab.classList.add("active");
  const isAdmin = tab.dataset.loginType === "admin";
  document.getElementById("loginTitle").textContent = isAdmin ? "Admin Login" : "User Login";
  document.getElementById("loginDescription").textContent = isAdmin ? "Log in to manage products and prices." : "Log in to view your bookings and send requests.";
}));

// Submit the shared login form to the Cloudflare Worker API.
document.getElementById("loginForm").addEventListener("submit", async event => {
  event.preventDefault();
  const error = document.getElementById("error");
  error.textContent = "";
  const identity = document.getElementById("identity").value.trim();
  const password = document.getElementById("password").value;
  try {
    const response = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ identity, password }) });
    if (!response.ok) { const result = await response.json().catch(() => ({})); error.textContent = response.status === 404 ? "This account is not registered. Please create an account first." : (result.error || "The password is incorrect."); return; }
    const result = await response.json();
    window.location.href = result.role === "owner" ? "admin.html" : "customer.html";
  } catch (requestError) {
    error.textContent = "The login service is not available yet";
  }
});
