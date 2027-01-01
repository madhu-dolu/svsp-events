// Add simple User and Admin login tabs above the shared login form.
const loginHeading = document.querySelector(".admin-login-card h1");
const loginDescription = document.querySelector(".admin-login-card h1 + p");
const loginTabs = document.createElement("div");
loginTabs.className = "login-tabs";
loginTabs.innerHTML = '<button type="button" class="login-tab active">User Login</button><button type="button" class="login-tab">Admin Login</button>';
loginHeading.after(loginTabs);
loginTabs.querySelectorAll(".login-tab").forEach((tab, index) => tab.addEventListener("click", () => {
  loginTabs.querySelectorAll(".login-tab").forEach(item => item.classList.remove("active"));
  tab.classList.add("active");
  loginHeading.textContent = index === 0 ? "User Login" : "Admin Login";
  loginDescription.textContent = index === 0 ? "Log in to view your bookings and send requests." : "Log in to manage products and prices.";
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

