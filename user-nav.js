"use strict";

// Keeps the homepage header in sync with the server-side customer session.
// Always relies on /api/auth/me (HttpOnly cookie) — never stores auth state in localStorage.

(function () {
    const container = document.getElementById("userAuthNav");
    if (!container) return;

    const JUST_LOGGED_IN_KEY = "svsp-user-just-logged-in";

    function notify(message) {
        if (typeof window.showToast === "function") {
            window.showToast(message);
        }
    }

    function shortLabelFromEmail(email) {
        const localPart = String(email || "").split("@")[0] || "Account";
        return localPart.length > 18 ? `${localPart.slice(0, 16)}…` : localPart;
    }

    function renderLoggedOut() {
        container.replaceChildren();
        const link = document.createElement("a");
        link.className = "nav-button";
        link.href = "user-login.html";
        link.textContent = "Login";
        container.appendChild(link);
    }

    function renderLoggedIn(user) {
        const email = String(user.email || "");
        const initial = (email.trim()[0] || "U").toUpperCase();

        container.replaceChildren();

        const wrapper = document.createElement("div");
        wrapper.className = "user-menu";

        const trigger = document.createElement("button");
        trigger.type = "button";
        trigger.className = "user-menu-trigger";
        trigger.setAttribute("aria-haspopup", "menu");
        trigger.setAttribute("aria-expanded", "false");

        const avatar = document.createElement("span");
        avatar.className = "user-avatar";
        avatar.setAttribute("aria-hidden", "true");
        avatar.textContent = initial;

        const label = document.createElement("span");
        label.className = "user-menu-label";
        label.textContent = shortLabelFromEmail(email);

        const chevron = document.createElement("span");
        chevron.className = "user-menu-chevron";
        chevron.setAttribute("aria-hidden", "true");
        chevron.textContent = "▾";

        trigger.append(avatar, label, chevron);

        const dropdown = document.createElement("div");
        dropdown.className = "user-menu-dropdown hidden";
        dropdown.setAttribute("role", "menu");

        const emailCaption = document.createElement("p");
        emailCaption.className = "user-menu-email-label";
        emailCaption.textContent = "Signed in as";

        const emailValue = document.createElement("p");
        emailValue.className = "user-menu-email";
        emailValue.textContent = email;

        const divider = document.createElement("div");
        divider.className = "user-menu-divider";

        const signOutBtn = document.createElement("button");
        signOutBtn.type = "button";
        signOutBtn.className = "user-menu-signout";
        signOutBtn.setAttribute("role", "menuitem");
        signOutBtn.textContent = "Sign out";

        dropdown.append(emailCaption, emailValue, divider, signOutBtn);
        wrapper.append(trigger, dropdown);
        container.appendChild(wrapper);

        function closeMenu() {
            dropdown.classList.add("hidden");
            trigger.setAttribute("aria-expanded", "false");
        }

        function toggleMenu() {
            const isOpen = !dropdown.classList.contains("hidden");
            dropdown.classList.toggle("hidden", isOpen);
            trigger.setAttribute("aria-expanded", String(!isOpen));
        }

        trigger.addEventListener("click", event => {
            event.stopPropagation();
            toggleMenu();
        });

        document.addEventListener("click", event => {
            if (!wrapper.contains(event.target)) {
                closeMenu();
            }
        });

        document.addEventListener("keydown", event => {
            if (event.key === "Escape") {
                closeMenu();
            }
        });

        signOutBtn.addEventListener("click", async () => {
            signOutBtn.disabled = true;
            signOutBtn.textContent = "Signing out...";
            try {
                const response = await fetch("/api/auth/logout", {
                    method: "POST",
                    credentials: "same-origin"
                });
                if (!response.ok) {
                    throw new Error("Logout failed");
                }
                renderLoggedOut();
                notify("Signed out successfully");
            } catch {
                signOutBtn.disabled = false;
                signOutBtn.textContent = "Sign out";
                notify("Could not sign out. Please try again.");
            }
        });
    }

    async function refreshUserNav() {
        try {
            const response = await fetch("/api/auth/me", {
                credentials: "same-origin",
                cache: "no-store"
            });
            if (!response.ok) {
                renderLoggedOut();
                return;
            }
            const data = await response.json();
            if (data && data.authenticated && data.user && data.user.email) {
                renderLoggedIn(data.user);
                try {
                    if (sessionStorage.getItem(JUST_LOGGED_IN_KEY) === "1") {
                        sessionStorage.removeItem(JUST_LOGGED_IN_KEY);
                        notify(`Signed in as ${data.user.email}`);
                    }
                } catch {
                    // Ignore storage errors.
                }
            } else {
                renderLoggedOut();
            }
        } catch {
            renderLoggedOut();
        }
    }

    refreshUserNav();

    // Refresh when returning via browser Back/Forward cache.
    window.addEventListener("pageshow", event => {
        if (event.persisted) {
            refreshUserNav();
        }
    });
})();
