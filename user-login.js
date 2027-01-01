"use strict";

// Customer / user email OTP login client.
// No codes, secrets, or verification logic live in this file;
// everything is generated, hashed, rate-limited, and verified on the server.

const emailForm = document.getElementById("emailForm");
const codeForm = document.getElementById("codeForm");
const signedInPanel = document.getElementById("signedInPanel");

const userEmailInput = document.getElementById("userEmail");
const otpCodeInput = document.getElementById("otpCode");
const sentToEmail = document.getElementById("sentToEmail");
const codeExpiryMinutes = document.getElementById("codeExpiryMinutes");
const signedInEmail = document.getElementById("signedInEmail");

const sendCodeButton = document.getElementById("sendCodeButton");
const verifyCodeButton = document.getElementById("verifyCodeButton");
const resendCodeButton = document.getElementById("resendCodeButton");
const changeEmailButton = document.getElementById("changeEmailButton");
const logoutButton = document.getElementById("logoutButton");

const loginStatus = document.getElementById("loginStatus");
const loginError = document.getElementById("loginError");

let activeEmail = "";
let resendTimer = null;

function setFeedback({ status = "", error = "" }) {
    loginStatus.textContent = status;
    loginError.textContent = error;
}

function showView(view) {
    emailForm.classList.toggle("hidden", view !== "email");
    codeForm.classList.toggle("hidden", view !== "code");
    signedInPanel.classList.toggle("hidden", view !== "signed-in");
}

function startResendCooldown(seconds) {
    clearInterval(resendTimer);
    let remaining = Math.max(0, Math.ceil(Number(seconds) || 0));

    if (remaining <= 0) {
        resendCodeButton.disabled = false;
        resendCodeButton.textContent = "Resend code";
        return;
    }

    resendCodeButton.disabled = true;
    resendCodeButton.textContent = `Resend code (${remaining}s)`;

    resendTimer = setInterval(() => {
        remaining -= 1;
        if (remaining <= 0) {
            clearInterval(resendTimer);
            resendCodeButton.disabled = false;
            resendCodeButton.textContent = "Resend code";
        } else {
            resendCodeButton.textContent = `Resend code (${remaining}s)`;
        }
    }, 1000);
}

async function postJson(url, body) {
    const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(body)
    });
    const data = await response.json().catch(() => ({}));
    return { response, data };
}

async function requestLoginCode(email) {
    setFeedback({ status: "Sending login code..." });
    sendCodeButton.disabled = true;
    resendCodeButton.disabled = true;

    try {
        const { response, data } = await postJson("/api/auth/request-code", { email });
        if (!response.ok) {
            const retryAfter = Number(response.headers.get("Retry-After")) || 0;
            if (retryAfter > 0 && !codeForm.classList.contains("hidden")) {
                startResendCooldown(retryAfter);
            }
            setFeedback({ error: data.error || "Could not send login code." });
            return;
        }

        activeEmail = email;
        sentToEmail.textContent = email;
        codeExpiryMinutes.textContent = String(
            Math.max(1, Math.round((Number(data.expiresInSeconds) || 300) / 60))
        );
        otpCodeInput.value = "";
        showView("code");
        otpCodeInput.focus();
        setFeedback({
            status: data.message || "Check your email for a 6-digit login code."
        });
        startResendCooldown(data.resendAfterSeconds || 60);
    } catch {
        setFeedback({
            error: "Cannot reach the login server. Make sure the server is running."
        });
    } finally {
        sendCodeButton.disabled = false;
    }
}

async function checkSession() {
    try {
        const response = await fetch("/api/auth/me", { credentials: "same-origin" });
        if (!response.ok) return;
        const data = await response.json();
        if (data.authenticated && data.user && data.user.email) {
            signedInEmail.textContent = data.user.email;
            showView("signed-in");
            setFeedback({});
        }
    } catch {
        // Leave the email login form visible if server is unreachable.
    }
}

emailForm.addEventListener("submit", event => {
    event.preventDefault();
    const email = userEmailInput.value.trim().toLowerCase();
    if (!email) return;
    requestLoginCode(email);
});

codeForm.addEventListener("submit", async event => {
    event.preventDefault();
    const code = otpCodeInput.value.replace(/\D/g, "").trim();
    if (code.length !== 6) {
        setFeedback({ error: "Please enter the full 6-digit code." });
        return;
    }

    setFeedback({ status: "Verifying code..." });
    verifyCodeButton.disabled = true;

    try {
        const { response, data } = await postJson("/api/auth/verify-code", {
            email: activeEmail,
            code
        });
        if (!response.ok) {
            setFeedback({ error: data.error || "Invalid or expired code." });
            return;
        }

        clearInterval(resendTimer);
        try {
            sessionStorage.setItem("svsp-user-just-logged-in", "1");
        } catch {
            // Ignore storage errors (e.g., private browsing restrictions).
        }
        setFeedback({ status: "Signed in! Redirecting to homepage..." });
        window.location.replace("index.html");
        return;
    } catch {
        setFeedback({
            error: "Cannot reach the login server. Make sure the server is running."
        });
    } finally {
        verifyCodeButton.disabled = false;
    }
});

resendCodeButton.addEventListener("click", () => {
    if (activeEmail) requestLoginCode(activeEmail);
});

changeEmailButton.addEventListener("click", () => {
    clearInterval(resendTimer);
    otpCodeInput.value = "";
    showView("email");
    setFeedback({});
    userEmailInput.focus();
});

logoutButton.addEventListener("click", async () => {
    logoutButton.disabled = true;
    try {
        await postJson("/api/auth/logout", {});
        activeEmail = "";
        otpCodeInput.value = "";
        showView("email");
        setFeedback({ status: "You have signed out." });
    } catch {
        setFeedback({ error: "Could not sign out right now." });
    } finally {
        logoutButton.disabled = false;
    }
});

otpCodeInput.addEventListener("input", () => {
    otpCodeInput.value = otpCodeInput.value.replace(/\D/g, "").slice(0, 6);
});

checkSession();
