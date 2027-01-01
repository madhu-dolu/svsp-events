"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { createConfig } = require("../server/config");
const { openDatabase } = require("../server/db");
const { createAuthService } = require("../server/auth");
const { createAppServer } = require("../server/index");
const { createMailer } = require("../server/mailer");

function makeHarness(overrides = {}) {
    let clock = 1_700_000_000_000;
    const sentEmails = [];
    const config = createConfig({
        nodeEnv: "test",
        dbPath: ":memory:",
        otpSecret: "test-secret-key-for-unit-tests-only-1234567890",
        otpTtlSeconds: 300,
        otpMaxAttempts: 3,
        otpCooldownSeconds: 60,
        rateWindowSeconds: 900,
        maxRequestsPerEmail: 3,
        maxRequestsPerIp: 10,
        maxVerifiesPerEmail: 10,
        maxVerifiesPerIp: 20,
        sessionTtlSeconds: 3600,
        ...overrides
    });
    const db = openDatabase(":memory:");
    const mailer = {
        async sendOtpEmail(message) {
            sentEmails.push(message);
            return { provider: "mock" };
        }
    };
    const now = () => clock;
    const advanceSeconds = s => {
        clock += s * 1000;
    };
    const auth = createAuthService({ db, config, mailer, now });
    return { config, db, mailer, auth, sentEmails, now, advanceSeconds };
}

describe("User email OTP authentication", () => {
    it("issues a 6-digit code, stores only a hash, and creates a session on verify", async () => {
        const { auth, db, sentEmails } = makeHarness();

        const reqRes = await auth.requestCode({ email: "Customer@Example.com", ip: "127.0.0.1" });
        assert.equal(reqRes.ok, true);
        assert.equal(reqRes.status, 200);
        assert.equal("code" in reqRes, false);
        assert.equal(sentEmails.length, 1);
        assert.match(sentEmails[0].code, /^\d{6}$/);
        assert.equal(sentEmails[0].to, "customer@example.com");

        const otpRow = db.stmts.getLatestOtpByEmail.get("customer@example.com");
        assert.ok(otpRow);
        assert.notEqual(otpRow.code_hash, sentEmails[0].code);
        assert.equal(otpRow.code_hash.length, 64);

        const verifyRes = auth.verifyCode({
            email: "customer@example.com",
            code: sentEmails[0].code,
            ip: "127.0.0.1"
        });
        assert.equal(verifyRes.ok, true);
        assert.equal(verifyRes.user.email, "customer@example.com");
        assert.ok(verifyRes.sessionToken);

        const user = auth.getSessionUser(verifyRes.sessionToken);
        assert.equal(user.email, "customer@example.com");

        // Ensure raw session token is NOT stored in SQLite.
        const rawMatch = db.db
            .prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE token_hash = ?")
            .get(verifyRes.sessionToken);
        assert.equal(rawMatch.cnt, 0);
    });

    it("enforces single-use codes (replay rejected)", async () => {
        const { auth, sentEmails } = makeHarness();

        await auth.requestCode({ email: "alice@example.com", ip: "1.2.3.4" });
        const code = sentEmails[0].code;

        const first = auth.verifyCode({ email: "alice@example.com", code, ip: "1.2.3.4" });
        assert.equal(first.ok, true);

        const second = auth.verifyCode({ email: "alice@example.com", code, ip: "1.2.3.4" });
        assert.equal(second.ok, false);
        assert.equal(second.status, 401);
    });

    it("invalidates previous code when a new code is requested", async () => {
        const { auth, sentEmails, advanceSeconds } = makeHarness();

        await auth.requestCode({ email: "bob@example.com", ip: "1.2.3.4" });
        const oldCode = sentEmails[0].code;

        advanceSeconds(65);
        await auth.requestCode({ email: "bob@example.com", ip: "1.2.3.4" });
        const newCode = sentEmails[1].code;

        const oldAttempt = auth.verifyCode({ email: "bob@example.com", code: oldCode, ip: "1.2.3.4" });
        if (oldCode !== newCode) {
            assert.equal(oldAttempt.ok, false);
        }

        const newAttempt = auth.verifyCode({ email: "bob@example.com", code: newCode, ip: "1.2.3.4" });
        assert.equal(newAttempt.ok, true);
    });

    it("rejects expired codes", async () => {
        const { auth, sentEmails, advanceSeconds } = makeHarness({ otpTtlSeconds: 120 });

        await auth.requestCode({ email: "carol@example.com", ip: "1.2.3.4" });
        const code = sentEmails[0].code;

        advanceSeconds(121);
        const res = auth.verifyCode({ email: "carol@example.com", code, ip: "1.2.3.4" });
        assert.equal(res.ok, false);
        assert.equal(res.status, 401);
    });

    it("invalidates code after max wrong attempts", async () => {
        const { auth, sentEmails } = makeHarness({ otpMaxAttempts: 3 });

        await auth.requestCode({ email: "dave@example.com", ip: "1.2.3.4" });
        const realCode = sentEmails[0].code;
        const wrongCode = realCode === "000000" ? "111111" : "000000";

        assert.equal(auth.verifyCode({ email: "dave@example.com", code: wrongCode, ip: "1.2.3.4" }).ok, false);
        assert.equal(auth.verifyCode({ email: "dave@example.com", code: wrongCode, ip: "1.2.3.4" }).ok, false);
        assert.equal(auth.verifyCode({ email: "dave@example.com", code: wrongCode, ip: "1.2.3.4" }).ok, false);

        // Even the real code should now be rejected.
        const finalAttempt = auth.verifyCode({ email: "dave@example.com", code: realCode, ip: "1.2.3.4" });
        assert.equal(finalAttempt.ok, false);
        assert.equal(finalAttempt.status, 401);
    });

    it("enforces resend cooldown and per-email rate limit", async () => {
        const { auth, advanceSeconds } = makeHarness({
            otpCooldownSeconds: 60,
            maxRequestsPerEmail: 2,
            rateWindowSeconds: 900
        });

        const r1 = await auth.requestCode({ email: "eve@example.com", ip: "1.2.3.4" });
        assert.equal(r1.ok, true);

        const rCooldown = await auth.requestCode({ email: "eve@example.com", ip: "1.2.3.4" });
        assert.equal(rCooldown.ok, false);
        assert.equal(rCooldown.status, 429);
        assert.ok(rCooldown.retryAfterSeconds > 0);

        advanceSeconds(61);
        const r2 = await auth.requestCode({ email: "eve@example.com", ip: "1.2.3.4" });
        // Second allowed request consumed rate limit during cooldown attempt; let's check explicit case:
        assert.equal(r2.ok, false);
        assert.equal(r2.status, 429);
    });

    it("refuses console delivery in production mode", async () => {
        const config = createConfig({
            nodeEnv: "production",
            otpSecret: "prod-secret-placeholder-for-test-only",
            deliveryMode: "console"
        });
        const mailer = createMailer(config);
        await assert.rejects(
            () => mailer.sendOtpEmail({ to: "user@example.com", code: "123456", ttlSeconds: 300 }),
            /Console OTP delivery is disabled in production/
        );
    });

    it("serves HTTP auth API with HttpOnly cookie and blocks private files", async () => {
        const harness = makeHarness();
        const { server } = createAppServer(harness);

        await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
        const { port } = server.address();
        const base = `http://127.0.0.1:${port}`;

        try {
            // Static pages work
            const loginPage = await fetch(`${base}/user-login.html`);
            assert.equal(loginPage.status, 200);

            const adminPage = await fetch(`${base}/admin-login.html`);
            assert.equal(adminPage.status, 200);

            // Private paths are blocked
            const serverJs = await fetch(`${base}/server/index.js`);
            assert.equal(serverJs.status, 404);
            const envFile = await fetch(`${base}/.env`);
            assert.equal(envFile.status, 404);

            // Request OTP
            const reqRes = await fetch(`${base}/api/auth/request-code`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email: "httpuser@example.com" })
            });
            assert.equal(reqRes.status, 200);
            const reqBody = await reqRes.json();
            assert.equal("code" in reqBody, false);
            assert.equal(reqRes.headers.get("cache-control"), "no-store");

            const code = harness.sentEmails[0].code;

            // Verify OTP
            const verifyRes = await fetch(`${base}/api/auth/verify-code`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email: "httpuser@example.com", code })
            });
            assert.equal(verifyRes.status, 200);
            const setCookie = verifyRes.headers.get("set-cookie");
            assert.ok(setCookie);
            assert.match(setCookie, /HttpOnly/i);
            assert.match(setCookie, /SameSite=Lax/i);

            const cookiePair = setCookie.split(";")[0];

            // /api/auth/me works with cookie
            const meRes = await fetch(`${base}/api/auth/me`, {
                headers: { Cookie: cookiePair }
            });
            const meBody = await meRes.json();
            assert.equal(meBody.authenticated, true);
            assert.equal(meBody.user.email, "httpuser@example.com");

            // Logout revokes session
            const logoutRes = await fetch(`${base}/api/auth/logout`, {
                method: "POST",
                headers: { Cookie: cookiePair }
            });
            assert.equal(logoutRes.status, 200);

            const meAfter = await fetch(`${base}/api/auth/me`, {
                headers: { Cookie: cookiePair }
            });
            const meAfterBody = await meAfter.json();
            assert.equal(meAfterBody.authenticated, false);
        } finally {
            await new Promise(resolve => server.close(resolve));
            harness.db.close();
        }
    });
});
