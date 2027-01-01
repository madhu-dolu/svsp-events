"use strict";

const crypto = require("node:crypto");

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const CODE_PATTERN = /^\d{6}$/;

function normalizeEmail(raw) {
    if (typeof raw !== "string") return "";
    return raw.trim().toLowerCase();
}

function isValidEmail(email) {
    return email.length > 3 && email.length <= 254 && EMAIL_PATTERN.test(email);
}

function generateOtpCode() {
    return crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
}

function hashOtp(email, code, salt, secret) {
    return crypto
        .createHmac("sha256", secret)
        .update(`${email}:${salt}:${code}`)
        .digest("hex");
}

function hashToken(token) {
    return crypto.createHash("sha256").update(token).digest("hex");
}

function safeHexEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const bufA = Buffer.from(a, "hex");
    const bufB = Buffer.from(b, "hex");
    if (bufA.length !== bufB.length || bufA.length === 0) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

function hashKeyPart(value, secret) {
    return crypto.createHmac("sha256", secret).update(String(value)).digest("hex").slice(0, 24);
}

function createAuthService({ db, config, mailer, now = () => Date.now() }) {
    const windowMs = config.rateWindowSeconds * 1000;
    const cooldownMs = config.otpCooldownSeconds * 1000;
    const otpTtlMs = config.otpTtlSeconds * 1000;
    const sessionTtlMs = config.sessionTtlSeconds * 1000;

    async function requestCode({ email: rawEmail, ip = "unknown" }) {
        const currentTime = now();
        db.runCleanup(currentTime);

        const email = normalizeEmail(rawEmail);
        if (!isValidEmail(email)) {
            return {
                ok: false,
                status: 400,
                error: "Please enter a valid email address."
            };
        }

        const ipKey = `otp:ip:${hashKeyPart(ip, config.otpSecret)}`;
        const ipLimit = db.consumeRateLimit(ipKey, config.maxRequestsPerIp, windowMs, currentTime);
        if (!ipLimit.allowed) {
            return {
                ok: false,
                status: 429,
                retryAfterSeconds: ipLimit.retryAfterSeconds,
                error: "Too many code requests. Please try again later."
            };
        }

        const emailKey = `otp:email:${hashKeyPart(email, config.otpSecret)}`;
        const emailLimit = db.consumeRateLimit(
            emailKey,
            config.maxRequestsPerEmail,
            windowMs,
            currentTime
        );
        if (!emailLimit.allowed) {
            return {
                ok: false,
                status: 429,
                retryAfterSeconds: emailLimit.retryAfterSeconds,
                error: "Too many code requests for this email. Please try again later."
            };
        }

        const latest = db.stmts.getLatestOtpByEmail.get(email);
        if (latest && currentTime - latest.created_at < cooldownMs) {
            const waitSeconds = Math.max(
                1,
                Math.ceil((cooldownMs - (currentTime - latest.created_at)) / 1000)
            );
            return {
                ok: false,
                status: 429,
                retryAfterSeconds: waitSeconds,
                error: `Please wait ${waitSeconds} seconds before requesting a new code.`
            };
        }

        const code = generateOtpCode();
        const salt = crypto.randomBytes(16).toString("hex");
        const codeHash = hashOtp(email, code, salt, config.otpSecret);
        const expiresAt = currentTime + otpTtlMs;

        // Invalidate any previous unused codes for this email before issuing the new one.
        db.stmts.invalidateOpenOtpsForEmail.run(currentTime, email);
        const insertResult = db.stmts.insertOtp.run(
            email,
            codeHash,
            salt,
            expiresAt,
            config.otpMaxAttempts,
            String(ip).slice(0, 64),
            currentTime
        );

        try {
            await mailer.sendOtpEmail({
                to: email,
                code,
                ttlSeconds: config.otpTtlSeconds
            });
        } catch (err) {
            // Mark the undelivered code consumed so it can't be used or block cooldown unfairly.
            db.stmts.consumeOtpIfActive.run(currentTime, insertResult.lastInsertRowid, currentTime);
            console.error("[auth] Failed to send OTP email:", err.message);
            return {
                ok: false,
                status: 502,
                error: "Could not send the login email right now. Please try again later."
            };
        }

        return {
            ok: true,
            status: 200,
            message: "If this email can receive messages, a 6-digit login code has been sent.",
            expiresInSeconds: config.otpTtlSeconds,
            resendAfterSeconds: config.otpCooldownSeconds
        };
    }

    function verifyCode({ email: rawEmail, code: rawCode, ip = "unknown" }) {
        const currentTime = now();
        db.runCleanup(currentTime);

        const email = normalizeEmail(rawEmail);
        const code = typeof rawCode === "string" ? rawCode.trim() : "";

        if (!isValidEmail(email)) {
            return { ok: false, status: 400, error: "Please enter a valid email address." };
        }
        if (!CODE_PATTERN.test(code)) {
            return { ok: false, status: 400, error: "Enter the 6-digit code from your email." };
        }

        const ipKey = `verify:ip:${hashKeyPart(ip, config.otpSecret)}`;
        const ipLimit = db.consumeRateLimit(ipKey, config.maxVerifiesPerIp, windowMs, currentTime);
        if (!ipLimit.allowed) {
            return {
                ok: false,
                status: 429,
                retryAfterSeconds: ipLimit.retryAfterSeconds,
                error: "Too many verification attempts. Please try again later."
            };
        }

        const emailKey = `verify:email:${hashKeyPart(email, config.otpSecret)}`;
        const emailLimit = db.consumeRateLimit(
            emailKey,
            config.maxVerifiesPerEmail,
            windowMs,
            currentTime
        );
        if (!emailLimit.allowed) {
            return {
                ok: false,
                status: 429,
                retryAfterSeconds: emailLimit.retryAfterSeconds,
                error: "Too many verification attempts for this email. Please try again later."
            };
        }

        const record = db.stmts.getActiveOtpByEmail.get(email, currentTime);
        if (!record) {
            return {
                ok: false,
                status: 401,
                error: "Invalid or expired code. Please request a new one."
            };
        }

        if (record.attempts >= record.max_attempts) {
            db.stmts.consumeOtpIfActive.run(currentTime, record.id, currentTime);
            return {
                ok: false,
                status: 401,
                error: "Too many incorrect tries. Please request a new code."
            };
        }

        const candidateHash = hashOtp(email, code, record.salt, config.otpSecret);
        if (!safeHexEqual(candidateHash, record.code_hash)) {
            db.stmts.incrementOtpAttempts.run(record.id);
            const nextAttempts = record.attempts + 1;
            if (nextAttempts >= record.max_attempts) {
                db.stmts.consumeOtpIfActive.run(currentTime, record.id, currentTime);
                return {
                    ok: false,
                    status: 401,
                    error: "Too many incorrect tries. Please request a new code."
                };
            }
            return {
                ok: false,
                status: 401,
                error: "Invalid or expired code. Please check your email and try again."
            };
        }

        // Atomically mark the code single-use consumed.
        const consumed = db.stmts.consumeOtpIfActive.run(currentTime, record.id, currentTime);
        if (!consumed || consumed.changes !== 1) {
            return {
                ok: false,
                status: 401,
                error: "This code has already been used. Please request a new one."
            };
        }

        // Upsert customer user record.
        db.stmts.upsertUser.run(email, currentTime, currentTime);
        const user = db.stmts.getUserByEmail.get(email);

        // Create server-side session with opaque token (only its SHA-256 hash is stored).
        const sessionToken = crypto.randomBytes(32).toString("base64url");
        const tokenHash = hashToken(sessionToken);
        const sessionExpiresAt = currentTime + sessionTtlMs;
        db.stmts.insertSession.run(tokenHash, user.id, currentTime, sessionExpiresAt);

        return {
            ok: true,
            status: 200,
            sessionToken,
            sessionExpiresAt,
            user: {
                id: user.id,
                email: user.email,
                createdAt: user.created_at,
                lastLoginAt: user.last_login_at
            }
        };
    }

    function getSessionUser(sessionToken) {
        if (!sessionToken || typeof sessionToken !== "string") return null;
        const currentTime = now();
        const tokenHash = hashToken(sessionToken);
        const row = db.stmts.getActiveSessionWithUser.get(tokenHash, currentTime);
        if (!row) return null;
        return {
            id: row.user_id,
            email: row.email,
            createdAt: row.created_at,
            lastLoginAt: row.last_login_at,
            sessionExpiresAt: row.expires_at
        };
    }

    function logout(sessionToken) {
        if (!sessionToken || typeof sessionToken !== "string") return;
        const tokenHash = hashToken(sessionToken);
        db.stmts.revokeSession.run(now(), tokenHash);
    }

    return {
        requestCode,
        verifyCode,
        getSessionUser,
        logout
    };
}

module.exports = {
    createAuthService,
    normalizeEmail,
    isValidEmail,
    hashOtp,
    hashToken
};
