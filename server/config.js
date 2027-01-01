"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT_DIR = path.resolve(__dirname, "..");

/**
 * Tiny zero-dependency .env loader. Existing process.env values win.
 */
function loadDotEnv(filePath = path.join(ROOT_DIR, ".env")) {
    if (!fs.existsSync(filePath)) return;
    const content = fs.readFileSync(filePath, "utf8");
    for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        const eqIndex = line.indexOf("=");
        if (eqIndex <= 0) continue;
        const key = line.slice(0, eqIndex).trim();
        let value = line.slice(eqIndex + 1).trim();
        if (
            (value.startsWith("\"") && value.endsWith("\"")) ||
            (value.startsWith("'") && value.endsWith("'"))
        ) {
            value = value.slice(1, -1);
        }
        if (process.env[key] === undefined) {
            process.env[key] = value;
        }
    }
}

function toPositiveInt(value, fallback) {
    const parsed = Number.parseInt(String(value ?? ""), 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function createConfig(overrides = {}) {
    const nodeEnv = overrides.nodeEnv ?? process.env.NODE_ENV ?? "development";
    const isProduction = nodeEnv === "production";

    let otpSecret = overrides.otpSecret ?? process.env.OTP_SECRET ?? "";
    if (!otpSecret) {
        if (isProduction) {
            throw new Error("OTP_SECRET must be set when NODE_ENV=production.");
        }
        // Ephemeral per-process secret for local development only.
        otpSecret = crypto.randomBytes(32).toString("hex");
    }

    const dbPath =
        overrides.dbPath ??
        process.env.AUTH_DB_PATH ??
        path.join(ROOT_DIR, "data", "svsp-auth.db");

    const rawMode = (overrides.deliveryMode ?? process.env.OTP_DELIVERY_MODE ?? "").toLowerCase();
    const resendApiKey = overrides.resendApiKey ?? process.env.RESEND_API_KEY ?? "";
    const brevoApiKey = overrides.brevoApiKey ?? process.env.BREVO_API_KEY ?? "";
    const emailFrom = overrides.emailFrom ?? process.env.EMAIL_FROM ?? "";

    let deliveryMode = rawMode;
    if (!deliveryMode) {
        if (brevoApiKey) deliveryMode = "brevo";
        else if (resendApiKey) deliveryMode = "resend";
        else deliveryMode = "console";
    }

    return {
        rootDir: ROOT_DIR,
        nodeEnv,
        isProduction,
        port: toPositiveInt(overrides.port ?? process.env.PORT, 3000),
        host: overrides.host ?? process.env.HOST ?? "127.0.0.1",
        dbPath,
        otpSecret,
        otpTtlSeconds: toPositiveInt(overrides.otpTtlSeconds ?? process.env.OTP_TTL_SECONDS, 300),
        otpMaxAttempts: toPositiveInt(overrides.otpMaxAttempts ?? process.env.OTP_MAX_ATTEMPTS, 5),
        otpCooldownSeconds: toPositiveInt(
            overrides.otpCooldownSeconds ?? process.env.OTP_RESEND_COOLDOWN_SECONDS,
            60
        ),
        rateWindowSeconds: toPositiveInt(
            overrides.rateWindowSeconds ?? process.env.AUTH_RATE_WINDOW_SECONDS,
            900
        ),
        maxRequestsPerEmail: toPositiveInt(
            overrides.maxRequestsPerEmail ?? process.env.OTP_MAX_REQUESTS_PER_EMAIL,
            5
        ),
        maxRequestsPerIp: toPositiveInt(
            overrides.maxRequestsPerIp ?? process.env.OTP_MAX_REQUESTS_PER_IP,
            15
        ),
        maxVerifiesPerEmail: toPositiveInt(
            overrides.maxVerifiesPerEmail ?? process.env.OTP_MAX_VERIFIES_PER_EMAIL,
            10
        ),
        maxVerifiesPerIp: toPositiveInt(
            overrides.maxVerifiesPerIp ?? process.env.OTP_MAX_VERIFIES_PER_IP,
            30
        ),
        sessionTtlSeconds: toPositiveInt(
            overrides.sessionTtlSeconds ?? process.env.SESSION_TTL_SECONDS,
            60 * 60 * 24 * 7
        ),
        sessionCookieName: overrides.sessionCookieName ?? "svsp_user_session",
        deliveryMode,
        resendApiKey,
        brevoApiKey,
        emailFrom,
        appName: overrides.appName ?? process.env.APP_NAME ?? "SVSP Events",
        trustProxy: (overrides.trustProxy ?? process.env.TRUST_PROXY) === "true"
    };
}

module.exports = {
    ROOT_DIR,
    loadDotEnv,
    createConfig
};
