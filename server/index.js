"use strict";

const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const { loadDotEnv, createConfig } = require("./config");
const { openDatabase } = require("./db");
const { createMailer } = require("./mailer");
const { createAuthService } = require("./auth");

const MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".webp": "image/webp",
    ".ico": "image/x-icon"
};

const BLOCKED_TOP_DIRS = new Set([".git", "server", "data", "tests", "node_modules"]);
const ALLOWED_STATIC_EXTS = new Set(Object.keys(MIME_TYPES));
const MAX_JSON_BYTES = 16 * 1024;

function setSecurityHeaders(res) {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
}

function sendJson(res, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Length": Buffer.byteLength(body),
        ...extraHeaders
    });
    res.end(body);
}

function parseCookies(cookieHeader) {
    const cookies = {};
    if (!cookieHeader) return cookies;
    for (const part of cookieHeader.split(";")) {
        const idx = part.indexOf("=");
        if (idx <= 0) continue;
        const name = part.slice(0, idx).trim();
        const value = part.slice(idx + 1).trim();
        cookies[name] = decodeURIComponent(value);
    }
    return cookies;
}

function readJsonBody(req) {
    return new Promise((resolve, reject) => {
        let total = 0;
        const chunks = [];

        req.on("data", chunk => {
            total += chunk.length;
            if (total > MAX_JSON_BYTES) {
                reject(Object.assign(new Error("Request body too large."), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });

        req.on("end", () => {
            if (chunks.length === 0) {
                resolve({});
                return;
            }
            try {
                const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                resolve(parsed && typeof parsed === "object" ? parsed : {});
            } catch {
                reject(Object.assign(new Error("Invalid JSON body."), { status: 400 }));
            }
        });

        req.on("error", reject);
    });
}

function getClientIp(req, trustProxy) {
    if (trustProxy) {
        const forwarded = req.headers["x-forwarded-for"];
        if (typeof forwarded === "string" && forwarded.trim()) {
            return forwarded.split(",")[0].trim();
        }
    }
    return req.socket.remoteAddress || "unknown";
}

function isSecureRequest(req, config) {
    if (config.isProduction) return true;
    if (config.trustProxy && req.headers["x-forwarded-proto"] === "https") return true;
    return false;
}

function buildSessionCookie(name, value, maxAgeSeconds, secure) {
    const parts = [
        `${name}=${encodeURIComponent(value)}`,
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`
    ];
    if (secure) parts.push("Secure");
    return parts.join("; ");
}

function isSameOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return true; // Non-browser clients / same-origin requests without Origin header.
    const host = req.headers.host;
    if (!host) return false;
    try {
        const originUrl = new URL(origin);
        return originUrl.host === host;
    } catch {
        return false;
    }
}

function serveStaticFile(req, res, pathname, rootDir) {
    let relative = pathname === "/" ? "/index.html" : pathname;
    try {
        relative = decodeURIComponent(relative);
    } catch {
        sendJson(res, 400, { error: "Bad request." });
        return;
    }

    if (relative.includes("\0") || relative.includes("\\")) {
        sendJson(res, 400, { error: "Bad request." });
        return;
    }

    const segments = relative.split("/").filter(Boolean);
    if (
        segments.length === 0 ||
        segments.some(seg => seg === "." || seg === ".." || seg.startsWith(".")) ||
        BLOCKED_TOP_DIRS.has(segments[0].toLowerCase())
    ) {
        sendJson(res, 404, { error: "Not found." });
        return;
    }

    const ext = path.extname(segments[segments.length - 1]).toLowerCase();
    if (!ALLOWED_STATIC_EXTS.has(ext)) {
        sendJson(res, 404, { error: "Not found." });
        return;
    }

    const resolved = path.resolve(rootDir, ...segments);
    if (!resolved.startsWith(rootDir + path.sep)) {
        sendJson(res, 404, { error: "Not found." });
        return;
    }

    fs.stat(resolved, (statErr, stats) => {
        if (statErr || !stats.isFile()) {
            sendJson(res, 404, { error: "Not found." });
            return;
        }
        res.writeHead(200, {
            "Content-Type": MIME_TYPES[ext],
            "Content-Length": stats.size,
            "Cache-Control": ext === ".html" ? "no-cache" : "public, max-age=300"
        });
        if (req.method === "HEAD") {
            res.end();
            return;
        }
        fs.createReadStream(resolved).pipe(res);
    });
}

function createAppServer({ config, db, mailer, now = () => Date.now() }) {
    const auth = createAuthService({ db, config, mailer, now });

    const server = http.createServer(async (req, res) => {
        setSecurityHeaders(res);

        const host = req.headers.host || `${config.host}:${config.port}`;
        let url;
        try {
            url = new URL(req.url || "/", `http://${host}`);
        } catch {
            sendJson(res, 400, { error: "Invalid URL." });
            return;
        }

        const { pathname } = url;

        // Customer / user email OTP authentication API (never used for owner/admin login).
        if (pathname.startsWith("/api/auth/")) {
            if (req.method === "POST" && !isSameOrigin(req)) {
                sendJson(res, 403, { error: "Cross-origin request blocked." });
                return;
            }

            if (pathname === "/api/auth/request-code" && req.method === "POST") {
                try {
                    const body = await readJsonBody(req);
                    const result = await auth.requestCode({
                        email: body.email,
                        ip: getClientIp(req, config.trustProxy)
                    });
                    const headers = {};
                    if (result.retryAfterSeconds) {
                        headers["Retry-After"] = String(result.retryAfterSeconds);
                    }
                    if (!result.ok) {
                        sendJson(res, result.status, { error: result.error }, headers);
                        return;
                    }
                    sendJson(res, result.status, {
                        message: result.message,
                        expiresInSeconds: result.expiresInSeconds,
                        resendAfterSeconds: result.resendAfterSeconds
                    });
                } catch (err) {
                    sendJson(res, err.status || 500, {
                        error: err.status ? err.message : "Server error."
                    });
                }
                return;
            }

            if (pathname === "/api/auth/verify-code" && req.method === "POST") {
                try {
                    const body = await readJsonBody(req);
                    const result = auth.verifyCode({
                        email: body.email,
                        code: body.code,
                        ip: getClientIp(req, config.trustProxy)
                    });
                    const headers = {};
                    if (result.retryAfterSeconds) {
                        headers["Retry-After"] = String(result.retryAfterSeconds);
                    }
                    if (!result.ok) {
                        sendJson(res, result.status, { error: result.error }, headers);
                        return;
                    }
                    const cookie = buildSessionCookie(
                        config.sessionCookieName,
                        result.sessionToken,
                        config.sessionTtlSeconds,
                        isSecureRequest(req, config)
                    );
                    sendJson(
                        res,
                        200,
                        { user: result.user },
                        { "Set-Cookie": cookie }
                    );
                } catch (err) {
                    sendJson(res, err.status || 500, {
                        error: err.status ? err.message : "Server error."
                    });
                }
                return;
            }

            if (pathname === "/api/auth/me" && req.method === "GET") {
                const cookies = parseCookies(req.headers.cookie);
                const token = cookies[config.sessionCookieName];
                const user = auth.getSessionUser(token);
                if (!user) {
                    sendJson(res, 200, { authenticated: false, user: null });
                    return;
                }
                sendJson(res, 200, { authenticated: true, user });
                return;
            }

            if (pathname === "/api/auth/logout" && req.method === "POST") {
                const cookies = parseCookies(req.headers.cookie);
                const token = cookies[config.sessionCookieName];
                if (token) {
                    auth.logout(token);
                }
                const cleared = buildSessionCookie(
                    config.sessionCookieName,
                    "",
                    0,
                    isSecureRequest(req, config)
                );
                sendJson(res, 200, { ok: true }, { "Set-Cookie": cleared });
                return;
            }

            sendJson(res, 404, { error: "Auth endpoint not found." });
            return;
        }

        if (req.method !== "GET" && req.method !== "HEAD") {
            sendJson(res, 405, { error: "Method not allowed." });
            return;
        }

        serveStaticFile(req, res, pathname, config.rootDir);
    });

    return { server, auth };
}

if (require.main === module) {
    loadDotEnv();
    const config = createConfig();
    const db = openDatabase(config.dbPath);
    const mailer = createMailer(config);
    const { server } = createAppServer({ config, db, mailer });

    server.listen(config.port, config.host, () => {
        console.log(`SVSP Events server running at http://${config.host}:${config.port}`);
        console.log(`Auth database: ${config.dbPath}`);
        console.log(`OTP delivery mode: ${config.deliveryMode}`);
        if (config.deliveryMode === "console") {
            console.log("Note: In console mode, 6-digit codes are printed ONLY here in the server terminal.");
        }
    });

    const shutdown = () => {
        server.close(() => {
            db.close();
            process.exit(0);
        });
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
}

module.exports = { createAppServer };
