"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

function openDatabase(dbPath) {
    if (dbPath !== ":memory:") {
        fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }

    const db = new DatabaseSync(dbPath);
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("PRAGMA foreign_keys = ON;");

    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            last_login_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS otp_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            code_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            request_ip TEXT,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_otp_codes_email_active
            ON otp_codes (email, consumed_at, expires_at);

        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_hash TEXT NOT NULL UNIQUE,
            user_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_sessions_user_id
            ON sessions (user_id);

        CREATE TABLE IF NOT EXISTS rate_limits (
            key TEXT PRIMARY KEY,
            window_start INTEGER NOT NULL,
            count INTEGER NOT NULL
        );
    `);

    const stmts = {
        deleteExpiredOtps: db.prepare(
            "DELETE FROM otp_codes WHERE expires_at < ? OR (consumed_at IS NOT NULL AND consumed_at < ?)"
        ),
        deleteExpiredSessions: db.prepare(
            "DELETE FROM sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)"
        ),
        deleteOldRateLimits: db.prepare(
            "DELETE FROM rate_limits WHERE window_start < ?"
        ),
        getLatestOtpByEmail: db.prepare(
            "SELECT * FROM otp_codes WHERE email = ? ORDER BY id DESC LIMIT 1"
        ),
        getActiveOtpByEmail: db.prepare(
            "SELECT * FROM otp_codes WHERE email = ? AND consumed_at IS NULL AND expires_at > ? ORDER BY id DESC LIMIT 1"
        ),
        invalidateOpenOtpsForEmail: db.prepare(
            "UPDATE otp_codes SET consumed_at = ? WHERE email = ? AND consumed_at IS NULL"
        ),
        insertOtp: db.prepare(
            `INSERT INTO otp_codes
                (email, code_hash, salt, expires_at, attempts, max_attempts, request_ip, created_at)
             VALUES (?, ?, ?, ?, 0, ?, ?, ?)`
        ),
        incrementOtpAttempts: db.prepare(
            "UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ? AND consumed_at IS NULL"
        ),
        consumeOtpIfActive: db.prepare(
            "UPDATE otp_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL AND expires_at > ?"
        ),
        upsertUser: db.prepare(
            `INSERT INTO users (email, created_at, last_login_at)
             VALUES (?, ?, ?)
             ON CONFLICT(email) DO UPDATE SET last_login_at = excluded.last_login_at`
        ),
        getUserByEmail: db.prepare("SELECT id, email, created_at, last_login_at FROM users WHERE email = ?"),
        insertSession: db.prepare(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
        ),
        getActiveSessionWithUser: db.prepare(
            `SELECT s.id AS session_id, s.expires_at, u.id AS user_id, u.email, u.created_at, u.last_login_at
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?`
        ),
        revokeSession: db.prepare(
            "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL"
        ),
        getRateLimit: db.prepare("SELECT window_start, count FROM rate_limits WHERE key = ?"),
        upsertRateLimit: db.prepare(
            `INSERT INTO rate_limits (key, window_start, count)
             VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = excluded.count`
        )
    };

    function runCleanup(nowMs = Date.now()) {
        const oneDayAgo = nowMs - 24 * 60 * 60 * 1000;
        stmts.deleteExpiredOtps.run(oneDayAgo, oneDayAgo);
        stmts.deleteExpiredSessions.run(nowMs, oneDayAgo);
        stmts.deleteOldRateLimits.run(oneDayAgo);
    }

    function consumeRateLimit(key, limit, windowMs, nowMs = Date.now()) {
        const row = stmts.getRateLimit.get(key);
        if (!row || nowMs - row.window_start >= windowMs) {
            stmts.upsertRateLimit.run(key, nowMs, 1);
            return { allowed: true, remaining: Math.max(0, limit - 1), retryAfterSeconds: 0 };
        }
        if (row.count >= limit) {
            const retryAfterMs = Math.max(0, windowMs - (nowMs - row.window_start));
            return {
                allowed: false,
                remaining: 0,
                retryAfterSeconds: Math.max(1, Math.ceil(retryAfterMs / 1000))
            };
        }
        const nextCount = row.count + 1;
        stmts.upsertRateLimit.run(key, row.window_start, nextCount);
        return { allowed: true, remaining: Math.max(0, limit - nextCount), retryAfterSeconds: 0 };
    }

    function close() {
        db.close();
    }

    return {
        db,
        stmts,
        runCleanup,
        consumeRateLimit,
        close
    };
}

module.exports = { openDatabase };
