"use strict";

function buildEmailContent({ code, appName, ttlMinutes }) {
    const subject = `Your ${appName} login code`;
    const text = [
        `Your one-time login code for ${appName} is: ${code}`,
        "",
        `This code expires in ${ttlMinutes} minute${ttlMinutes === 1 ? "" : "s"} and can only be used once.`,
        "",
        "If you did not request this code, you can safely ignore this email."
    ].join("\n");

    const html = `
        <div style="font-family:Inter,Arial,sans-serif;color:#172033;max-width:480px;margin:0 auto;padding:24px;">
            <p style="color:#c7834b;font-size:12px;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;margin:0 0 8px;">${appName}</p>
            <h2 style="margin:0 0 12px;font-size:22px;">Your one-time login code</h2>
            <p style="color:#435064;line-height:1.5;margin:0 0 18px;">Enter this 6-digit code to sign in to your customer account:</p>
            <div style="font-size:32px;font-weight:800;letter-spacing:8px;text-align:center;background:#f4f6fa;border:1px solid #dde3ec;border-radius:10px;padding:16px 20px;margin:0 0 18px;">${code}</div>
            <p style="color:#788397;font-size:13px;line-height:1.5;margin:0;">This code expires in ${ttlMinutes} minute${ttlMinutes === 1 ? "" : "s"} and can only be used once. If you didn't request this email, you can safely ignore it.</p>
        </div>
    `.trim();

    return { subject, text, html };
}

function createMailer(config, customSender = null) {
    if (customSender) {
        return { sendOtpEmail: customSender };
    }

    async function sendOtpEmail({ to, code, ttlSeconds }) {
        const ttlMinutes = Math.max(1, Math.round(ttlSeconds / 60));
        const { subject, text, html } = buildEmailContent({
            code,
            appName: config.appName,
            ttlMinutes
        });

        if (config.deliveryMode === "brevo") {
            if (!config.brevoApiKey || !config.emailFrom) {
                throw new Error("Brevo delivery requires BREVO_API_KEY and EMAIL_FROM.");
            }
            const response = await fetch("https://api.brevo.com/v3/smtp/email", {
                method: "POST",
                headers: {
                    "api-key": config.brevoApiKey,
                    "content-type": "application/json",
                    accept: "application/json"
                },
                body: JSON.stringify({
                    sender: { name: config.appName, email: config.emailFrom },
                    to: [{ email: to }],
                    subject,
                    textContent: text,
                    htmlContent: html
                })
            });
            if (!response.ok) {
                const detail = await response.text().catch(() => "");
                throw new Error(`Brevo API error (${response.status}): ${detail.slice(0, 200)}`);
            }
            return { provider: "brevo" };
        }

        if (config.deliveryMode === "resend") {
            if (!config.resendApiKey || !config.emailFrom) {
                throw new Error("Resend delivery requires RESEND_API_KEY and EMAIL_FROM.");
            }
            const response = await fetch("https://api.resend.com/emails", {
                method: "POST",
                headers: {
                    Authorization: `Bearer ${config.resendApiKey}`,
                    "content-type": "application/json"
                },
                body: JSON.stringify({
                    from: config.emailFrom,
                    to: [to],
                    subject,
                    text,
                    html
                })
            });
            if (!response.ok) {
                const detail = await response.text().catch(() => "");
                throw new Error(`Resend API error (${response.status}): ${detail.slice(0, 200)}`);
            }
            return { provider: "resend" };
        }

        if (config.deliveryMode === "console") {
            if (config.isProduction) {
                throw new Error(
                    "Console OTP delivery is disabled in production. Configure BREVO_API_KEY or RESEND_API_KEY."
                );
            }
            console.log(
                `[DEV OTP] To: ${to} | Code: ${code} | Expires in: ${ttlMinutes} minute(s)`
            );
            return { provider: "console" };
        }

        throw new Error(`Unsupported OTP_DELIVERY_MODE: ${config.deliveryMode}`);
    }

    return { sendOtpEmail };
}

module.exports = { createMailer, buildEmailContent };
