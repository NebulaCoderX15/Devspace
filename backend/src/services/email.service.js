import nodemailer from "nodemailer";

let transporter = null;

function getTransporter() {
    const user = process.env.GOOGLE_USER_EMAIL;
    const clientId = process.env.GOOGLE_CLIENT_ID;
    const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
    const refreshToken = process.env.GOOGLE_REFRESH_TOKEN;

    if (!user || !clientId || !clientSecret || !refreshToken) {
        throw new Error(
            "Missing email configuration: GOOGLE_USER_EMAIL, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and GOOGLE_REFRESH_TOKEN must be set"
        );
    }

    if (!transporter) {
        transporter = nodemailer.createTransport({
            service: "gmail",
            auth: {
                type: "OAuth2",
                user,
                clientId,
                clientSecret,
                refreshToken
            }
        });
    }

    return transporter;
}

async function sendEmail(to, subject, text, html) {
    try {
        const mailTransporter = getTransporter();
        return await mailTransporter.sendMail({
            from: process.env.GOOGLE_USER_EMAIL,
            to,
            subject,
            text,
            ...(html ? { html } : {})
        });
    } catch (error) {
        throw new Error("Failed to send email", { cause: error });
    }
}

export default sendEmail;
