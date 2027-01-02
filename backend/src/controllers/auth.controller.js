import crypto from "crypto";
import jwt from "jsonwebtoken";
import User from "../models/user.model.js";
import Session from "../models/session.model.js";
import OTP from "../models/otp.model.js";
import otpUtils from "../utils/otp.js";
import sendEmail from "../services/email.service.js";

const REFRESH_TOKEN_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const OTP_EXPIRY_MS = 10 * 60 * 1000;

function getJwtSecret() {
    if (!process.env.JWT_SECRET) {
        throw new Error("JWT_SECRET is not defined in the environment variables");
    }
    return process.env.JWT_SECRET;
}

function sha256(value) {
    return crypto.createHash("sha256").update(value).digest("hex");
}

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString("hex");
    const derivedKey = crypto.scryptSync(password, salt, 64).toString("hex");
    return `${salt}:${derivedKey}`;
}

function verifyPassword(password, storedHash) {
    const [salt, key] = storedHash.split(":");
    if (!salt || !key) {
        return false;
    }
    const derivedKey = crypto.scryptSync(password, salt, 64);
    const keyBuffer = Buffer.from(key, "hex");
    if (derivedKey.length !== keyBuffer.length) {
        return false;
    }
    return crypto.timingSafeEqual(derivedKey, keyBuffer);
}

function getRefreshCookieOptions() {
    return {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict"
    };
}

function handleJwtError(error, res) {
    if (error.name === "JsonWebTokenError" || error.name === "TokenExpiredError") {
        return res.status(401).json({ message: "Invalid or expired refresh token" });
    }
    return res.status(500).json({ message: "Internal server error", error: error.message });
}

async function register(req, res) {
    try {
        const { username, email, password } = req.body;

        if (!username || !email || !password) {
            return res.status(400).json({ message: "Username, email, and password are required" });
        }

        const normalizedUsername = username.trim();
        const normalizedEmail = email.trim().toLowerCase();

        const existingUser = await User.findOne({
            $or: [{ email: normalizedEmail }, { username: normalizedUsername }]
        });

        if (existingUser) {
            return res.status(409).json({ message: "User already exists" });
        }

        const newUser = await User.create({
            username: normalizedUsername,
            email: normalizedEmail,
            passwordhashed: hashPassword(password)
        });

        const otp = otpUtils.createotp().toString();
        const hashedOtp = sha256(otp);

        await OTP.deleteMany({ email: normalizedEmail });
        await OTP.create({
            email: normalizedEmail,
            username: newUser._id,
            otp: hashedOtp
        });

        const html = otpUtils.sendotp(otp);
        await sendEmail(normalizedEmail, "OTP Verification", `Your OTP is: ${otp}`, html);

        return res.status(201).json({
            message: "User registered successfully. Please verify your email."
        });
    } catch (error) {
        return res.status(500).json({ message: "Internal server error", error: error.message });
    }
}

async function login(req, res) {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ message: "Email and password are required" });
        }

        const normalizedEmail = email.trim().toLowerCase();
        const user = await User.findOne({ email: normalizedEmail });

        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        if (!verifyPassword(password, user.password)) {
            return res.status(401).json({ message: "Invalid password" });
        }

        if (!user.verified) {
            return res.status(403).json({ message: "User not verified" });
        }

        

        const jwtSecret = getJwtSecret();
        const refreshToken = jwt.sign(
            { id: user._id.toString(), jti: crypto.randomUUID() },
            jwtSecret,
            { expiresIn: "7d" }
        );
        const refreshTokenhash = sha256(refreshToken);

        const session = await Session.create({
            userId: user._id,
            refreshTokenhash,
            ip: req.ip || "unknown",
            useragent: req.get("User-Agent") || "unknown"
        });

        const accessToken = jwt.sign(
            { id: user._id.toString(), session: session._id.toString() },
            jwtSecret,
            { expiresIn: "15m" }
        );

        res.cookie("refreshToken", refreshToken, {
            ...getRefreshCookieOptions(),
            maxAge: REFRESH_TOKEN_MAX_AGE_MS
        });

        return res.status(200).json({
            message: "User logged in successfully",
            username: user.username,
            accessToken
        });
    } catch (error) {
        return res.status(500).json({ message: "Internal server error", error: error.message });
    }
}

async function refreshAccessToken(req, res) {
    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({ message: "No refresh token provided" });
    }

    try {
        const jwtSecret = getJwtSecret();
        const decoded = jwt.verify(refreshToken, jwtSecret);
        const refreshTokenhash = sha256(refreshToken);

        const session = await Session.findOne({
            userId: decoded.id,
            refreshTokenhash,
            revoked: false
        });

        if (!session) {
            return res.status(404).json({ message: "Session not found" });
        }

        const newRefreshToken = jwt.sign(
            { id: decoded.id, jti: crypto.randomUUID() },
            jwtSecret,
            { expiresIn: "7d" }
        );
        session.refreshTokenhash = sha256(newRefreshToken);
        await session.save();

        const accessToken = jwt.sign(
            { id: decoded.id, session: session._id.toString() },
            jwtSecret,
            { expiresIn: "15m" }
        );

        res.cookie("refreshToken", newRefreshToken, {
            ...getRefreshCookieOptions(),
            maxAge: REFRESH_TOKEN_MAX_AGE_MS
        });

        return res.status(200).json({ accessToken });
    } catch (error) {
        return handleJwtError(error, res);
    }
}

async function logout(req, res) {
    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({ message: "No refresh token provided" });
    }

    try {
        const refreshTokenhash = sha256(refreshToken);
        const session = await Session.findOne({ refreshTokenhash, revoked: false });

        if (!session) {
            return res.status(404).json({ message: "Session not found" });
        }

        session.revoked = true;
        await session.save();

        res.clearCookie("refreshToken", getRefreshCookieOptions());
        return res.status(200).json({ message: "User logged out successfully" });
    } catch (error) {
        return res.status(500).json({ message: "Internal server error", error: error.message });
    }
}

async function logoutall(req, res) {
    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
        return res.status(401).json({ message: "No refresh token provided" });
    }

    try {
        const decoded = jwt.verify(refreshToken, getJwtSecret());

        await Session.updateMany(
            { userId: decoded.id, revoked: false },
            { revoked: true }
        );

        res.clearCookie("refreshToken", getRefreshCookieOptions());
        return res.status(200).json({ message: "User logged out from all sessions successfully" });
    } catch (error) {
        return handleJwtError(error, res);
    }
}

async function verifyotp(req, res) {
    try {
        const { email, otp } = req.body;

        if (!email || !otp) {
            return res.status(400).json({ message: "Email and OTP are required" });
        }

        const normalizedEmail = email.trim().toLowerCase();
        const hashedOtp = sha256(otp.toString());

        const otpRecord = await OTP.findOne({ email: normalizedEmail, otp: hashedOtp });

        if (!otpRecord) {
            return res.status(400).json({ message: "Invalid OTP" });
        }

        if (Date.now() - otpRecord.createdAt.getTime() > OTP_EXPIRY_MS) {
            await OTP.deleteMany({ email: normalizedEmail });
            return res.status(400).json({ message: "OTP has expired" });
        }

        const user = await User.findById(otpRecord.username);

        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        user.verified = true;
        await user.save();

        await OTP.deleteMany({ email: normalizedEmail });

        return res.status(200).json({ message: "User verified successfully" });
    } catch (error) {
        return res.status(500).json({ message: "Internal server error", error: error.message });
    }
}

export default {
    register,
    login,
    refreshAccessToken,
    logout,
    logoutall,
    verifyotp
};
