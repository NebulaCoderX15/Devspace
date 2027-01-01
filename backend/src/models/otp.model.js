import mongoose from "mongoose";

const otpSchema = new mongoose.Schema(
    {
        email: {
            type: String,
            required: [true, "Email is required"],
            trim: true,
            lowercase: true
        },
        username: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "User",
            required: [true, "User ID is required"]
        },
        otp: {
            type: String,
            required: [true, "OTP hash is required"]
        }
    },
    { timestamps: true }
);

const OTP = mongoose.model("OTP", otpSchema);

export default OTP;
