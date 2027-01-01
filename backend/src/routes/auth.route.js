import express from "express";
import auth from "../controllers/auth.controller.js";

const router = express.Router();

router.post("/register", auth.register);
router.post("/login", auth.login);
router.post("/verifyotp", auth.verifyotp);
router.get("/refreshaccesstoken", auth.refreshAccessToken);
router.get("/logout", auth.logout);
router.get("/logoutall", auth.logoutall);

export default router;
