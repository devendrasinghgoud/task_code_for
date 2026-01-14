import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import User from "../models/user.model.js";
import {
    generateAccessToken,
    generateRefreshToken
} from "../utils/token.js";

export const register = async (req, res) => {
    try {
        const { email, password } = req.body;

        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(409).json({ message: "User already exists" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        await User.create({ email, password: hashedPassword });

        return res.status(201).json({ message: "User registered successfully" });
    } catch (error) {
        return res.status(500).json({ message: "Server error" });
    }
};

export const login = async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(401).json({ message: "Invalid email or password" });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).json({ message: "Invalid email or password" });
        }

        const accessToken = generateAccessToken(user._id);
        const refreshToken = generateRefreshToken(user._id);

        user.refreshTokens.push(refreshToken);
        await user.save();

        return res.json({ accessToken, refreshToken });
    } catch (error) {
        return res.status(500).json({ message: "Server error" });
    }
};

export const refreshToken = async (req, res) => {
    try {
        const { refreshToken } = req.body;

        if (!refreshToken) {
            return res.status(401).json({ message: "Refresh token required" });
        }

        const user = await User.findOne({ refreshTokens: refreshToken });
        if (!user) {
            return res.status(403).json({ message: "Invalid refresh token" });
        }

        jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET, (err) => {
            if (err) {
                return res.status(403).json({ message: "Refresh token expired" });
            }

            const newAccessToken = generateAccessToken(user._id);
            return res.json({ accessToken: newAccessToken });
        });
    } catch (error) {
        return res.status(500).json({ message: "Server error" });
    }
};

export const logout = async (req, res) => {
    try {
        const { refreshToken } = req.body;

        await User.findOneAndUpdate(
            { refreshTokens: refreshToken },
            { $pull: { refreshTokens: refreshToken } }
        );

        return res.json({ message: "Logged out successfully" });
    } catch (error) {
        return res.status(500).json({ message: "Server error" });
    }
};
