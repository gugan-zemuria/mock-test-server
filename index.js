/**
 * Express.js server with complete authentication and user management
 * Features: JWT auth, Google OAuth, password reset, email verification, rate limiting
 */

import { createClient } from "@supabase/supabase-js";
import bcrypt from "bcrypt";
import cors from "cors";
import crypto from "crypto";
import dotenv from "dotenv";
import express from "express";
import session from "express-session";
import helmet from "helmet";
import jwt from "jsonwebtoken";
import nodemailer from "nodemailer";
import passport from "passport";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";
import rateLimit from "express-rate-limit";
import { z } from "zod";

dotenv.config();

const app = express();
const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_KEY
);

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const PORT = process.env.PORT || 3000;

// Email transporter configuration (optional for development)
let transporter = null;
const isEmailConfigured = process.env.SMTP_HOST &&
    process.env.SMTP_USER &&
    process.env.SMTP_PASS &&
    process.env.SMTP_FROM &&
    !process.env.SMTP_USER.includes('your-email') &&
    !process.env.SMTP_PASS.includes('your-app-password');

if (isEmailConfigured) {
    transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: process.env.SMTP_PORT,
        secure: process.env.SMTP_PORT == 465,
        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASS,
        },
    });
    console.log('✓ Email service configured');
} else {
    console.log('⚠ Email service not configured - using development mode');
}

// Rate limiting configurations
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // 5 requests per window
    message: "Too many authentication attempts, please try again later",
    standardHeaders: true,
    legacyHeaders: false,
});

const passwordResetLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 3, // 3 requests per hour
    message: "Too many password reset requests, please try again later",
});

const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: "Too many requests, please try again later",
});

// Middleware configuration
app.use(express.json());
app.use(helmet());
app.use(
    cors({
        origin: process.env.FRONTEND_ORIGIN || 'http://localhost:9001',
        credentials: true,
        methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization'],
    })
);

app.use(
    session({
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: false,
        cookie: {
            secure: process.env.NODE_ENV === "production",
            httpOnly: true,
            maxAge: 5 * 60 * 1000,
        },
        name: "oauth.session",
    })
);

// Validation schemas
const signupSchema = z.object({
    email: z.string().email("Invalid email format"),
    password: z
        .string()
        .min(8, "Password must be at least 8 characters")
        .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
        .regex(/[a-z]/, "Password must contain at least one lowercase letter")
        .regex(/[0-9]/, "Password must contain at least one number"),
    name: z.string().min(3, "Name must be at least 3 characters"),
});

const loginSchema = z.object({
    email: z.string().email("Invalid email format"),
    password: z.string().min(1, "Password is required"),
});

const postSchema = z.object({
    title: z.string().min(3, "Title must be at least 3 characters"),
    content: z.string().min(12, "Content must be at least 12 characters"),
});

const passwordResetRequestSchema = z.object({
    email: z.string().email("Invalid email format"),
});

const passwordResetSchema = z.object({
    token: z.string().min(1, "Reset token is required"),
    newPassword: z
        .string()
        .min(8, "Password must be at least 8 characters")
        .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
        .regex(/[a-z]/, "Password must contain at least one lowercase letter")
        .regex(/[0-9]/, "Password must contain at least one number"),
});

const refreshTokenSchema = z.object({
    refreshToken: z.string().min(1, "Refresh token is required"),
});

// Validation middleware
const validate = (schema) => (req, res, next) => {
    try {
        schema.parse(req.body);
        next();
    } catch (err) {
        const firstError = err.errors?.[0];
        const message = firstError?.message || "Validation failed";

        return res.status(400).json({
            error: message,
            details: err.errors,
        });
    }
};

// Helper function to generate verification token
function generateVerificationToken() {
    return crypto.randomBytes(32).toString("hex");
}

// Helper function to send verification email
async function sendVerificationEmail(email, token, name) {
    const verificationUrl = `${process.env.FRONTEND_ORIGIN}/verify-email?token=${token}`;

    // If email is not configured, just log the verification URL for development
    if (!transporter) {
        console.log(`📧 Email not configured. Verification URL for ${email}:`);
        console.log(`🔗 ${verificationUrl}`);
        console.log(`ℹ️  In development mode, you can manually verify by visiting this URL`);
        return; // Don't throw error, just return
    }

    try {
        await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: email,
            subject: "Verify Your Email Address",
            html: `
        <h1>Welcome ${name}!</h1>
        <p>Please verify your email address by clicking the link below:</p>
        <a href="${verificationUrl}">Verify Email</a>
        <p>This link will expire in 24 hours.</p>
        <p>If you didn't create an account, please ignore this email.</p>
      `,
        });
        console.log(`✓ Verification email sent to ${email}`);
    } catch (error) {
        console.error("❌ Error sending verification email:", error);
        throw new Error("Failed to send verification email");
    }
}

// Helper function to send password reset email
async function sendPasswordResetEmail(email, token, name) {
    const resetUrl = `${process.env.FRONTEND_ORIGIN}/reset-password?token=${token}`;

    try {
        await transporter.sendMail({
            from: process.env.SMTP_FROM,
            to: email,
            subject: "Password Reset Request",
            html: `
        <h1>Hello ${name},</h1>
        <p>You requested to reset your password. Click the link below to proceed:</p>
        <a href="${resetUrl}">Reset Password</a>
        <p>This link will expire in 1 hour.</p>
        <p>If you didn't request this, please ignore this email and your password will remain unchanged.</p>
      `,
        });
        console.log(`Password reset email sent to ${email}`);
    } catch (error) {
        console.error("Error sending password reset email:", error);
        throw new Error("Failed to send password reset email");
    }
}

// Google OAuth strategy
passport.use(
    new GoogleStrategy(
        {
            clientID: process.env.GOOGLE_CLIENT_ID,
            clientSecret: process.env.GOOGLE_CLIENT_SECRET,
            callbackURL: process.env.GOOGLE_CALLBACK_URL,
        },
        async (_, __, profile, done) => {
            try {
                console.log("Google profile received:", profile.emails?.[0]?.value);

                let { data: user } = await supabase
                    .from("users")
                    .select("*")
                    .eq("email", profile.emails?.[0]?.value)
                    .single();

                if (!user) {
                    console.log("Creating new user...");
                    const { data: newUser, error } = await supabase
                        .from("users")
                        .insert([
                            {
                                email: profile.emails?.[0]?.value,
                                name: profile.displayName,
                                password: null,
                                email_verified: true, // Google accounts are pre-verified
                                verification_token: null,
                            },
                        ])
                        .select()
                        .single();

                    if (error) {
                        console.error("Error creating user:", error);
                        return done(error, null);
                    }
                    user = newUser;
                }

                console.log("User authenticated:", user.email);
                return done(null, user);
            } catch (err) {
                console.error("Google auth error:", err);
                return done(err, null);
            }
        }
    )
);

passport.serializeUser((user, done) => {
    done(null, user);
});

passport.deserializeUser((user, done) => {
    done(null, user);
});

app.use(passport.initialize());
app.use(passport.session());

// JWT authentication middleware
function authenticateToken(req, res, next) {
    const authHeader = req.headers["authorization"];
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) return res.status(401).json({ error: "No token provided" });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: "Invalid or expired token" });
        req.user = user;
        next();
    });
}

// Email verification check middleware
function requireVerifiedEmail(req, res, next) {
    if (!req.user.email_verified) {
        return res.status(403).json({
            error: "Email not verified",
            message: "Please verify your email address before accessing this resource",
        });
    }
    next();
}

// Google OAuth routes
app.get("/auth/google", (req, res, next) => {
    console.log("Initiating Google OAuth...");
    passport.authenticate("google", {
        scope: ["profile", "email"],
        accessType: "offline",
        prompt: "consent",
    })(req, res, next);
});

app.get(
    "/auth/google/callback",
    passport.authenticate("google", { failureRedirect: "/login" }),
    (req, res) => {
        try {
            console.log("Google callback successful, generating tokens...");

            const accessToken = jwt.sign(
                { id: req.user.id, email: req.user.email, email_verified: req.user.email_verified },
                JWT_SECRET,
                { expiresIn: "1h" }
            );

            const refreshToken = jwt.sign(
                { id: req.user.id, email: req.user.email },
                JWT_REFRESH_SECRET,
                { expiresIn: "7d" }
            );

            res.redirect(
                `${process.env.FRONTEND_ORIGIN}/auth/google/callback?token=${accessToken}&refreshToken=${refreshToken}`
            );
        } catch (error) {
            console.error("Callback error:", error);
            res.redirect(`${process.env.FRONTEND_ORIGIN}/auth/error`);
        }
    }
);

// User registration with email verification
app.post("/signup", generalLimiter, validate(signupSchema), async (req, res) => {
    const { name, email, password } = req.body;
    try {
        const { data: existingUser } = await supabase
            .from("users")
            .select("*")
            .eq("email", email)
            .single();

        if (existingUser) {
            return res.status(400).json({ error: "User already exists" });
        }

        const hashedPassword = await bcrypt.hash(password, 12);
        const verificationToken = generateVerificationToken();
        const verificationExpiry = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24 hours

        // In development mode, skip email verification
        const skipEmailVerification = process.env.SKIP_EMAIL_VERIFICATION === 'true';

        const { data, error } = await supabase
            .from("users")
            .insert([
                {
                    name,
                    email,
                    password: hashedPassword,
                    email_verified: skipEmailVerification,
                    verification_token: skipEmailVerification ? null : verificationToken,
                    verification_expiry: skipEmailVerification ? null : verificationExpiry.toISOString(),
                },
            ])
            .select()
            .single();

        if (error) return res.status(400).json({ error: error.message });

        // Send verification email only if not skipping verification
        let message = "User registered successfully.";
        if (!skipEmailVerification) {
            try {
                await sendVerificationEmail(email, verificationToken, name);
                message = transporter ?
                    "User registered successfully. Please check your email to verify your account." :
                    "User registered successfully. Check server console for verification link.";
            } catch (emailError) {
                console.error("Failed to send verification email:", emailError);
                message = "User registered successfully, but email could not be sent.";
            }
        } else {
            message = "User registered successfully. Email verification skipped in development mode.";
        }

        const accessToken = jwt.sign(
            { id: data.id, email: data.email, email_verified: data.email_verified },
            JWT_SECRET,
            { expiresIn: "1h" }
        );

        const refreshToken = jwt.sign(
            { id: data.id, email: data.email },
            JWT_REFRESH_SECRET,
            { expiresIn: "7d" }
        );

        res.status(201).json({
            message,
            token: accessToken,
            refreshToken,
            user: { id: data.id, name: data.name, email: data.email, email_verified: data.email_verified },
        });
    } catch (err) {
        console.error("Signup error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Email verification endpoint
app.get("/verify-email", generalLimiter, async (req, res) => {
    const { token } = req.query;

    if (!token) {
        return res.status(400).json({ error: "Verification token is required" });
    }

    try {
        const { data: user, error } = await supabase
            .from("users")
            .select("*")
            .eq("verification_token", token)
            .single();

        if (error || !user) {
            return res.status(400).json({ error: "Invalid verification token" });
        }

        if (user.email_verified) {
            return res.status(400).json({ error: "Email already verified" });
        }

        if (new Date(user.verification_expiry) < new Date()) {
            return res.status(400).json({ error: "Verification token has expired" });
        }

        const { error: updateError } = await supabase
            .from("users")
            .update({
                email_verified: true,
                verification_token: null,
                verification_expiry: null,
            })
            .eq("id", user.id);

        if (updateError) {
            return res.status(400).json({ error: "Failed to verify email" });
        }

        res.json({ message: "Email verified successfully" });
    } catch (err) {
        console.error("Verification error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Resend verification email
app.post("/resend-verification", generalLimiter, authenticateToken, async (req, res) => {
    try {
        const { data: user, error } = await supabase
            .from("users")
            .select("*")
            .eq("id", req.user.id)
            .single();

        if (error || !user) {
            return res.status(404).json({ error: "User not found" });
        }

        if (user.email_verified) {
            return res.status(400).json({ error: "Email already verified" });
        }

        const verificationToken = generateVerificationToken();
        const verificationExpiry = new Date(Date.now() + 24 * 60 * 60 * 1000);

        const { error: updateError } = await supabase
            .from("users")
            .update({
                verification_token: verificationToken,
                verification_expiry: verificationExpiry.toISOString(),
            })
            .eq("id", user.id);

        if (updateError) {
            return res.status(400).json({ error: "Failed to generate new token" });
        }

        try {
            await sendVerificationEmail(user.email, verificationToken, user.name);
            if (transporter) {
                res.json({ message: "Verification email sent successfully" });
            } else {
                res.json({
                    message: "Development mode: Check server console for verification link",
                    developmentMode: true
                });
            }
        } catch (emailError) {
            console.error("Failed to send verification email:", emailError);
            res.json({
                message: "Account created but email could not be sent. Please contact support.",
                emailError: true
            });
        }
    } catch (err) {
        console.error("Resend verification error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// User login
app.post("/login", authLimiter, validate(loginSchema), async (req, res) => {
    const { email, password } = req.body;
    try {
        const { data: user, error } = await supabase
            .from("users")
            .select("*")
            .eq("email", email)
            .single();

        if (error || !user) {
            return res.status(401).json({ error: "Invalid credentials" });
        }

        if (!user.password) {
            return res.status(401).json({ error: "Please login with Google" });
        }

        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ error: "Invalid credentials" });
        }

        const accessToken = jwt.sign(
            { id: user.id, email: user.email, email_verified: user.email_verified },
            JWT_SECRET,
            { expiresIn: "1h" }
        );

        const refreshToken = jwt.sign(
            { id: user.id, email: user.email },
            JWT_REFRESH_SECRET,
            { expiresIn: "7d" }
        );

        res.json({
            token: accessToken,
            refreshToken,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                email_verified: user.email_verified,
            },
        });
    } catch (err) {
        console.error("Login error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Token refresh endpoint
app.post("/refresh-token", generalLimiter, validate(refreshTokenSchema), async (req, res) => {
    const { refreshToken } = req.body;

    try {
        const decoded = jwt.verify(refreshToken, JWT_REFRESH_SECRET);

        const { data: user, error } = await supabase
            .from("users")
            .select("*")
            .eq("id", decoded.id)
            .single();

        if (error || !user) {
            return res.status(401).json({ error: "Invalid refresh token" });
        }

        const newAccessToken = jwt.sign(
            { id: user.id, email: user.email, email_verified: user.email_verified },
            JWT_SECRET,
            { expiresIn: "1h" }
        );

        res.json({ token: newAccessToken });
    } catch (err) {
        console.error("Token refresh error:", err);
        return res.status(403).json({ error: "Invalid or expired refresh token" });
    }
});

// Password reset request
app.post(
    "/password-reset-request",
    passwordResetLimiter,
    validate(passwordResetRequestSchema),
    async (req, res) => {
        const { email } = req.body;

        try {
            const { data: user, error } = await supabase
                .from("users")
                .select("*")
                .eq("email", email)
                .single();

            // Always return success to prevent email enumeration
            if (error || !user) {
                return res.json({
                    message: "If an account exists with that email, a password reset link has been sent.",
                });
            }

            if (!user.password) {
                // OAuth user, no password to reset
                return res.json({
                    message: "If an account exists with that email, a password reset link has been sent.",
                });
            }

            const resetToken = generateVerificationToken();
            const resetExpiry = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

            const { error: updateError } = await supabase
                .from("users")
                .update({
                    reset_token: resetToken,
                    reset_expiry: resetExpiry.toISOString(),
                })
                .eq("id", user.id);

            if (updateError) {
                console.error("Failed to save reset token:", updateError);
                return res.json({
                    message: "If an account exists with that email, a password reset link has been sent.",
                });
            }

            try {
                await sendPasswordResetEmail(email, resetToken, user.name);
            } catch (emailError) {
                console.error("Failed to send password reset email:", emailError);
            }

            res.json({
                message: "If an account exists with that email, a password reset link has been sent.",
            });
        } catch (err) {
            console.error("Password reset request error:", err);
            res.json({
                message: "If an account exists with that email, a password reset link has been sent.",
            });
        }
    }
);

// Password reset
app.post(
    "/password-reset",
    generalLimiter,
    validate(passwordResetSchema),
    async (req, res) => {
        const { token, newPassword } = req.body;

        try {
            const { data: user, error } = await supabase
                .from("users")
                .select("*")
                .eq("reset_token", token)
                .single();

            if (error || !user) {
                return res.status(400).json({ error: "Invalid or expired reset token" });
            }

            if (new Date(user.reset_expiry) < new Date()) {
                return res.status(400).json({ error: "Reset token has expired" });
            }

            const hashedPassword = await bcrypt.hash(newPassword, 12);

            const { error: updateError } = await supabase
                .from("users")
                .update({
                    password: hashedPassword,
                    reset_token: null,
                    reset_expiry: null,
                })
                .eq("id", user.id);

            if (updateError) {
                return res.status(400).json({ error: "Failed to reset password" });
            }

            res.json({ message: "Password reset successfully" });
        } catch (err) {
            console.error("Password reset error:", err);
            res.status(500).json({ error: "Server error" });
        }
    }
);

// Get user profile
app.get("/profile", authenticateToken, async (req, res) => {
    try {
        const { data: user, error } = await supabase
            .from("users")
            .select("*")
            .eq("id", req.user.id)
            .single();

        if (error || !user) {
            return res.status(404).json({ error: "User not found" });
        }

        res.json({
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                email_verified: user.email_verified,
            },
        });
    } catch (err) {
        console.error("Profile error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Get all posts (requires verified email)
app.get("/posts", authenticateToken, requireVerifiedEmail, async (req, res) => {
    try {
        console.log("GET /posts - User ID:", req.user.id);

        const { data: posts, error } = await supabase
            .from("posts")
            .select("*")
            .eq("user_id", req.user.id)
            .order("id", { ascending: false });

        if (error) {
            console.error("Get posts error:", error);
            return res.status(400).json({ error: error.message });
        }

        console.log("GET /posts - Found posts:", posts?.length || 0);
        res.json({ posts });
    } catch (err) {
        console.error("Get posts error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Create new post (requires verified email)
app.post(
    "/posts",
    authenticateToken,
    requireVerifiedEmail,
    validate(postSchema),
    async (req, res) => {
        const { title, content } = req.body;
        try {
            console.log("POST /posts - User ID:", req.user.id, "Title:", title);

            const { data: post, error } = await supabase
                .from("posts")
                .insert([
                    {
                        title,
                        content,
                        user_id: req.user.id,
                    },
                ])
                .select()
                .single();

            if (error) {
                console.error("Create post error:", error);
                return res.status(400).json({ error: error.message });
            }

            console.log("POST /posts - Created post:", post);
            res.status(201).json({ post });
        } catch (err) {
            console.error("Create post error:", err);
            res.status(500).json({ error: "Server error" });
        }
    }
);

// Update existing post (requires verified email)
app.put(
    "/posts/:id",
    authenticateToken,
    requireVerifiedEmail,
    validate(postSchema),
    async (req, res) => {
        const { id } = req.params;
        const { title, content } = req.body;
        try {
            const { data: existingPost } = await supabase
                .from("posts")
                .select("*")
                .eq("id", id)
                .eq("user_id", req.user.id)
                .single();

            if (!existingPost) {
                return res.status(404).json({ error: "Post not found or unauthorized" });
            }

            const { data: post, error } = await supabase
                .from("posts")
                .update({ title, content })
                .eq("id", id)
                .eq("user_id", req.user.id)
                .select()
                .single();

            if (error) {
                return res.status(400).json({ error: error.message });
            }

            res.json({ post });
        } catch (err) {
            console.error("Update post error:", err);
            res.status(500).json({ error: "Server error" });
        }
    }
);

// Delete post (requires verified email)
app.delete("/posts/:id", authenticateToken, requireVerifiedEmail, async (req, res) => {
    const { id } = req.params;
    try {
        const { error } = await supabase
            .from("posts")
            .delete()
            .eq("id", id)
            .eq("user_id", req.user.id);

        if (error) {
            return res.status(400).json({ error: error.message });
        }

        res.json({ message: "Post deleted successfully" });
    } catch (err) {
        console.error("Delete post error:", err);
        res.status(500).json({ error: "Server error" });
    }
});

// Health check endpoint
app.get('/health', (req, res) => {
    res.json({
        status: 'OK',
        message: 'Notes API Server is running',
        timestamp: new Date().toISOString(),
        version: '1.0.0'
    });
});

// API info endpoint
app.get('/api', (req, res) => {
    res.json({
        name: 'Notes API',
        version: '1.0.0',
        description: 'RESTful API for Notes application with authentication',
        endpoints: {
            auth: {
                'POST /signup': 'Register new user',
                'POST /login': 'User login',
                'POST /refresh-token': 'Refresh access token',
                'GET /profile': 'Get user profile',
                'GET /verify-email': 'Verify email address',
                'POST /resend-verification': 'Resend verification email',
                'POST /password-reset-request': 'Request password reset',
                'POST /password-reset': 'Reset password',
            },
            notes: {
                'GET /posts': 'Get all user notes',
                'POST /posts': 'Create new note',
                'PUT /posts/:id': 'Update note',
                'DELETE /posts/:id': 'Delete note',
            },
            oauth: {
                'GET /auth/google': 'Google OAuth login',
                'GET /auth/google/callback': 'Google OAuth callback',
            }
        }
    });
});

// 404 handler for API routes
app.use((req, res) => {
    res.status(404).json({
        error: 'API endpoint not found',
        message: `The endpoint ${req.method} ${req.originalUrl} does not exist`,
        availableEndpoints: '/api'
    });
});

// Environment variables validation
const requiredEnvVars = [
    'SUPABASE_URL',
    'SUPABASE_KEY',
    'JWT_SECRET',
    'SESSION_SECRET'
];

const missingEnvVars = requiredEnvVars.filter(varName => !process.env[varName]);

if (missingEnvVars.length > 0) {
    console.error('❌ Missing required environment variables:', missingEnvVars);
    console.error('❌ Please check your .env file');
    process.exit(1);
}

// Start server
if (process.env.NODE_ENV !== "test") {
    app.listen(PORT, () => {
        console.log(`✓ Notes API Server running on port ${PORT}`);
        console.log(`✓ Health check: http://localhost:${PORT}/health`);
        console.log(`✓ API documentation: http://localhost:${PORT}/api`);
        console.log(`✓ Frontend should connect to: http://localhost:${PORT}`);
        console.log(`✓ Environment variables loaded: ${Object.keys(process.env).filter(key => key.startsWith('SUPABASE_') || key.startsWith('JWT_') || key === 'SESSION_SECRET').length} critical vars`);
    });
}

export default app;