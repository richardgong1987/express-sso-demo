require("dotenv").config();

const express = require("express");
const session = require("express-session");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;

const app = express();

app.use(session({
    secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false, cookie: {
        httpOnly: true, secure: false, sameSite: "lax",
    },
}));

app.use(passport.initialize());
app.use(passport.session());

passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: "/auth/google/callback",
}, async (accessToken, refreshToken, profile, done) => {
    const user = {
        googleId: profile.id,
        displayName: profile.displayName,
        email: profile.emails?.[0]?.value,
        photo: profile.photos?.[0]?.value,
    };

    return done(null, user);
}));

passport.serializeUser((user, done) => {
    done(null, user);
});

passport.deserializeUser((user, done) => {
    done(null, user);
});

function requireLogin(req, res, next) {
    if (!req.isAuthenticated()) {
        return res.status(401).json({message: "Not authenticated"});
    }

    next();
}

app.get("/", (req, res) => {
    res.send(`
    <h1>Home</h1>
    <a href="/auth/google">Login with Google</a>
  `);
});

app.get("/auth/google", passport.authenticate("google", {
    scope: ["profile", "email"],
}));

app.get("/auth/google/callback", passport.authenticate("google", {
    failureRedirect: "/login-failed",
}), (req, res) => {
    res.redirect("/profile");
});

app.get("/profile", requireLogin, (req, res) => {
    res.json({
        message: "Login successful", user: req.user,
    });
});

app.get("/logout", (req, res, next) => {
    req.logout((err) => {
        if (err) {
            return next(err);
        }

        req.session.destroy(() => {
            res.redirect("/");
        });
    });
});

app.get("/login-failed", (req, res) => {
    res.status(401).send("Google login failed");
});

app.listen(3000, () => {
    console.log("Server running on http://localhost:3000");
});