// passport.js
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;

function setupGooglePassport() {
  passport.use(new GoogleStrategy({
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: "http://localhost:3000/auth/google/callback",
      scope: ["profile", "email"],
      accessType: "offline",
      prompt: "consent"
    },
    (accessToken, refreshToken, profile, done) => {
      // ✅ This function is called after Google redirects
      console.log("Access Token:", accessToken);
      console.log("Refresh Token:", refreshToken);
      done(null, profile);
    }
  ));

  passport.serializeUser((user, done) => done(null, user));
  passport.deserializeUser((obj, done) => done(null, obj));

  return passport;
}

module.exports = setupGooglePassport;