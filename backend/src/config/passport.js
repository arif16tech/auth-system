import passport from 'passport';
import { Strategy as GoogleStrategy } from 'passport-google-oauth20';
import crypto from 'crypto';
import { User } from '../models/user.model.js';
import { ENV } from './env.js';

// If Google Client keys aren't provided yet, we shouldn't crash the server.
if (ENV.GOOGLE_CLIENT_ID && ENV.GOOGLE_CLIENT_SECRET) {
  passport.use(
    new GoogleStrategy(
      {
        clientID: ENV.GOOGLE_CLIENT_ID,
        clientSecret: ENV.GOOGLE_CLIENT_SECRET,
        callbackURL: '/api/auth/google/callback',
      },
      async (accessToken, refreshToken, profile, done) => {
        try {
          // Check if user already exists
          let user = await User.findOne({ email: profile.emails[0].value });

          if (!user) {
            // Create user automatically without a password
            user = await User.create({
              name: profile.displayName,
              email: profile.emails[0].value,
              isVerified: true, // OAuth verification handles it
              authProviders: [{ provider: 'google', providerId: profile.id }]
            });
          } else {
            // Check if Google provider is linked, if not link it
            const hasGoogle = user.authProviders.some(p => p.provider === 'google');
            if (!hasGoogle) {
              user.authProviders.push({ provider: 'google', providerId: profile.id });
              await user.save();
            }
          }

          // Pass user object to the next step
          return done(null, user);
        } catch (error) {
          return done(error, false);
        }
      }
    )
  );
} else {
  console.warn('⚠️ Google OAuth parameters are missing from .env. Google login will fail.');
}

export default passport;
