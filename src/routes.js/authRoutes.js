const express        = require('express');
const router         = express.Router();
const passport       = require('passport');
const authController = require('../controllers/authController');
const mfaController  = require('../controllers/mfaController');
const { authenticate } = require('../middlewares/authMiddleware');
const { loginLimiter }  = require('../middlewares/rateLimiter');
const { generateTokens } = require('../middlewares/authMiddleware');

// ── Registro e Login ─────────────────────────────────────────────────────────
router.post('/register', authController.register);
router.post('/login',    loginLimiter, authController.login);
router.post('/refresh',  authController.refresh);

// ── Sessão ───────────────────────────────────────────────────────────────────
router.post('/login-session',  authController.loginSession);
router.post('/logout-session', authController.logoutSession);

// ── MFA ──────────────────────────────────────────────────────────────────────
router.post('/mfa/setup',  authenticate, mfaController.setupMFA);
router.post('/mfa/verify', authenticate, mfaController.verifyMFA);
router.post('/mfa/login',  mfaController.loginWithMFA);

// ── Google OAuth ─────────────────────────────────────────────────────────────
router.get('/google', passport.authenticate('google', { scope: ['profile', 'email'] }));

router.get('/google/callback',
  passport.authenticate('google', { failureRedirect: '/login' }),
  (req, res) => {
    const tokens = generateTokens(req.user.id);
    res.redirect(`/auth/success?token=${tokens.access}`);
  }
);

module.exports = router;
