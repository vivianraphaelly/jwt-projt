const jwt    = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const User   = require('../models/User');

// ── Gerar par de tokens ───────────────────────────────────────────────────────
function generateTokens(userId) {
  const access = jwt.sign(
    { sub: userId },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN }   // 15 minutos
  );
  const refresh = jwt.sign(
    { sub: userId },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: process.env.JWT_REFRESH_EXPIRES_IN } // 7 dias
  );
  return { access, refresh };
}

// ── Middleware: validar Bearer token ─────────────────────────────────────────
exports.authenticate = async (req, res, next) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer '))
    return res.status(401).json({ error: 'Token nao fornecido' });

  try {
    const payload = jwt.verify(auth.slice(7), process.env.JWT_SECRET);
    req.user = await User.findByPk(payload.sub);
    if (!req.user) return res.status(401).json({ error: 'Usuario nao encontrado' });
    next();
  } catch (err) {
    res.status(401).json({ error: 'Token invalido ou expirado' });
  }
};

// ── Middleware: validar sessão ────────────────────────────────────────────────
exports.authenticateSession = async (req, res, next) => {
  if (!req.session?.userId)
    return res.status(401).json({ error: 'Sessao nao iniciada' });

  req.user = await User.findByPk(req.session.userId);
  if (!req.user) return res.status(401).json({ error: 'Usuario nao encontrado' });
  next();
};

exports.generateTokens = generateTokens;
