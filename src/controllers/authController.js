require('dotenv').config();
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const User     = require('../models/User');
const { generateTokens } = require('../middlewares/authMiddleware');

// ── Registro ──────────────────────────────────────────────────────────────────
exports.register = async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password)
      return res.status(400).json({ error: 'Campos obrigatorios: name, email, password' });

    const exists = await User.findOne({ where: { email } });
    if (exists) return res.status(409).json({ error: 'Email ja cadastrado' });

    const hash = await bcrypt.hash(password, 12);
    const user = await User.create({ name, email, password: hash });
    res.status(201).json({ id: user.id, name: user.name, email: user.email });
  } catch (err) {
    res.status(500).json({ error: 'Erro interno', detail: err.message });
  }
};

// ── Login JWT ─────────────────────────────────────────────────────────────────
exports.login = async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ where: { email } });

    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: 'Credenciais invalidas' });

    const tokens = generateTokens(user.id);
    await user.update({ refreshToken: tokens.refresh });
    res.json({ accessToken: tokens.access, refreshToken: tokens.refresh });
  } catch (err) {
    res.status(500).json({ error: 'Erro interno', detail: err.message });
  }
};

// ── Refresh Token ─────────────────────────────────────────────────────────────
exports.refresh = async (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(400).json({ error: 'Refresh token obrigatorio' });

  try {
    const payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);
    const user    = await User.findByPk(payload.sub);

    if (!user || user.refreshToken !== refreshToken)
      return res.status(401).json({ error: 'Refresh token invalido' });

    const tokens = generateTokens(user.id);
    await user.update({ refreshToken: tokens.refresh }); // rotação
    res.json({ accessToken: tokens.access, refreshToken: tokens.refresh });
  } catch {
    res.status(401).json({ error: 'Refresh token expirado' });
  }
};

// ── Login via Sessão ──────────────────────────────────────────────────────────
exports.loginSession = async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ where: { email } });
    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: 'Credenciais invalidas' });

    req.session.userId = user.id;
    req.session.save();
    res.json({ message: 'Login realizado com sucesso' });
  } catch (err) {
    res.status(500).json({ error: 'Erro interno', detail: err.message });
  }
};

// ── Logout Sessão ─────────────────────────────────────────────────────────────
exports.logoutSession = (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: 'Erro ao encerrar sessao' });
    res.clearCookie('connect.sid');
    res.json({ message: 'Logout realizado' });
  });
};
