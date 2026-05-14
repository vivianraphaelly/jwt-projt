const speakeasy = require('speakeasy');
const QRCode    = require('qrcode');
const bcrypt    = require('bcryptjs');
const User      = require('../models/User');
const { generateTokens } = require('../middlewares/authMiddleware');

// ── Configurar MFA (gera segredo + QR Code) ───────────────────────────────────
exports.setupMFA = async (req, res) => {
  try {
    const secret = speakeasy.generateSecret({
      name:   `MinhaApp (${req.user.email})`,
      length: 20,
    });

    await req.user.update({ mfaSecret: secret.base32 });

    const qrDataUrl = await QRCode.toDataURL(secret.otpauth_url);
    res.json({ secret: secret.base32, qrCode: qrDataUrl });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao configurar MFA', detail: err.message });
  }
};

// ── Verificar e ativar MFA ────────────────────────────────────────────────────
exports.verifyMFA = async (req, res) => {
  try {
    const { token } = req.body;
    const verified  = speakeasy.totp.verify({
      secret:   req.user.mfaSecret,
      encoding: 'base32',
      token,
      window:   1,
    });

    if (!verified) return res.status(401).json({ error: 'Codigo invalido' });

    await req.user.update({ mfaEnabled: true });
    res.json({ message: 'MFA ativado com sucesso' });
  } catch (err) {
    res.status(500).json({ error: 'Erro ao verificar MFA', detail: err.message });
  }
};

// ── Login com MFA obrigatório ─────────────────────────────────────────────────
exports.loginWithMFA = async (req, res) => {
  try {
    const { email, password, mfaToken } = req.body;
    const user = await User.findOne({ where: { email } });

    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: 'Credenciais invalidas' });

    if (user.mfaEnabled) {
      if (!mfaToken)
        return res.status(403).json({ error: 'Codigo MFA obrigatorio', requiresMfa: true });

      const ok = speakeasy.totp.verify({
        secret:   user.mfaSecret,
        encoding: 'base32',
        token:    mfaToken,
        window:   1,
      });
      if (!ok) return res.status(401).json({ error: 'Codigo MFA invalido' });
    }

    const tokens = generateTokens(user.id);
    await user.update({ refreshToken: tokens.refresh });
    res.json({ accessToken: tokens.access, refreshToken: tokens.refresh });
  } catch (err) {
    res.status(500).json({ error: 'Erro interno', detail: err.message });
  }
};
