require('dotenv').config();

const express        = require('express');
const helmet         = require('helmet');
const cors           = require('cors');
const session        = require('express-session');
const passport       = require('passport');
const path           = require('path');
const SequelizeStore = require('connect-session-sequelize')(session.Store);

const sequelize  = require('./config/database');
const authRoutes = require('./routes.js/authRoutes');
const { authenticate } = require('./middlewares/authMiddleware');

require('./config/passport'); // registra a estratégia Google

const app = express();

// ── Segurança e parsing ───────────────────────────────────────────────────────
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ── Arquivos estáticos ────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, '..')));

// ── Sessão com persistência no MySQL ─────────────────────────────────────────
app.use(session({
  secret:            process.env.SESSION_SECRET,
  resave:            false,
  saveUninitialized: false,
  store: new SequelizeStore({ db: sequelize }),
  cookie: {
    secure:   process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge:   24 * 60 * 60 * 1000,
    sameSite: 'strict',
  },
}));

// ── Passport (OAuth) ──────────────────────────────────────────────────────────
app.use(passport.initialize());
app.use(passport.session());

// ── Rotas de autenticação ─────────────────────────────────────────────────────
app.use('/auth', authRoutes);

// ── Rota protegida de exemplo ─────────────────────────────────────────────────
app.get('/profile', authenticate, (req, res) => {
  res.json({ id: req.user.id, name: req.user.name, email: req.user.email });
});

// ── Sincronizar banco e iniciar servidor ──────────────────────────────────────
if (require.main === module) {
  sequelize.sync({ alter: true }).then(() => {
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => console.log(`Servidor rodando em http://localhost:${PORT}`));
  });
}

module.exports = app;
