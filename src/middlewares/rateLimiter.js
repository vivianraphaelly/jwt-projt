const rateLimit = require('express-rate-limit');

exports.loginLimiter = rateLimit({
  windowMs:              15 * 60 * 1000, // 15 minutos
  max:                   5,              // máx 5 tentativas
  message:               { error: 'Muitas tentativas. Aguarde 15 minutos.' },
  standardHeaders:       true,
  legacyHeaders:         false,
  skipSuccessfulRequests: true,          // não conta logins bem-sucedidos
});
