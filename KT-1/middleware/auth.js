const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const userModel = require('../models/user');

// мидлвар для проверки токена
// если токен норм - пропускаем дальше, если нет - 401
function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Токен не предоставлен' });
  }

  const token = authHeader.split(' ')[1];

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    // проверяем что сессия активна (нельзя сидеть с двух устройств)
    if (!userModel.isActiveSession(decoded.userId, decoded.tokenId)) {
      return res.status(401).json({ error: 'Сессия недействительна. Возможно, выполнен вход с другого устройства' });
    }

    req.user = decoded;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Токен истёк. Выполните вход заново' });
    }
    return res.status(401).json({ error: 'Недействительный токен' });
  }
}

// проверка роли, передаем какие роли допускаем
function authorize(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Доступ запрещён' });
    }
    next();
  };
}

// ограничение на 3 попытки входа в минуту чтоб не брутфорсили
const loginRateLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 минута
  max: 3,
  message: { error: 'Слишком много попыток входа. Попробуйте через минуту' },
  standardHeaders: true,
  legacyHeaders: false,
  validate: { trustProxy: false, xForwardedForHeader: false },
});

module.exports = { authenticate, authorize, loginRateLimiter };
