const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const router = express.Router();

const userModel = require('../models/user');
const { loginRateLimiter, authenticate } = require('../middleware/auth');
const { logLoginAttempt, logSecurityEvent } = require('../utils/logger');

const VALID_ROLES = ['user', 'moderator', 'admin'];

// регистрация
router.post('/register', async (req, res) => {
  try {
    const { username, password, role } = req.body;

    // проверяем что все поля заполнены
    if (!username || !password) {
      return res.status(400).json({ error: 'Имя пользователя и пароль обязательны' });
    }

    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Некорректные данные' });
    }

    if (username.length < 3 || username.length > 30) {
      return res.status(400).json({ error: 'Имя пользователя должно быть от 3 до 30 символов' });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: 'Пароль должен содержать минимум 8 символов' });
    }

    // проверяем что такого юзера еще нет
    if (userModel.findByUsername(username)) {
      return res.status(409).json({ error: 'Пользователь с таким именем уже существует' });
    }

    // если роль не указана или какая-то левая - ставим user
    const userRole = role && VALID_ROLES.includes(role) ? role : 'user';

    // хешируем пароль через bcrypt 
    const passwordHash = await bcrypt.hash(password, 10);

    const user = userModel.createUser({
      username,
      passwordHash,
      role: userRole,
    });

    logSecurityEvent({
      event: 'USER_REGISTERED',
      username,
      ip: req.ip,
    });

    res.status(201).json({
      message: 'Пользователь успешно зарегистрирован',
      user: userModel.sanitizeUser(user),
    });
  } catch (err) {
    console.error('Ошибка регистрации:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// логин (с ограничением попыток)
router.post('/login', loginRateLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Имя пользователя и пароль обязательны' });
    }

    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Некорректные данные' });
    }

    const user = userModel.findByUsername(username);

    if (!user) {
      logLoginAttempt({ username, success: false, ip: req.ip, reason: 'Пользователь не найден' });
      return res.status(401).json({ error: 'Неверное имя пользователя или пароль' });
    }

    // сравниваем пароль с хешем
    const isValid = await bcrypt.compare(password, user.passwordHash);
    if (!isValid) {
      logLoginAttempt({ username, success: false, ip: req.ip, reason: 'Неверный пароль' });
      return res.status(401).json({ error: 'Неверное имя пользователя или пароль' });
    }

    // генерим id сессии чтоб потом можно было инвалидировать
    const tokenId = crypto.randomBytes(16).toString('hex');

    // создаем jwt токен на 15 минут
    const token = jwt.sign(
      { userId: user.id, role: user.role, tokenId },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '15m' }
    );

    // сохраняем сессию (старая автоматически затирается)
    userModel.setActiveSession(user.id, tokenId);
    userModel.updateLastLogin(user.id);

    logLoginAttempt({ username, success: true, ip: req.ip, reason: 'OK' });

    res.json({
      message: 'Успешный вход',
      token,
      expiresIn: '15 минут',
      user: userModel.sanitizeUser(user),
    });
  } catch (err) {
    console.error('Ошибка входа:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// логаут
router.post('/logout', authenticate, (req, res) => {
  userModel.removeActiveSession(req.user.userId);

  logSecurityEvent({
    event: 'USER_LOGOUT',
    username: `userId:${req.user.userId}`,
    ip: req.ip,
  });

  res.json({ message: 'Выход выполнен успешно' });
});

// обновление токена (чтоб не перелогиниваться каждые 15 мин)
router.post('/refresh', authenticate, (req, res) => {
  try {
    const tokenId = crypto.randomBytes(16).toString('hex');

    const token = jwt.sign(
      { userId: req.user.userId, role: req.user.role, tokenId },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '15m' }
    );

    userModel.setActiveSession(req.user.userId, tokenId);

    logSecurityEvent({
      event: 'TOKEN_REFRESHED',
      username: `userId:${req.user.userId}`,
      ip: req.ip,
    });

    res.json({
      message: 'Токен обновлён',
      token,
      expiresIn: '15 минут',
    });
  } catch (err) {
    console.error('Ошибка обновления токена:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// забыл пароль - генерим одноразовый токен
router.post('/forgot-password', (req, res) => {
  try {
    const { username } = req.body;

    if (!username || typeof username !== 'string') {
      return res.status(400).json({ error: 'Имя пользователя обязательно' });
    }

    const user = userModel.findByUsername(username);

    // отвечаем одинаково чтоб нельзя было узнать есть юзер или нет
    if (!user) {
      return res.json({ message: 'Если пользователь существует, токен восстановления создан' });
    }

    const resetToken = userModel.createResetToken(user.id);

    logSecurityEvent({
      event: 'PASSWORD_RESET_REQUESTED',
      username,
      ip: req.ip,
    });

    // в реале тут надо отправлять на почту
    res.json({
      message: 'Если пользователь существует, токен восстановления создан',
      resetToken,
    });
  } catch (err) {
    console.error('Ошибка запроса восстановления:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

// сброс пароля по токену
router.post('/reset-password', async (req, res) => {
  try {
    const { token, newPassword } = req.body;

    if (!token || !newPassword) {
      return res.status(400).json({ error: 'Токен и новый пароль обязательны' });
    }

    if (typeof newPassword !== 'string' || newPassword.length < 8) {
      return res.status(400).json({ error: 'Пароль должен содержать минимум 8 символов' });
    }

    const userId = userModel.consumeResetToken(token);
    if (!userId) {
      return res.status(400).json({ error: 'Недействительный или истёкший токен восстановления' });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    userModel.updatePassword(userId, passwordHash);

    // убираем старую сессию после смены пароля
    userModel.removeActiveSession(userId);

    logSecurityEvent({
      event: 'PASSWORD_RESET_COMPLETED',
      username: `userId:${userId}`,
      ip: req.ip,
    });

    res.json({ message: 'Пароль успешно изменён. Выполните вход с новым паролем' });
  } catch (err) {
    console.error('Ошибка сброса пароля:', err.message);
    res.status(500).json({ error: 'Внутренняя ошибка сервера' });
  }
});

module.exports = router;
