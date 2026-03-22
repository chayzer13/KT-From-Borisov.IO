const express = require('express');
const router = express.Router();

const { authenticate, authorize } = require('../middleware/auth');
const userModel = require('../models/user');

// профиль - доступен всем залогиненым
router.get('/profile', authenticate, (req, res) => {
  const user = userModel.findById(req.user.userId);
  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }
  res.json({
    message: 'Профиль пользователя',
    user: userModel.sanitizeUser(user),
  });
});

// панель модера - только moderator и admin
router.get('/moderator', authenticate, authorize('moderator', 'admin'), (req, res) => {
  res.json({
    message: 'Панель модератора',
    info: 'Доступ разрешён для модераторов и администраторов',
  });
});

// админка - только admin
router.get('/admin', authenticate, authorize('admin'), (req, res) => {
  res.json({
    message: 'Панель администратора',
    info: 'Доступ разрешён только для администраторов',
  });
});

module.exports = router;
