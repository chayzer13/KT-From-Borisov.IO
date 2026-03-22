const express = require('express');
const bcrypt = require('bcrypt');
const app = express();
app.use(express.json());

// Массив для логов несанкционированного доступа
let accessLogs = [];

// "База данных"
let users = [
  { id: 1, username: 'admin', password: '', email: 'admin@test.com', role: 'admin' },
  { id: 2, username: 'user1', password: '', email: 'user1@test.com', role: 'user' }
];

// Хешируем пароли при запуске
async function hashPasswords() {
  users[0].password = await bcrypt.hash('secret123', 10);
  users[1].password = await bcrypt.hash('qwerty', 10);
}

// Мидлварь для проверки прав администратора
function checkAdmin(req, res, next) {
  // В реальном приложении тут была бы проверка JWT или сессии
  if (req.query.token !== 'admin_token') {
    // Логируем попытку несанкционированного доступа
    const logEntry = {
      time: new Date().toISOString(),
      ip: req.ip,
      method: req.method,
      url: req.originalUrl,
      message: 'Попытка доступа без прав админа'
    };
    accessLogs.push(logEntry);
    console.log('[SECURITY]', JSON.stringify(logEntry));

    return res.status(403).send('Forbidden');
  }
  next();
}

// ЗАЩИТА 1: Фильтрация ответов — пароли и внутренние ID не отдаём
app.get('/users', (req, res) => {
  const safeUsers = users.map(user => ({
    username: user.username,
    email: user.email,
    role: user.role
  }));
  res.json(safeUsers);
});

// ЗАЩИТА 2 + 3: Проверка прав + валидация полей
app.put('/users/:id', checkAdmin, (req, res) => {
  const allowedUpdates = ['email', 'password']; // Только эти поля можно менять
  const updates = Object.keys(req.body);

  const isValid = updates.every(field => allowedUpdates.includes(field));
  if (!isValid) {
    return res.status(400).send('Invalid updates! Allowed fields: ' + allowedUpdates.join(', '));
  }

  const userId = parseInt(req.params.id);
  const user = users.find(u => u.id === userId);
  if (!user) return res.status(404).send('User not found');

  // Обновляем только разрешённые поля
  updates.forEach(field => {
    user[field] = req.body[field];
  });

  // Возвращаем без пароля
  res.json({
    username: user.username,
    email: user.email,
    role: user.role
  });
});

// Эндпоинт для просмотра логов (тоже только для админа)
app.get('/logs', checkAdmin, (req, res) => {
  res.json(accessLogs);
});

// Запуск
hashPasswords().then(() => {
  app.listen(3000, () => console.log('Secure server running on http://localhost:3000'));
});
