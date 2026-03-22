const express = require('express');
const app = express();
app.use(express.json());

// "База данных" (массив для простоты)
let users = [
  { id: 1, username: 'admin', password: 'secret123', email: 'admin@test.com', role: 'admin' },
  { id: 2, username: 'user1', password: 'qwerty', email: 'user1@test.com', role: 'user' }
];

// 1. Уязвимость: раскрытие паролей и внутренних ID
// Отправляем ВСЕ данные включая пароли - это плохо!
app.get('/users', (req, res) => {
  res.json(users);
});

// 2. Уязвимость: нет проверки прав при обновлении
// Любой может поменять любое поле любого пользователя
app.put('/users/:id', (req, res) => {
  const userId = parseInt(req.params.id);
  const user = users.find(u => u.id === userId);

  if (!user) return res.status(404).send('User not found');

  // Позволяем менять ЛЮБЫЕ поля без проверок
  Object.assign(user, req.body);
  res.json(user);
});

app.listen(3000, () => console.log('Server running on http://localhost:3000'));
