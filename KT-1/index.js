require('dotenv').config();

const express = require('express');
const app = express();

const authRoutes = require('./routes/auth');
const protectedRoutes = require('./routes/protected');

// чтобы express понимал json
app.use(express.json());

// убираем заголовок чтоб не палить что на express
app.disable('x-powered-by');

// для rate limiter чтоб работал за прокси
app.set('trust proxy', 1);

// подключаем роуты
app.use('/auth', authRoutes);
app.use('/protected', protectedRoutes);

// главная страница - просто список эндпоинтов
app.get('/', (req, res) => {
  res.json({
    service: 'Auth Microservice',
    version: '1.0.0',
    endpoints: {
      'POST /auth/register': 'Регистрация',
      'POST /auth/login': 'Вход (3 попытки/мин)',
      'POST /auth/logout': 'Выход',
      'POST /auth/refresh': 'Обновить токен',
      'POST /auth/forgot-password': 'Забыл пароль',
      'POST /auth/reset-password': 'Сброс пароля',
      'GET /protected/profile': 'Профиль',
      'GET /protected/moderator': 'Модератор',
      'GET /protected/admin': 'Админка',
    },
  });
});

// если маршрут не найден
app.use((req, res) => {
  res.status(404).json({ error: 'Маршрут не найден' });
});

// ловим ошибки
app.use((err, req, res, next) => {
  console.error('Ошибка:', err.message);
  res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});

const PORT = process.env.PORT || 3000;

// запускаем сервер только если запустили этот файл напрямую
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Сервер запущен на http://localhost:${PORT}`);
  });
}

module.exports = app;
