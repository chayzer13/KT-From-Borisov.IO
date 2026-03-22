const express = require('express');
const app = express();
const cookieParser = require('cookie-parser');
const csrf = require('csurf');

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.set('view engine', 'ejs');

// Включаем CSRF-защиту
const csrfProtection = csrf({ cookie: true });
app.use(csrfProtection);

// "База данных" пользователя
let user = {
  id: 1,
  email: 'user@example.com'
};

// Главная страница с формой (передаём CSRF-токен)
app.get('/', (req, res) => {
  res.render('profile-protected', { 
    email: user.email,
    csrfToken: req.csrfToken() 
  });
});

// Защищённый обработчик смены email (CSRF-токен проверяется автоматически)
app.post('/update-email', (req, res) => {
  user.email = req.body.email;
  res.redirect('/');
});

// Доп. задание: проверка Referer/Origin заголовков
app.use('/update-email', (req, res, next) => {
  const referer = req.headers.referer || req.headers.origin || '';
  if (!referer.startsWith('http://localhost:3000')) {
    return res.status(403).send('Запрос отклонён: неверный источник');
  }
  next();
});

// Обработка ошибки CSRF
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).send('CSRF-атака заблокирована! Токен недействителен.');
  }
  next(err);
});

app.listen(3000, () => console.log('Защищённый сервер запущен на http://localhost:3000'));
