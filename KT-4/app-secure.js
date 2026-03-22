const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const app = express();

// Подключение к БД (в памяти)
const db = new sqlite3.Database(':memory:');

// Инициализация тестовой БД
db.serialize(() => {
  db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('admin', 'secret123', 1)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('user1', 'qwerty', 0)");
  db.run("INSERT INTO users (username, password, is_admin) VALUES ('user2', 'password', 0)");
});

// Функция логирования подозрительных запросов
function logRequest(username, ip) {
  const timestamp = new Date().toISOString();
  // Проверяем на подозрительные символы
  const suspicious = /['";-]|union|select|drop|insert|update|delete/i.test(username);
  if (suspicious) {
    console.log(`[${timestamp}] ⚠️ ПОДОЗРИТЕЛЬНЫЙ ЗАПРОС от ${ip}: "${username}"`);
  } else {
    console.log(`[${timestamp}] Запрос от ${ip}: "${username}"`);
  }
}

// Главная страница с формой поиска
app.get('/', (req, res) => {
  res.send(`
    <h1>Поиск пользователей (защищённая версия)</h1>
    <form action="/search" method="GET">
      <input type="text" name="username" placeholder="Введите имя пользователя">
      <button type="submit">Найти</button>
    </form>
    <hr>
    <h3>Примеры для тестирования:</h3>
    <ul>
      <li><a href="/search?username=admin">Обычный поиск: admin</a></li>
      <li><a href="/search?username=' OR 1=1 --">Попытка SQL-инъекции (заблокируется)</a></li>
      <li><a href="/search?username=' UNION SELECT id, username, password, is_admin FROM users --">Попытка UNION-атаки (заблокируется)</a></li>
    </ul>
  `);
});

// ЗАЩИЩЁННЫЙ поиск пользователей
app.get('/search', (req, res) => {
  const username = req.query.username || '';

  // Логируем все запросы (доп. задание)
  logRequest(username, req.ip);

  // ✅ Защита 1: Валидация входных данных
  if (!/^[a-zA-Z0-9_]+$/.test(username)) {
    return res.status(400).send(`
      <h2>Ошибка!</h2>
      <p>Недопустимые символы в имени пользователя. Разрешены только буквы, цифры и _</p>
      <br><a href="/">Назад</a>
    `);
  }

  // ✅ Защита 2: Параметризованный запрос (вместо конкатенации)
  db.all("SELECT id, username FROM users WHERE username = ?", [username], (err, rows) => {
    if (err) {
      console.log('Ошибка SQL:', err.message);
      return res.status(500).send('Ошибка БД');
    }
    res.send(`
      <h2>Результаты поиска для: ${username}</h2>
      <pre>${JSON.stringify(rows, null, 2)}</pre>
      <br><a href="/">Назад</a>
    `);
  });
});

app.listen(3001, () => {
  console.log('Защищённый сервер запущен на http://localhost:3001');
});
