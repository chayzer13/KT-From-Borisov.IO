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

// Главная страница с формой поиска
app.get('/', (req, res) => {
  res.send(`
    <h1>Поиск пользователей</h1>
    <form action="/search" method="GET">
      <input type="text" name="username" placeholder="Введите имя пользователя">
      <button type="submit">Найти</button>
    </form>
    <hr>
    <h3>Примеры для тестирования:</h3>
    <ul>
      <li><a href="/search?username=admin">Обычный поиск: admin</a></li>
      <li><a href="/search?username=' OR 1=1 --">SQL-инъекция: ' OR 1=1 --</a></li>
      <li><a href="/search?username=' UNION SELECT id, username, password, is_admin FROM users --">UNION-атака</a></li>
    </ul>
  `);
});

// УЯЗВИМЫЙ поиск пользователей
// Здесь используется конкатенация строк — это ОПАСНО!
app.get('/search', (req, res) => {
  const username = req.query.username || '';

  // ❌ Уязвимость: конкатенация строк в SQL-запросе
  const sql = `SELECT * FROM users WHERE username = '${username}'`;
  console.log('Выполняемый SQL:', sql);

  db.all(sql, (err, rows) => {
    if (err) {
      console.log('Ошибка SQL:', err.message);
      return res.status(500).send('Ошибка БД: ' + err.message);
    }
    res.send(`
      <h2>Результаты поиска для: ${username}</h2>
      <p>SQL-запрос: <code>${sql}</code></p>
      <pre>${JSON.stringify(rows, null, 2)}</pre>
      <br><a href="/">Назад</a>
    `);
  });
});

app.listen(3000, () => {
  console.log('Уязвимый сервер запущен на http://localhost:3000');
});
