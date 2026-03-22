const express = require('express');
const helmet = require('helmet');
const { JSDOM } = require('jsdom');
const createDOMPurify = require('dompurify');

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

const app = express();

app.use(express.urlencoded({ extended: true }));
app.set('view engine', 'ejs');

// Добавляем CSP через helmet — блокируем inline-скрипты
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],  // Блокирует inline-скрипты
  }
}));

// "База данных" комментариев
const comments = [];

// Форма для комментариев (защищённая)
app.get('/', (req, res) => {
  res.render('index-safe', { comments });
});

// Сохранение комментария с санитизацией через DOMPurify
app.post('/comment', (req, res) => {
  const text = req.body.text;

  // Валидация длины (доп. задание — не более 200 символов)
  if (!text || text.length > 200) {
    return res.redirect('/');
  }

  const cleanText = DOMPurify.sanitize(text);  // Санитизация
  comments.push(cleanText);
  res.redirect('/');
});

app.listen(3000, () => console.log('Защищённый сервер запущен на http://localhost:3000'));
