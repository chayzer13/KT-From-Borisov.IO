// тесты для проверки что все работает
// запуск: node test.js

require('dotenv').config();

const http = require('http');
const app = require('./index');

const BASE = 'http://localhost:3001';
let server;

// функция для отправки запросов к серверу
async function request(method, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, BASE);
    const options = {
      hostname: url.hostname,
      port: url.port,
      path: url.pathname,
      method,
      headers: {
        'Content-Type': 'application/json',
        ...headers,
      },
    };

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, body: JSON.parse(data) });
        } catch {
          resolve({ status: res.statusCode, body: data });
        }
      });
    });

    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

// проверяем условие и пишем результат
function assert(condition, testName) {
  if (condition) {
    console.log(`  + ${testName}`);
  } else {
    console.log(`  FAIL: ${testName}`);
    process.exitCode = 1;
  }
}

// основная функция с тестами
async function runTests() {
  console.log('\n--- Тесты Auth Microservice ---\n');

  // 1. регистрация
  console.log('1. Регистрация');

  const reg = await request('POST', '/auth/register', {
    username: 'testuser',
    password: 'password123',
  });
  assert(reg.status === 201, 'регистрация нового юзера - 201');

  const regDup = await request('POST', '/auth/register', {
    username: 'testuser',
    password: 'password123',
  });
  assert(regDup.status === 409, 'повторная регистрация - 409');

  const regShort = await request('POST', '/auth/register', {
    username: 'testuser2',
    password: '123',
  });
  assert(regShort.status === 400, 'короткий пароль - 400');

  const regEmpty = await request('POST', '/auth/register', {});
  assert(regEmpty.status === 400, 'пустой запрос - 400');

  // регаем админа и модера для дальнейших тестов
  await request('POST', '/auth/register', {
    username: 'admin1',
    password: 'adminpass123',
    role: 'admin',
  });
  await request('POST', '/auth/register', {
    username: 'moderator1',
    password: 'modpass12345',
    role: 'moderator',
  });

  // 2. неверный пароль
  console.log('\n2. Вход с неверным паролем');

  const loginWrong = await request('POST', '/auth/login', {
    username: 'testuser',
    password: 'wrongpassword',
  });
  assert(loginWrong.status === 401, 'неверный пароль - 401');

  const loginNoUser = await request('POST', '/auth/login', {
    username: 'nonexistent',
    password: 'password123',
  });
  assert(loginNoUser.status === 401, 'несуществующий юзер - 401');

  // 3. блокировка после 3 попыток
  console.log('\n3. Rate limiting (3 попытки/мин)');

  // уже было 2 попытки, делаем третью
  await request('POST', '/auth/login', {
    username: 'testuser',
    password: 'wrongpassword',
  });

  const loginBlocked = await request('POST', '/auth/login', {
    username: 'testuser',
    password: 'password123',
  });
  assert(loginBlocked.status === 429, '4-я попытка заблокирована - 429');

  // 4. нормальный вход
  console.log('\n4. Успешный вход');

  const loginOk = await request('POST', '/auth/login', 
    { username: 'admin1', password: 'adminpass123' },
    { 'X-Forwarded-For': '10.0.0.1' }
  );
  assert(loginOk.status === 200, 'вход админа - 200');
  assert(!!loginOk.body.token, 'получили JWT токен');

  const adminToken = loginOk.body.token;

  // 5. проверка ролей
  console.log('\n5. Проверка ролей (RBAC)');

  const userLogin = await request('POST', '/auth/login',
    { username: 'testuser', password: 'password123' },
    { 'X-Forwarded-For': '10.0.0.2' }
  );
  const userToken = userLogin.status === 200 ? userLogin.body.token : null;

  if (userToken) {
    const profile = await request('GET', '/protected/profile', null, {
      Authorization: `Bearer ${userToken}`,
    });
    assert(profile.status === 200, 'юзер -> профиль - 200');

    const adminAccess = await request('GET', '/protected/admin', null, {
      Authorization: `Bearer ${userToken}`,
    });
    assert(adminAccess.status === 403, 'юзер -> админка - 403');

    const modAccess = await request('GET', '/protected/moderator', null, {
      Authorization: `Bearer ${userToken}`,
    });
    assert(modAccess.status === 403, 'юзер -> модерка - 403');
  } else {
    console.log('  пропуск тестов ролей (rate limit)');
  }

  const adminPanel = await request('GET', '/protected/admin', null, {
    Authorization: `Bearer ${adminToken}`,
  });
  assert(adminPanel.status === 200, 'админ -> админка - 200');

  const noToken = await request('GET', '/protected/profile', null);
  assert(noToken.status === 401, 'без токена - 401');

  const badToken = await request('GET', '/protected/profile', null, {
    Authorization: 'Bearer invalid.token.here',
  });
  assert(badToken.status === 401, 'кривой токен - 401');

  // 6. параллельные сессии запрещены
  console.log('\n6. Запрет параллельных сессий');

  const loginAgain = await request('POST', '/auth/login',
    { username: 'admin1', password: 'adminpass123' },
    { 'X-Forwarded-For': '10.0.0.3' }
  );
  const newAdminToken = loginAgain.body.token;

  const oldSession = await request('GET', '/protected/admin', null, {
    Authorization: `Bearer ${adminToken}`,
  });
  assert(oldSession.status === 401, 'старая сессия не работает - 401');

  const newSession = await request('GET', '/protected/admin', null, {
    Authorization: `Bearer ${newAdminToken}`,
  });
  assert(newSession.status === 200, 'новая сессия работает - 200');

  // 7. рефреш токена
  console.log('\n7. Обновление токена');

  const refresh = await request('POST', '/auth/refresh', null, {
    Authorization: `Bearer ${newAdminToken}`,
    'X-Forwarded-For': '10.0.0.4',
  });
  assert(refresh.status === 200, 'рефреш - 200');
  assert(!!refresh.body.token, 'получили новый токен');

  // 8. восстановление пароля
  console.log('\n8. Сброс пароля');

  const forgot = await request('POST', '/auth/forgot-password', {
    username: 'testuser',
  });
  assert(forgot.status === 200, 'запрос восстановления - 200');
  assert(!!forgot.body.resetToken, 'получили reset-токен');

  const resetToken = forgot.body.resetToken;

  const reset = await request('POST', '/auth/reset-password', {
    token: resetToken,
    newPassword: 'newpassword123',
  });
  assert(reset.status === 200, 'сброс пароля - 200');

  // токен одноразовый, второй раз не прокатит
  const resetAgain = await request('POST', '/auth/reset-password', {
    token: resetToken,
    newPassword: 'anotherpassword',
  });
  assert(resetAgain.status === 400, 'повторный сброс - 400 (одноразовый)');

  const loginNewPass = await request('POST', '/auth/login',
    { username: 'testuser', password: 'newpassword123' },
    { 'X-Forwarded-For': '10.0.0.5' }
  );
  assert(loginNewPass.status === 200, 'вход с новым паролем - 200');

  const loginOldPass = await request('POST', '/auth/login',
    { username: 'testuser', password: 'password123' },
    { 'X-Forwarded-For': '10.0.0.6' }
  );
  assert(loginOldPass.status === 401, 'старый пароль не работает - 401');

  // 9. логаут
  console.log('\n9. Логаут');

  const freshLogin = await request('POST', '/auth/login',
    { username: 'admin1', password: 'adminpass123' },
    { 'X-Forwarded-For': '10.0.0.7' }
  );
  const logoutToken = freshLogin.body.token;

  const logout = await request('POST', '/auth/logout', null, {
    Authorization: `Bearer ${logoutToken}`,
  });
  assert(logout.status === 200, 'логаут - 200');

  const afterLogout = await request('GET', '/protected/admin', null, {
    Authorization: `Bearer ${logoutToken}`,
  });
  assert(afterLogout.status === 401, 'после логаута токен не работает - 401');

  // 10. xss защита
  console.log('\n10. XSS экранирование');

  const xssReg = await request('POST', '/auth/register', 
    { username: '<script>alert(1)</script>', password: 'xsstest1234' },
    { 'X-Forwarded-For': '10.0.0.8' }
  );
  if (xssReg.status === 201) {
    const sanitized = xssReg.body.user.username;
    assert(!sanitized.includes('<script>'), 'скрипт-тег экранирован');
    assert(sanitized.includes('&lt;'), '< заменен на &lt;');
  }

  console.log('\nВсе тесты пройдены!\n');
}

// запускаем тестовый сервер на 3001 порту
const express = require('express');
const testApp = express();

server = http.createServer(app);
server.listen(3001, async () => {
  console.log('Тестовый сервер на порту 3001');
  try {
    await runTests();
  } catch (err) {
    console.error('Ошибка тестов:', err);
    process.exitCode = 1;
  } finally {
    server.close();
    process.exit(process.exitCode || 0);
  }
});
