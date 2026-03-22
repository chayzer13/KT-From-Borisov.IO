const crypto = require('crypto');

// массив юзеров (вместо бд)
const users = [];
let nextId = 1;

// тут храним кто залогинен чтоб нельзя было с двух мест сидеть
const activeSessions = new Map();

// токены для сброса пароля
const resetTokens = new Map();

// создаем юзера
function createUser({ username, passwordHash, role = 'user' }) {
  const user = {
    id: nextId++,
    username,
    passwordHash,
    role,
    lastLogin: null,
  };
  users.push(user);
  return user;
}

// ищем по имени
function findByUsername(username) {
  return users.find((u) => u.username === username) || null;
}

// ищем по id
function findById(id) {
  return users.find((u) => u.id === id) || null;
}

// обновляем когда последний раз заходил
function updateLastLogin(userId) {
  const user = findById(userId);
  if (user) {
    user.lastLogin = new Date();
  }
}

// смена пароля
function updatePassword(userId, newPasswordHash) {
  const user = findById(userId);
  if (user) {
    user.passwordHash = newPasswordHash;
  }
}

// запоминаем сессию юзера
function setActiveSession(userId, tokenId) {
  activeSessions.set(userId, tokenId);
}

// проверяем что сессия активна
function isActiveSession(userId, tokenId) {
  return activeSessions.get(userId) === tokenId;
}

// удаляем сессию при логауте
function removeActiveSession(userId) {
  activeSessions.delete(userId);
}

// генерим токен для восстановления пароля
function createResetToken(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 час живет
  resetTokens.set(token, { userId, expiresAt });
  return token;
}

// проверяем токен сброса и сразу удаляем (одноразовый)
function consumeResetToken(token) {
  const data = resetTokens.get(token);
  if (!data) return null;

  resetTokens.delete(token);

  if (new Date() > data.expiresAt) {
    return null;
  }

  return data.userId;
}

// возвращаем юзера без пароля (чтоб не утек хеш)
function sanitizeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    username: escapeHtml(user.username),
    role: user.role,
    lastLogin: user.lastLogin,
  };
}

// экранируем html чтоб xss не было
function escapeHtml(str) {
  if (typeof str !== 'string') return str;
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

module.exports = {
  createUser,
  findByUsername,
  findById,
  updateLastLogin,
  updatePassword,
  setActiveSession,
  isActiveSession,
  removeActiveSession,
  createResetToken,
  consumeResetToken,
  sanitizeUser,
  escapeHtml,
};
