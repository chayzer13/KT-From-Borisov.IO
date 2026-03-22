const fs = require('fs');
const path = require('path');

const LOG_DIR = path.join(__dirname, '..', 'logs');
const LOG_FILE = path.join(LOG_DIR, 'auth.log');

// создаем папку для логов если ее нет
if (!fs.existsSync(LOG_DIR)) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
}

// пишем в лог когда кто-то пытается войти
function logLoginAttempt({ username, success, ip, reason }) {
  const entry = {
    timestamp: new Date().toISOString(),
    event: 'LOGIN_ATTEMPT',
    username: username || 'unknown',
    success,
    ip: ip || 'unknown',
    reason: reason || null,
  };
  const line = JSON.stringify(entry) + '\n';
  fs.appendFileSync(LOG_FILE, line, 'utf8');
  console.log(`[AUTH] ${entry.timestamp} | ${success ? 'SUCCESS' : 'FAIL'} | user=${entry.username} | ip=${entry.ip} | ${reason || ''}`);
}

// логируем всякие события типа регистрации, логаута итд
function logSecurityEvent({ event, username, ip, details }) {
  const entry = {
    timestamp: new Date().toISOString(),
    event,
    username: username || 'unknown',
    ip: ip || 'unknown',
    details: details || null,
  };
  const line = JSON.stringify(entry) + '\n';
  fs.appendFileSync(LOG_FILE, line, 'utf8');
  console.log(`[SECURITY] ${entry.timestamp} | ${event} | user=${entry.username} | ip=${entry.ip}`);
}

module.exports = { logLoginAttempt, logSecurityEvent };
