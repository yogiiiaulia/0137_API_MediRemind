require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const db = require('mysql2/promise').createPool({
  host: process.env.DB_HOST, user: process.env.DB_USER,
  password: process.env.DB_PASSWORD, database: process.env.DB_NAME, dateStrings: true,
});

const app = express();
app.use(express.json());
const send = (res, code, message, data = null) =>
  res.status(code).json({ success: code < 400, message, data });
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

async function issueTokens(user) {
  const accessToken = jwt.sign({ id: user.id, role: user.role }, process.env.ACCESS_SECRET, { expiresIn: '15m' });
  const refreshToken = jwt.sign({ id: user.id, jti: crypto.randomUUID() }, process.env.REFRESH_SECRET, { expiresIn: '7d' });
  await db.execute(
    'INSERT INTO refresh_tokens (id_user, token_hash, expires_at) VALUES (?, ?, NOW() + INTERVAL 7 DAY)',
    [user.id, sha256(refreshToken)]);
  return { accessToken, refreshToken, nama: user.nama, role: user.role };
}

app.post('/auth/register', async (req, res) => {
  const { nama, email, password, role } = req.body ?? {};
  if (!/^\p{L}[\p{L} .,'-]{1,99}$/u.test(nama?.trim() ?? '') || !/^\S+@\S+\.\S+$/.test(email) || !(password?.length >= 8) || !['PASIEN', 'DOKTER'].includes(role))
    return send(res, 400, 'Data tidak valid (password minimal 8 karakter)');
  const kode = role === 'PASIEN' ? 'P' + crypto.randomBytes(4).toString('hex').toUpperCase() : null;
  try {
    await db.execute('INSERT INTO users (nama, email, password_hash, role, status, kode_pasien) VALUES (?, ?, ?, ?, ?, ?)',
      [nama.trim(), email, await bcrypt.hash(password, 10), role, role === 'DOKTER' ? 'menunggu' : 'aktif', kode]);
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return send(res, 409, 'Email sudah terdaftar');
    throw e;
  }
  send(res, 201, role === 'DOKTER' ? 'Berhasil, menunggu verifikasi Admin' : 'Registrasi berhasil');
});

app.post('/auth/login', async (req, res) => {
  const { email = '', password = '' } = req.body ?? {};
  const [[user]] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return send(res, 401, 'Email atau password salah');
  if (user.status !== 'aktif') return send(res, 403, user.status === 'menunggu' ? 'Akun belum diverifikasi' : 'Akun dinonaktifkan');
  send(res, 200, 'Login berhasil', await issueTokens(user));
});

app.post('/auth/refresh', async (req, res) => {
  const token = String(req.body?.refreshToken);
  try { jwt.verify(token, process.env.REFRESH_SECRET); } catch { return send(res, 401, 'Sesi berakhir'); }
  const [[user]] = await db.execute(
    `SELECT u.*, t.id AS token_id FROM refresh_tokens t JOIN users u ON u.id = t.id_user
     WHERE t.token_hash = ? AND t.revoked_at IS NULL AND u.status = 'aktif'`, [sha256(token)]);
  if (!user) return send(res, 401, 'Sesi berakhir');
  await db.execute('UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = ?', [user.token_id]);
  send(res, 200, 'Token diperbarui', await issueTokens(user));
});

app.post('/auth/logout', async (req, res) => {
  await db.execute('UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = ?', [sha256(String(req.body?.refreshToken))]);
  send(res, 200, 'Logout berhasil');
});

require('./users')(app, db, send);
require('./features')(app, db, send);

app.use((err, req, res, next) => { console.error(err); send(res, 500, 'Kesalahan server'); });

(async () => {
  const { ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
  await db.execute("INSERT IGNORE INTO users (nama, email, password_hash, role, status) VALUES ('Admin', ?, ?, 'ADMIN', 'aktif')",
    [ADMIN_EMAIL, await bcrypt.hash(ADMIN_PASSWORD, 10)]);
  app.listen(3000, () => console.log('API berjalan di port 3000'));
})();
