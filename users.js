const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

module.exports = (app, db, send) => {
  const adminOnly = async (req, res, next) => {
    let payload;
    try { payload = jwt.verify(req.headers.authorization?.split(' ')[1], process.env.ACCESS_SECRET); }
    catch { return send(res, 401, 'Token tidak valid'); }
    const [[user]] = await db.execute('SELECT role, status FROM users WHERE id = ?', [payload.id]);
    if (user?.role !== 'ADMIN' || user.status !== 'aktif') return send(res, 403, 'Akses ditolak');
    req.userId = payload.id;
    next();
  };
  const valid = ({ nama, email, status }) =>
    /^\p{L}[\p{L} .,'-]{1,99}$/u.test(nama?.trim() ?? '') && /^\S+@\S+\.\S+$/.test(email) && ['aktif', 'menunggu', 'nonaktif'].includes(status);
  const save = async (res, sql, params) => {
    try {
      const [result] = await db.execute(sql, params);
      send(res, result.affectedRows ? 200 : 404, result.affectedRows ? 'Tersimpan' : 'Pengguna tidak ditemukan');
    } catch (e) {
      if (e.code !== 'ER_DUP_ENTRY') throw e;
      send(res, 409, 'Email sudah terdaftar');
    }
  };

  app.get('/users', adminOnly, async (req, res) => {
    const { q = '', role = '', status = '' } = req.query;
    const [rows] = await db.execute(
      `SELECT id, nama, email, role, status FROM users WHERE (nama LIKE ? OR email LIKE ?)
       AND (? = '' OR role = ?) AND (? = '' OR status = ?) ORDER BY nama`,
      [`%${q}%`, `%${q}%`, role, role, status, status]);
    send(res, 200, 'OK', rows);
  });

  app.post('/users', adminOnly, async (req, res) => {
    const b = req.body ?? {};
    if (!valid(b) || !(b.password?.length >= 8) || !['PASIEN', 'DOKTER', 'ADMIN'].includes(b.role))
      return send(res, 400, 'Data tidak valid (password minimal 8 karakter)');
    const kode = b.role === 'PASIEN' ? 'P' + crypto.randomBytes(4).toString('hex').toUpperCase() : null;
    await save(res, 'INSERT INTO users (nama, email, password_hash, role, status, kode_pasien) VALUES (?, ?, ?, ?, ?, ?)',
      [b.nama.trim(), b.email, await bcrypt.hash(b.password, 10), b.role, b.status, kode]);
  });

  app.put('/users/:id', adminOnly, async (req, res) => {
    const b = req.body ?? {};
    if (!valid(b)) return send(res, 400, 'Data tidak valid');
    if (Number(req.params.id) === req.userId && b.status !== 'aktif') return send(res, 400, 'Tidak bisa menonaktifkan akun sendiri');
    await save(res, 'UPDATE users SET nama = ?, email = ?, status = ? WHERE id = ?', [b.nama.trim(), b.email, b.status, req.params.id]);
  });

  app.delete('/users/:id', adminOnly, async (req, res) => {
    if (Number(req.params.id) === req.userId) return send(res, 400, 'Tidak bisa menghapus akun sendiri');
    await save(res, 'DELETE FROM users WHERE id = ?', [req.params.id]);
  });
};
