const jwt = require('jsonwebtoken');

const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s))
  && new Date(s).toISOString().startsWith(s);
const isTime = (s) => /^([01]\d|2[0-3]):[0-5]\d$/.test(s);
const like = (q = '') => `%${q}%`;

module.exports = (app, db, send) => {
  const allow = (...roles) => async (req, res, next) => {
    let payload;
    try { payload = jwt.verify(req.headers.authorization?.split(' ')[1], process.env.ACCESS_SECRET); }
    catch { return send(res, 401, 'Token tidak valid'); }
    const [[user]] = await db.execute('SELECT id, role, status FROM users WHERE id = ?', [payload.id]);
    if (user?.status !== 'aktif' || !roles.includes(user.role)) return send(res, 403, 'Akses ditolak');
    req.user = user;
    next();
  };
  app.use((req, res, next) => {
    const note = req.body?.catatan;
    if (note !== undefined && !/^[\p{L}\d\s.,:;'"()\/%+?!-]{0,500}$/u.test(note))
      return send(res, 400, 'Catatan berisi simbol yang tidak diperbolehkan');
    next();
  });
  const today = () => new Date().toLocaleDateString('sv');
  const dokter = allow('DOKTER');
  const pasien = allow('PASIEN');
  const both = allow('DOKTER', 'PASIEN');

  const list = async (res, sql, params) => send(res, 200, 'OK', (await db.execute(sql, params))[0]);
  const change = async (res, sql, params, created = false) => {
    try {
      const [r] = await db.execute(sql, params);
      if (!r.affectedRows) return send(res, 404, 'Data tidak ditemukan atau bukan milik Anda');
      send(res, created ? 201 : 200, 'Berhasil', created ? { id: r.insertId } : null);
    } catch (e) {
      if (e.code !== 'ER_DUP_ENTRY') throw e;
      send(res, 409, 'Data sudah ada');
    }
  };

  // ---------- Pasien milik dokter ----------
  app.get('/pasien', dokter, (req, res) => list(res,
    `SELECT u.id, u.nama, u.email, u.kode_pasien, dp.catatan_dokter FROM dokter_pasien dp
     JOIN users u ON u.id = dp.id_pasien WHERE dp.id_dokter = ? AND (u.nama LIKE ? OR u.kode_pasien LIKE ?)`,
    [req.user.id, like(req.query.q), like(req.query.q)]));
  app.post('/pasien', dokter, (req, res) => change(res,
    `INSERT INTO dokter_pasien (id_dokter, id_pasien, catatan_dokter)
     SELECT ?, id, ? FROM users WHERE kode_pasien = ? AND role = 'PASIEN' AND status = 'aktif'`,
    [req.user.id, req.body?.catatan ?? '', req.body?.kode_pasien ?? ''], true));
  app.put('/pasien/:id', dokter, (req, res) => change(res,
    'UPDATE dokter_pasien SET catatan_dokter = ? WHERE id_dokter = ? AND id_pasien = ?',
    [req.body?.catatan ?? '', req.user.id, req.params.id]));
  app.delete('/pasien/:id', dokter, (req, res) => change(res,
    'DELETE FROM dokter_pasien WHERE id_dokter = ? AND id_pasien = ?', [req.user.id, req.params.id]));

  app.get('/profil', pasien, (req, res) => list(res,
    'SELECT id, nama, email, kode_pasien FROM users WHERE id = ?', [req.user.id]));

  // ---------- Resep ----------
  const resepValid = (b) => /^[\p{L}\d -]{2,100}$/u.test(b.nama_obat?.trim() ?? '')
    && /^[\p{L}\d .,\/-]{1,50}$/u.test(b.dosis?.trim() ?? '') && isDate(b.tanggal_mulai)
    && Number.isInteger(b.durasi_hari) && b.durasi_hari > 0 && b.durasi_hari <= 365;
  const resepValues = (b) => [b.nama_obat.trim(), b.dosis.trim(), b.tanggal_mulai, b.durasi_hari, b.catatan ?? ''];

  app.get('/resep', both, (req, res) => list(res,
    `SELECT r.*, u.nama AS nama_pasien FROM resep r JOIN users u ON u.id = r.id_pasien
     WHERE r.${req.user.role === 'DOKTER' ? 'id_dokter' : 'id_pasien'} = ? AND r.nama_obat LIKE ?
     ORDER BY r.tanggal_mulai DESC`, [req.user.id, like(req.query.q)]));
  app.post('/resep', dokter, (req, res) => {
    const b = req.body ?? {};
    if (!resepValid(b) || !b.id_pasien) return send(res, 400, 'Data resep tidak valid');
    if (b.tanggal_mulai < today()) return send(res, 400, 'Tanggal mulai minimal hari ini');
    return change(res,
      `INSERT INTO resep (id_pasien, id_dokter, nama_obat, dosis, tanggal_mulai, durasi_hari, catatan)
       SELECT id_pasien, id_dokter, ?, ?, ?, ?, ? FROM dokter_pasien WHERE id_dokter = ? AND id_pasien = ?`,
      [...resepValues(b), req.user.id, b.id_pasien], true);
  });
  app.put('/resep/:id', dokter, async (req, res) => {
    const b = req.body ?? {};
    if (!resepValid(b)) return send(res, 400, 'Data resep tidak valid');
    const [[old]] = await db.execute('SELECT tanggal_mulai FROM resep WHERE id = ? AND id_dokter = ?',
      [req.params.id, req.user.id]);
    // tanggal lama boleh tetap, tanggal baru minimal hari ini
    if (b.tanggal_mulai < today() && b.tanggal_mulai !== old?.tanggal_mulai)
      return send(res, 400, 'Tanggal mulai minimal hari ini');
    return change(res,
      'UPDATE resep SET nama_obat=?, dosis=?, tanggal_mulai=?, durasi_hari=?, catatan=? WHERE id=? AND id_dokter=?',
      [...resepValues(b), req.params.id, req.user.id]);
  });
  app.delete('/resep/:id', dokter, (req, res) => change(res,
    'DELETE FROM resep WHERE id = ? AND id_dokter = ?', [req.params.id, req.user.id]));

  // ---------- Jadwal ----------
  app.get('/jadwal', both, (req, res) => list(res,
    `SELECT j.id, j.id_resep, j.jam_minum, r.nama_obat, r.dosis FROM jadwal j JOIN resep r ON r.id = j.id_resep
     WHERE r.${req.user.role === 'DOKTER' ? 'id_dokter' : 'id_pasien'} = ? AND r.nama_obat LIKE ?
     ORDER BY j.jam_minum`, [req.user.id, like(req.query.q)]));
  app.get('/jadwal/hari-ini', pasien, (req, res) => list(res,
    `SELECT j.id, j.jam_minum, r.nama_obat, r.dosis, l.id AS id_log,
       CASE WHEN l.id IS NOT NULL THEN 'Diminum'
            WHEN j.jam_minum < CURTIME() THEN 'Terlewat' ELSE 'Menunggu' END AS status
     FROM jadwal j
     JOIN resep r ON r.id = j.id_resep
     LEFT JOIN log_konsumsi l ON l.id_jadwal = j.id AND l.tanggal = CURDATE()
     WHERE r.id_pasien = ? AND CURDATE() >= r.tanggal_mulai
     AND CURDATE() < r.tanggal_mulai + INTERVAL r.durasi_hari DAY ORDER BY j.jam_minum`, [req.user.id]));
  app.post('/jadwal', dokter, (req, res) => {
    const { id_resep, jam_minum } = req.body ?? {};
    if (!id_resep || !isTime(jam_minum)) return send(res, 400, 'Jam harus berformat HH:MM');
    return change(res, 'INSERT INTO jadwal (id_resep, jam_minum) SELECT id, ? FROM resep WHERE id = ? AND id_dokter = ?',
      [jam_minum, id_resep, req.user.id], true);
  });
  app.put('/jadwal/:id', dokter, (req, res) => {
    if (!isTime(req.body?.jam_minum)) return send(res, 400, 'Jam harus berformat HH:MM');
    return change(res,
      'UPDATE jadwal j JOIN resep r ON r.id = j.id_resep SET j.jam_minum = ? WHERE j.id = ? AND r.id_dokter = ?',
      [req.body.jam_minum, req.params.id, req.user.id]);
  });
  app.delete('/jadwal/:id', dokter, (req, res) => change(res,
    'DELETE j FROM jadwal j JOIN resep r ON r.id = j.id_resep WHERE j.id = ? AND r.id_dokter = ?',
    [req.params.id, req.user.id]));

  // ---------- Log konsumsi ----------
  const ownLog = 'JOIN jadwal j ON j.id = l.id_jadwal JOIN resep r ON r.id = j.id_resep';
  app.get('/log', pasien, (req, res) => list(res,
    `SELECT l.*, r.nama_obat, j.jam_minum FROM log_konsumsi l ${ownLog}
     WHERE r.id_pasien = ? AND (r.nama_obat LIKE ? OR l.tanggal LIKE ?) ORDER BY l.tanggal DESC, j.jam_minum`,
    [req.user.id, like(req.query.q), like(req.query.q)]));
  app.post('/log', pasien, (req, res) => change(res,
    `INSERT INTO log_konsumsi (id_jadwal, tanggal, waktu_konfirmasi, catatan)
     SELECT j.id, CURDATE(), NOW(), ? FROM jadwal j JOIN resep r ON r.id = j.id_resep
     WHERE j.id = ? AND r.id_pasien = ? AND CURDATE() >= r.tanggal_mulai
     AND CURDATE() < r.tanggal_mulai + INTERVAL r.durasi_hari DAY`,
    [req.body?.catatan ?? '', req.body?.id_jadwal ?? 0, req.user.id], true));
  app.put('/log/:id', pasien, (req, res) => change(res,
    `UPDATE log_konsumsi l ${ownLog} SET l.catatan = ? WHERE l.id = ? AND r.id_pasien = ?`,
    [req.body?.catatan ?? '', req.params.id, req.user.id]));
  app.delete('/log/:id', pasien, (req, res) => change(res,
    `DELETE l FROM log_konsumsi l ${ownLog} WHERE l.id = ? AND r.id_pasien = ?`, [req.params.id, req.user.id]));

  // ---------- Dashboard kepatuhan ----------
  app.get('/dashboard', dokter, async (req, res) => {
    const [rows] = await db.execute(
      `SELECT u.id, u.nama,
         SUM(GREATEST(LEAST(r.durasi_hari, DATEDIFF(CURDATE(), r.tanggal_mulai) + (j.jam_minum <= CURTIME())), 0)) AS target,
         SUM((SELECT COUNT(*) FROM log_konsumsi l WHERE l.id_jadwal = j.id
              AND l.tanggal >= r.tanggal_mulai AND l.tanggal < r.tanggal_mulai + INTERVAL r.durasi_hari DAY
              AND TIMESTAMP(l.tanggal, j.jam_minum) <= NOW())) AS diminum
       FROM resep r JOIN jadwal j ON j.id_resep = r.id JOIN users u ON u.id = r.id_pasien
       WHERE r.id_dokter = ? GROUP BY u.id, u.nama`, [req.user.id]);
    send(res, 200, 'OK', rows.map(({ id, nama, target, diminum }) => {
      const persen = Number(target) ? Math.round((diminum / target) * 100) : null;
      const kategori = persen === null ? 'Belum ada data' : persen >= 80 ? 'Baik' : persen >= 50 ? 'Cukup' : 'Rendah';
      return { id, nama, target: Number(target), diminum: Number(diminum), persen, kategori };
    }));
  });
};
