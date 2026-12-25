CREATE DATABASE IF NOT EXISTS mediremind;
USE mediremind;
CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY, nama VARCHAR(100) NOT NULL,
  email VARCHAR(150) NOT NULL UNIQUE, password_hash VARCHAR(100) NOT NULL,
  role ENUM('PASIEN','DOKTER','ADMIN') NOT NULL,
  status ENUM('aktif','menunggu','nonaktif') NOT NULL,
  kode_pasien VARCHAR(12) UNIQUE, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE resep (
  id INT AUTO_INCREMENT PRIMARY KEY, id_pasien INT NOT NULL, id_dokter INT NOT NULL,
  nama_obat VARCHAR(100) NOT NULL, dosis VARCHAR(50) NOT NULL, tanggal_mulai DATE NOT NULL,
  durasi_hari INT NOT NULL CHECK (durasi_hari > 0), catatan TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (id_pasien) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (id_dokter) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE jadwal (
  id INT AUTO_INCREMENT PRIMARY KEY, id_resep INT NOT NULL, jam_minum TIME NOT NULL,
  UNIQUE (id_resep, jam_minum),
  FOREIGN KEY (id_resep) REFERENCES resep(id) ON DELETE CASCADE);
CREATE TABLE log_konsumsi (
  id INT AUTO_INCREMENT PRIMARY KEY, id_jadwal INT NOT NULL, tanggal DATE NOT NULL,
  waktu_konfirmasi DATETIME NOT NULL, catatan TEXT, UNIQUE (id_jadwal, tanggal),
  FOREIGN KEY (id_jadwal) REFERENCES jadwal(id) ON DELETE CASCADE);
CREATE TABLE dokter_pasien (
  id INT AUTO_INCREMENT PRIMARY KEY, id_dokter INT NOT NULL, id_pasien INT NOT NULL,
  catatan_dokter TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (id_dokter, id_pasien),
  FOREIGN KEY (id_dokter) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (id_pasien) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE refresh_tokens (
  id INT AUTO_INCREMENT PRIMARY KEY, id_user INT NOT NULL, token_hash CHAR(64) NOT NULL,
  expires_at DATETIME NOT NULL, revoked_at DATETIME, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (id_user) REFERENCES users(id) ON DELETE CASCADE);
