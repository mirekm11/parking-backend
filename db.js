const Database = require("better-sqlite3");

const db = new Database("parking.db");

db.pragma("journal_mode = WAL");

// Tworzenie tabel
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user'
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS parking_spots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  latitude REAL NOT NULL,
  longitude REAL NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS reservations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  spot_id INTEGER NOT NULL,
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  payment_status TEXT NOT NULL DEFAULT 'unpaid',
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (spot_id) REFERENCES parking_spots(id)
);
`);

function ensureAdminAndSeed() {
  const usersCount = db.prepare("SELECT COUNT(*) as c FROM users").get().c;

  if (usersCount === 0) {
  }

  const spotsCount = db
    .prepare("SELECT COUNT(*) as c FROM parking_spots")
    .get().c;

  if (spotsCount === 0) {
    const insert = db.prepare(
      "INSERT INTO parking_spots (name, latitude, longitude, is_active) VALUES (?, ?, ?, ?)",
    );

    insert.run("Miejsce 1 - Centrum (PKiN)", 52.2318, 21.0069, 1);
    insert.run("Miejsce 2 - Galeria Mokotów", 52.1797, 21.0042, 1);
    insert.run("Miejsce 3 - Dworzec Zachodni", 52.2203, 20.9673, 1);
  }
}

ensureAdminAndSeed();

module.exports = db;
