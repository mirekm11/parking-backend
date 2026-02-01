const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const db = require("./db");

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());

// HASŁA
function hashPassword(plainPassword) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto
    .pbkdf2Sync(plainPassword, salt, 100000, 32, "sha256")
    .toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(plainPassword, storedHash) {
  const [salt, hash] = String(storedHash).split(":");
  if (!salt || !hash) return false;

  const newHash = crypto
    .pbkdf2Sync(plainPassword, salt, 100000, 32, "sha256")
    .toString("hex");

  return crypto.timingSafeEqual(
    Buffer.from(hash, "hex"),
    Buffer.from(newHash, "hex"),
  );
}

function nowIso() {
  return new Date().toISOString();
}

function parseDateTime(value) {
  if (!value) return null;

  const raw = String(value).trim();
  const normalized = raw.includes("T") ? raw : raw.replace(" ", "T");
  const date = new Date(normalized);

  if (Number.isNaN(date.getTime())) return null;
  return date;
}

//  UŻYTKOWNICY
function createSessionToken() {
  return crypto.randomBytes(24).toString("hex");
}

function createSession(userId) {
  const token = createSessionToken();
  db.prepare(
    "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
  ).run(token, userId, nowIso());
  return token;
}

function ensureAdminUser() {
  const existingAdmin = db
    .prepare("SELECT id FROM users WHERE username = ?")
    .get("admin");

  if (!existingAdmin) {
    const password_hash = hashPassword("admin");
    db.prepare(
      "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
    ).run("admin", password_hash, "admin");
  }
}
ensureAdminUser();

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice("Bearer ".length)
    : null;

  if (!token) {
    return res.status(401).json({ error: "Brak tokenu (zaloguj się)" });
  }

  const session = db
    .prepare(
      `SELECT s.token, s.user_id, u.username, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ?`,
    )
    .get(token);

  if (!session) {
    return res.status(401).json({ error: "Niepoprawny token" });
  }

  req.user = {
    id: session.user_id,
    username: session.username,
    role: session.role,
    token: session.token,
  };

  next();
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).json({ error: "Brak uprawnień (wymagany admin)" });
  }
  next();
}

// ENDPOINTY
app.get("/version", (req, res) => {
  res.json({
    cwd: process.cwd(),
    file: __filename,
    time: new Date().toISOString(),
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", message: "Parking API działa poprawnie (SQLite)" });
});

//  3 miejsca jeśli tabela jest pusta
app.get("/seed", (req, res) => {
  const countRow = db.prepare("SELECT COUNT(*) as c FROM parking_spots").get();

  if (countRow.c > 0) {
    return res.json({ message: "Seed już był zrobiony", count: countRow.c });
  }

  const insert = db.prepare(
    "INSERT INTO parking_spots (name, latitude, longitude, is_active) VALUES (?, ?, ?, ?)",
  );

  insert.run("Miejsce 1 - Centrum", 52.2297, 21.0122, 1);
  insert.run("Miejsce 2 - Galeria", 52.23, 21.01, 1);
  insert.run("Miejsce 3 - Dworzec", 52.228, 21.0, 0);

  res.json({ message: "Dodano miejsca parkingowe (seed)" });
});

// RESET
app.get("/reset", (req, res) => {
  try {
    db.prepare("DELETE FROM reservations").run();
    db.prepare("UPDATE parking_spots SET is_active = 1").run();
    res.json({
      message: "RESET OK: usunięto rezerwacje i odblokowano miejsca",
    });
  } catch (e) {
    res.status(500).json({ error: "Reset nieudany" });
  }
});

// REJESTRACJA
app.post("/register", (req, res) => {
  const { username, password } = req.body || {};

  const cleanUsername = String(username || "")
    .trim()
    .toLowerCase();
  const cleanPassword = String(password || "").trim();

  if (cleanUsername.length < 3) {
    return res.status(400).json({ error: "Login musi mieć min. 3 znaki" });
  }
  if (cleanPassword.length < 3) {
    return res.status(400).json({ error: "Hasło musi mieć min. 3 znaki" });
  }
  if (cleanUsername === "admin") {
    return res.status(400).json({ error: "Login 'admin' jest zarezerwowany" });
  }

  const exists = db
    .prepare("SELECT id FROM users WHERE username = ?")
    .get(cleanUsername);

  if (exists) {
    return res.status(409).json({ error: "Taki login już istnieje" });
  }

  const password_hash = hashPassword(cleanPassword);

  const result = db
    .prepare(
      "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')",
    )
    .run(cleanUsername, password_hash);

  const userId = result.lastInsertRowid;
  const token = createSession(userId);

  res.json({ token, role: "user", username: cleanUsername });
});

//LOGOWANIE
app.post("/login", (req, res) => {
  const { username, password } = req.body || {};

  const cleanUsername = String(username || "")
    .trim()
    .toLowerCase();
  const cleanPassword = String(password || "").trim();

  if (!cleanUsername || !cleanPassword) {
    return res.status(400).json({ error: "Podaj login i hasło" });
  }

  const user = db
    .prepare(
      "SELECT id, username, password_hash, role FROM users WHERE username = ?",
    )
    .get(cleanUsername);

  if (!user) {
    return res.status(401).json({ error: "Złe dane logowania" });
  }

  const ok = verifyPassword(cleanPassword, user.password_hash);
  if (!ok) {
    return res.status(401).json({ error: "Złe dane logowania" });
  }

  const token = createSession(user.id);
  res.json({ token, role: user.role, username: user.username });
});

// WYLOGOWANIE
app.post("/logout", requireAuth, (req, res) => {
  db.prepare("DELETE FROM sessions WHERE token = ?").run(req.user.token);
  res.json({ message: "Wylogowano" });
});

//SPOTS
app.get("/spots", (req, res) => {
  const spots = db.prepare("SELECT * FROM parking_spots").all();
  const mapped = spots.map((s) => ({ ...s, is_active: Boolean(s.is_active) }));
  res.json(mapped);
});

// Admin blokuj/odblokuj miejsce
app.put("/spots/:id/toggle", requireAuth, requireAdmin, (req, res) => {
  const spotId = Number(req.params.id);

  const spot = db
    .prepare("SELECT * FROM parking_spots WHERE id = ?")
    .get(spotId);

  if (!spot) return res.status(404).json({ error: "Nie ma takiego miejsca" });

  const nextValue = spot.is_active === 1 ? 0 : 1;

  // jeśli admin chce aktywowac, ale jest aktywna rezerwacja blokuj
  if (nextValue === 1) {
    const activeReservation = db
      .prepare(
        "SELECT id FROM reservations WHERE spot_id = ? AND status = 'active' LIMIT 1",
      )
      .get(spotId);

    if (activeReservation) {
      return res.status(409).json({
        error: "Nie można aktywować miejsca, bo istnieje aktywna rezerwacja.",
      });
    }
  }

  db.prepare("UPDATE parking_spots SET is_active = ? WHERE id = ?").run(
    nextValue,
    spotId,
  );

  res.json({
    message: "Zmieniono status",
    id: spotId,
    is_active: Boolean(nextValue),
  });
});

// GET
app.get("/reservations", requireAuth, (req, res) => {
  if (req.user.role === "admin") {
    const all = db
      .prepare(
        `SELECT r.*, u.username as username
         FROM reservations r
         JOIN users u ON u.id = r.user_id
         ORDER BY r.id DESC`,
      )
      .all();
    return res.json(all);
  }

  const mine = db
    .prepare("SELECT * FROM reservations WHERE user_id = ? ORDER BY id DESC")
    .all(req.user.id);

  res.json(mine);
});

// POST
app.post("/reservations", requireAuth, (req, res) => {
  const { spot_id, start_time, end_time } = req.body || {};

  if (!spot_id || !start_time || !end_time) {
    return res.status(400).json({ error: "Brak danych rezerwacji" });
  }

  const startDate = parseDateTime(start_time);
  const endDate = parseDateTime(end_time);

  if (!startDate || !endDate) {
    return res.status(400).json({ error: "Niepoprawny format daty/czasu" });
  }
  if (endDate <= startDate) {
    return res
      .status(400)
      .json({ error: "Koniec rezerwacji musi być po początku" });
  }

  const spot = db
    .prepare("SELECT * FROM parking_spots WHERE id = ?")
    .get(spot_id);

  if (!spot) return res.status(404).json({ error: "Nie ma takiego miejsca" });

  if (spot.is_active === 0) {
    return res.status(409).json({ error: "Miejsce jest zajęte / nieaktywne" });
  }

  const tx = db.transaction(() => {
    const result = db
      .prepare(
        `INSERT INTO reservations
         (user_id, spot_id, start_time, end_time, status, payment_status, created_at)
         VALUES (?, ?, ?, ?, 'active', 'unpaid', ?)`,
      )
      .run(
        req.user.id,
        spot_id,
        String(start_time),
        String(end_time),
        nowIso(),
      );

    // blok miejsce
    db.prepare("UPDATE parking_spots SET is_active = 0 WHERE id = ?").run(
      spot_id,
    );

    return result.lastInsertRowid;
  });

  const newId = tx();

  res.json({
    message: "Rezerwacja utworzona",
    reservation: {
      id: newId,
      user_id: req.user.id,
      spot_id,
      start_time,
      end_time,
      status: "active",
      payment_status: "unpaid",
    },
  });
});

//PUT
app.put("/reservations/:id/pay", requireAuth, (req, res) => {
  const reservationId = Number(req.params.id);

  const reservation = db
    .prepare("SELECT * FROM reservations WHERE id = ?")
    .get(reservationId);

  if (!reservation) {
    return res.status(404).json({ error: "Nie ma takiej rezerwacji" });
  }

  if (req.user.role !== "admin" && reservation.user_id !== req.user.id) {
    return res.status(403).json({ error: "Brak uprawnień do tej rezerwacji" });
  }

  db.prepare(
    "UPDATE reservations SET payment_status = 'paid' WHERE id = ?",
  ).run(reservationId);

  res.json({ message: "Opłacono", id: reservationId });
});

//DELETE
app.delete("/reservations/:id", requireAuth, (req, res) => {
  const reservationId = Number(req.params.id);

  const reservation = db
    .prepare("SELECT * FROM reservations WHERE id = ?")
    .get(reservationId);

  if (!reservation) {
    return res.status(404).json({ error: "Nie ma takiej rezerwacji" });
  }

  if (req.user.role !== "admin" && reservation.user_id !== req.user.id) {
    return res.status(403).json({ error: "Brak uprawnień do tej rezerwacji" });
  }

  const tx = db.transaction(() => {
    db.prepare("DELETE FROM reservations WHERE id = ?").run(reservationId);

    const stillActive = db
      .prepare(
        "SELECT id FROM reservations WHERE spot_id = ? AND status = 'active' LIMIT 1",
      )
      .get(reservation.spot_id);

    if (!stillActive) {
      db.prepare("UPDATE parking_spots SET is_active = 1 WHERE id = ?").run(
        reservation.spot_id,
      );
    }
  });

  tx();

  res.json({ message: "Anulowano rezerwację", id: reservationId });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`API działa na http://0.0.0.0:${PORT}`);
});
