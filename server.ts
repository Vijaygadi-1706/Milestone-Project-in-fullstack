import express, { Request, Response, NextFunction } from "express";
import path from "path";
import fs from "fs/promises";
import { createServer as createViteServer } from "vite";
import cors from "cors";
import helmet from "helmet";
import Database from "better-sqlite3";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { fileURLToPath } from "url";

interface AuthRequest extends Request {
  user?: any;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const JWT_SECRET = process.env.JWT_SECRET || "evently-super-secret-key";

async function startServer() {
  console.log("Initializing database...");
  const db = new Database("evently.db");
  console.log("Database initialized.");

  // Initialize Database Schema
  console.log("Running schema migrations...");
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT DEFAULT 'user',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT,
      date TEXT NOT NULL,
      location TEXT NOT NULL,
      price REAL NOT NULL,
      total_seats INTEGER NOT NULL,
      available_seats INTEGER NOT NULL,
      organizer_id INTEGER,
      image_url TEXT,
      category TEXT,
      FOREIGN KEY(organizer_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_id INTEGER,
      user_id INTEGER,
      ticket_code TEXT UNIQUE NOT NULL,
      qr_code_data TEXT,
      status TEXT DEFAULT 'active',
      booked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(event_id) REFERENCES events(id),
      FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS payments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ticket_id INTEGER,
      amount REAL NOT NULL,
      status TEXT DEFAULT 'completed',
      transaction_id TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(ticket_id) REFERENCES tickets(id)
    );
  `);

  const app = express();
  const PORT = 3000;

  app.use(express.json());
  app.use(cors());
  app.use(helmet({
    contentSecurityPolicy: false,
  }));

  app.get("/api/health", (req, res) => res.json({ status: "ok" }));

  const authenticate = (req: AuthRequest, res: Response, next: NextFunction) => {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ error: "Unauthorized" });
    try {
      req.user = jwt.verify(token, JWT_SECRET);
      next();
    } catch (err) {
      res.status(401).json({ error: "Invalid token" });
    }
  };

  const authorize = (roles: string[]) => (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Forbidden" });
    }
    next();
  };

  app.post("/api/auth/register", async (req, res) => {
    const { name, email, password, role = "user" } = req.body;
    try {
      const hashedPassword = await bcrypt.hash(password, 10);
      const stmt = db.prepare("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)");
      const result = stmt.run(name, email, hashedPassword, role);
      res.json({ id: result.lastInsertRowid, name, email, role });
    } catch (err) {
      res.status(400).json({ error: "Email already exists" });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    const { email, password } = req.body;
    const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const token = jwt.sign({ id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: "1d" });
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  });

  app.get("/api/events", (req, res) => {
    const events = db.prepare("SELECT * FROM events").all();
    res.json(events);
  });

  app.get("/api/events/:id", (req, res) => {
    const event = db.prepare("SELECT * FROM events WHERE id = ?").get(req.params.id);
    if (!event) return res.status(404).json({ error: "Event not found" });
    res.json(event);
  });

  app.post("/api/events", authenticate as any, authorize(["organizer", "admin"]) as any, (req: AuthRequest, res: Response) => {
    const { title, description, date, location, price, total_seats, image_url, category } = req.body;
    const stmt = db.prepare(`
      INSERT INTO events (title, description, date, location, price, total_seats, available_seats, organizer_id, image_url, category)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const result = stmt.run(title, description, date, location, price, total_seats, total_seats, req.user.id, image_url, category);
    res.json({ id: result.lastInsertRowid, ...req.body });
  });

  app.post("/api/bookings", authenticate as any, (req: AuthRequest, res: Response) => {
    const { event_id } = req.body;
    const event = db.prepare("SELECT * FROM events WHERE id = ?").get(event_id) as any;
    if (!event || event.available_seats <= 0) return res.status(400).json({ error: "No seats available" });
    const ticket_code = `EVT-${Math.random().toString(36).substring(2, 9).toUpperCase()}`;
    const transaction = db.transaction(() => {
      const ticketStmt = db.prepare("INSERT INTO tickets (event_id, user_id, ticket_code) VALUES (?, ?, ?)");
      const ticketResult = ticketStmt.run(event_id, req.user.id, ticket_code);
      db.prepare("UPDATE events SET available_seats = available_seats - 1 WHERE id = ?").run(event_id);
      db.prepare("INSERT INTO payments (ticket_id, amount, transaction_id) VALUES (?, ?, ?)")
        .run(ticketResult.lastInsertRowid, event.price, `TXN-${Date.now()}`);
      return ticketResult.lastInsertRowid;
    });
    const ticketId = transaction();
    res.json({ id: ticketId, ticket_code, message: "Booking successful" });
  });

  app.get("/api/my-tickets", authenticate as any, (req: AuthRequest, res: Response) => {
    const tickets = db.prepare(`
      SELECT t.*, e.title as event_title, e.date as event_date, e.location as event_location
      FROM tickets t
      JOIN events e ON t.event_id = e.id
      WHERE t.user_id = ?
    `).all(req.user.id);
    res.json(tickets);
  });

  app.get("/api/analytics", authenticate as any, authorize(["admin", "organizer"]) as any, (req: AuthRequest, res: Response) => {
    const totalEvents = db.prepare("SELECT COUNT(*) as count FROM events").get().count;
    const totalTickets = db.prepare("SELECT COUNT(*) as count FROM tickets").get().count;
    const totalRevenue = db.prepare("SELECT SUM(amount) as sum FROM payments").get().sum || 0;
    const revenueByEvent = db.prepare(`
      SELECT e.title, SUM(p.amount) as revenue
      FROM events e
      JOIN tickets t ON e.id = t.event_id
      JOIN payments p ON t.id = p.ticket_id
      GROUP BY e.id
    `).all();
    res.json({ totalEvents, totalTickets, totalRevenue, revenueByEvent });
  });

  const vite = await createViteServer({
    server: { middlewareMode: true },
    appType: 'custom',
  });
  app.use(vite.middlewares);

  app.get("*", async (req, res, next) => {
    if (req.originalUrl.startsWith("/api")) return next();
    try {
      const template = await fs.readFile(path.resolve(__dirname, "index.html"), "utf-8");
      const html = await vite.transformIndexHtml(req.originalUrl, template);
      res.status(200).set({ "Content-Type": "text/html" }).end(html);
    } catch (e) {
      vite.ssrFixStacktrace(e as Error);
      next(e);
    }
  });

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer().catch(err => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
