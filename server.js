const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const bodyParser = require("body-parser");
const QRCode = require("qrcode");
const http = require("http");
const { Server } = require("socket.io");
const { OpenAI } = require("openai");
require("dotenv").config();

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(cors());
app.use(bodyParser.json());
app.use(express.static("public"));

const JWT_SECRET = "supersecret";

// ---------------- DB Setup ----------------
const db = new sqlite3.Database("./attendance.db");

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS colleges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    code TEXT UNIQUE NOT NULL
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    email TEXT UNIQUE,
    password TEXT,
    role TEXT,
    college_code TEXT,
    year INTEGER,
    department TEXT,
    division TEXT
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS timetable (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject TEXT,
    time TEXT,
    college_code TEXT,
    year INTEGER,
    department TEXT,
    division TEXT
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS notices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    teacher_id INTEGER,
    message TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    college_code TEXT,
    year INTEGER,
    department TEXT,
    division TEXT
  )`);

// In server.js, inside db.serialize()
db.run(`CREATE TABLE IF NOT EXISTS class_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, 
    class_name TEXT, 
    session_time TEXT, 
    college_code TEXT, 
    year INTEGER, 
    department TEXT, 
    division TEXT,
    latitude REAL,
    longitude REAL,
    radius INTEGER
)`);
  db.run(`CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER,
    session_id INTEGER,
    status TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(student_id, session_id)
  )`);
});
// Add these three new tables to your db.serialize() block in server.js
db.run(`CREATE TABLE IF NOT EXISTS years (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, college_code TEXT NOT NULL)`);
db.run(`CREATE TABLE IF NOT EXISTS departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, college_code TEXT NOT NULL)`);
db.run(`CREATE TABLE IF NOT EXISTS divisions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, college_code TEXT NOT NULL)`);

// ---------------- Helpers ----------------
function authenticateToken(req, res, next) {
  const token = req.headers["authorization"]?.split(" ")[1];
  if (!token) return res.sendStatus(401);
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
}
function requireRole(role) {
  return (req, res, next) => {
    if (req.user.role !== role) return res.status(403).json({ error: "Forbidden" });
    next();
  };
}
function makeCode(len = 6) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return Array.from({ length: len }, () => chars[Math.floor(Math.random() * chars.length)]).join("");
}

// Add this entire block of new routes to server.js

// ---------------- College Structure ----------------
// This route is for admins to GET the current structure for management
app.get("/admin/structure/:collegeCode", authenticateToken, requireRole("admin"), async (req, res) => {
    const collegeCode = req.params.collegeCode;
    try {
        const years = await db.all('SELECT * FROM years WHERE college_code = ?', [collegeCode]);
        const departments = await db.all('SELECT * FROM departments WHERE college_code = ?', [collegeCode]);
        const divisions = await db.all('SELECT * FROM divisions WHERE college_code = ?', [collegeCode]);
        res.json({ years, departments, divisions });
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch college structure." });
    }
});

// This route is for signup/teacher pages to GET options for dropdowns
app.get("/structure/:collegeCode", (req, res) => {
    const collegeCode = req.params.collegeCode;
    db.all('SELECT name FROM years WHERE college_code = ?', [collegeCode], (err, years) => {
    db.all('SELECT name FROM departments WHERE college_code = ?', [collegeCode], (err, departments) => {
    db.all('SELECT name FROM divisions WHERE college_code = ?', [collegeCode], (err, divisions) => {
        res.json({
            years: years.map(y => y.name),
            departments: departments.map(d => d.name),
            divisions: divisions.map(d => d.name),
        });
    });
    });
    });
});

// This route is for admins to ADD a new item
app.post("/admin/structure", authenticateToken, requireRole("admin"), (req, res) => {
    const { collegeCode, type, name } = req.body;
    if (!['years', 'departments', 'divisions'].includes(type) || !name || !collegeCode) {
        return res.status(400).json({ error: "Invalid data provided." });
    }
    db.run(`INSERT INTO ${type} (name, college_code) VALUES (?, ?)`, [name, collegeCode], function(err) {
        if (err) return res.status(500).json({ error: `Failed to add ${type}.` });
        res.json({ message: `${type} added successfully.`, id: this.lastID });
    });
});

// This route is for admins to DELETE an item
app.delete("/admin/structure/:type/:id", authenticateToken, requireRole("admin"), (req, res) => {
    const { type, id } = req.params;
    if (!['years', 'departments', 'divisions'].includes(type)) {
        return res.status(400).json({ error: "Invalid type." });
    }
    db.run(`DELETE FROM ${type} WHERE id = ?`, [id], function(err) {
        if (err) return res.status(500).json({ error: `Failed to delete ${type}.`});
        res.json({ message: `${type} deleted successfully.` });
    });
});

// ---------------- Auth ----------------
app.post("/signup", (req, res) => {
  const { name, email, password, role, collegeCode, year, department, division } = req.body;

  const proceed = () => {
    const hashed = bcrypt.hashSync(password, 8);
    const sql = `INSERT INTO users (name, email, password, role, college_code, year, department, division) VALUES (?,?,?,?,?,?,?,?)`;
    db.run(sql, [name, email, hashed, role, role === "admin" ? null : collegeCode, year, department, division], function (err) {
      if (err) return res.status(400).json({ error: "Email already exists or invalid data." });
      res.json({ message: "User created successfully" });
    });
  };

  if (role === "admin") return proceed();

  db.get(`SELECT id FROM colleges WHERE code=?`, [collegeCode], (err, row) => {
    if (err || !row) return res.status(400).json({ error: "Invalid college code" });
    proceed();
  });
});

// Replace this entire function in server.js
app.post("/login", (req, res) => {
    const { login, password, collegeCode } = req.body;
    const sql = `SELECT u.*, c.name as college_name FROM users u LEFT JOIN colleges c ON u.college_code = c.code WHERE u.email = ? OR u.name = ?`;
    
    db.get(sql, [login, login], (err, user) => {
        if (err) return res.status(500).json({ error: "Server error" });
        if (!user || !bcrypt.compareSync(password, user.password)) return res.status(400).json({ error: "Invalid credentials" });
        if (user.role !== 'admin' && user.college_code !== collegeCode) return res.status(400).json({ error: "Wrong College Code" });
        
        // This is the critical part that was missing or incorrect before.
        // It adds all the necessary student details to the login token.
        const tokenPayload = { 
            id: user.id, name: user.name, role: user.role, 
            college_code: user.college_code, college_name: user.college_name 
        };
        if (user.role === 'student') {
            tokenPayload.year = user.year;
            tokenPayload.department = user.department;
            tokenPayload.division = user.division;
        }

        const token = jwt.sign(tokenPayload, JWT_SECRET);
       res.json({ token, role: user.role, userId: user.id, collegeName: user.college_name,name: user.name , collegeCode: user.college_code });
});
})

// ------------- Admin ----------------
app.post("/admin/college", authenticateToken, requireRole("admin"), (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).json({ error: "Name required" });
  const code = makeCode();
  db.run(`INSERT INTO colleges (name, code) VALUES (?, ?)`, [name, code], function (err) {
    if (err) return res.status(400).json({ error: err.message });
    res.json({ id: this.lastID, name, code });
  });
});

app.get('/admin/users', authenticateToken, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });

  const { code } = req.query;
  let sql = 'SELECT id, name, email, role, college_code, year, department, division FROM users';
  const params = [];

  if (code) {
    sql += ' WHERE college_code = ?';
    params.push(code);
  }

  db.all(sql, params, (err, rows) => {
    if (err) return res.status(500).json({ error: 'Failed to load users' });
    res.json(rows);
  });
});


app.delete('/admin/user/:id', authenticateToken, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });

  db.run('DELETE FROM users WHERE id=?', [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: 'Failed to delete user' });
    if (this.changes === 0) return res.status(404).json({ error: 'User not found' });
    res.json({ message: 'User deleted' });
  });
});

app.get('/admin/sessions', authenticateToken, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });

  db.all('SELECT * FROM class_sessions ORDER BY created_at DESC', [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Failed to load sessions' });
    res.json(rows);
  });
});

app.get('/admin/attendance/:sessionId', authenticateToken, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });

  db.all(
    'SELECT a.*, u.name FROM attendance a JOIN users u ON a.student_id = u.id WHERE a.session_id = ?',
    [req.params.sessionId],
    (err, rows) => {
      if (err) return res.status(500).json({ error: 'Failed to load attendance' });
      res.json(rows);
    }
  );
});

// ---------------- Timetable ----------------

// Replace all timetable-related routes in server.js with this block:

app.get("/timetable", authenticateToken, (req, res) => {
    const { college_code, role, year, department, division } = req.user;
    let sql, params = [college_code];

    if (role === 'student') {
        // Students ONLY get the timetable for their specific group
        if (!year || !department || !division) return res.json([]); // Failsafe
        sql = `SELECT * FROM timetable WHERE college_code = ? AND year = ? AND department = ? AND division = ? ORDER BY time`;
        params.push(year, department, division);
    } else {
        // Teachers see all timetables for their college to manage them
        sql = `SELECT * FROM timetable WHERE college_code = ? ORDER BY year, department, division, time`;
    }
    db.all(sql, params, (err, rows) => {
        if (err) return res.status(500).json({error: err.message});
        res.json(rows || []);
    });
});

app.post("/teacher/timetable", authenticateToken, requireRole("teacher"), (req, res) => {
  const { subject, time, year, department, division } = req.body;
  const sql = `INSERT INTO timetable (subject, time, college_code, year, department, division) VALUES (?,?,?,?,?,?)`;
  db.run(sql, [subject, time, req.user.college_code, year, department, division], (err) => {
      if (err) return res.status(500).json({error: err.message});
      io.emit("timetableUpdated");
      res.json({ message: "Timetable entry added" });
  });
});

app.delete("/teacher/timetable/:id", authenticateToken, requireRole("teacher"), (req, res) => {
    db.run(`DELETE FROM timetable WHERE id = ? AND college_code = ?`, [req.params.id, req.user.college_code], function(err) {
        if (this.changes > 0) {
            io.emit("timetableUpdated");
            res.json({ message: "Timetable entry deleted" });
        } else {
            res.status(403).json({ error: "Permission denied or entry not found." });
        }
    });
});
// ---------------- Notices ----------------
app.get('/notices', authenticateToken, (req, res) => {
  const user = req.user;

  if (user.role === 'student') {
    db.all(
      'SELECT * FROM notices WHERE year = ? AND department = ? AND division = ? ORDER BY created_at DESC',
      [user.year, user.department, user.division],
      (err, rows) => {
        if (err) return res.status(500).json({ error: 'Failed to load notices' });
        res.json(rows);
      }
    );
  } else if (user.role === 'teacher') {
    db.all(
      'SELECT * FROM notices WHERE teacher_id = ? ORDER BY created_at DESC',
      [user.id],
      (err, rows) => {
        if (err) return res.status(500).json({ error: 'Failed to load notices' });
        res.json(rows);
      }
    );
  } else {
    db.all('SELECT * FROM notices ORDER BY created_at DESC', [], (err, rows) => {
      if (err) return res.status(500).json({ error: 'Failed to load notices' });
      res.json(rows);
    });
  }
});

app.post('/teacher/notice', authenticateToken, (req, res) => {
  const user = req.user;
  if (user.role !== 'teacher') return res.status(403).json({ error: 'Teachers only' });

  const { message, year, department, division } = req.body;

  db.run(
    'INSERT INTO notices (teacher_id, message, year, department, division, created_at) VALUES (?, ?, ?, ?, ?, datetime("now"))',
    [user.id, message, year, department, division],
    function (err) {
      if (err) return res.status(500).json({ error: 'Failed to add notice' });
      io.emit('noticesUpdated');
      res.json({ message: 'Notice created', id: this.lastID });
    }
  );
});

app.patch('/teacher/notice/:id', authenticateToken, (req, res) => {
  const user = req.user;
  if (user.role !== 'teacher') return res.status(403).json({ error: 'Teachers only' });

  const noticeId = req.params.id;
  const { message } = req.body;

  db.run(
    'UPDATE notices SET message=? WHERE id=? AND teacher_id=?',
    [message, noticeId, user.id],
    function (err) {
      if (err) return res.status(500).json({ error: 'Failed to update notice' });
      if (this.changes === 0) return res.status(403).json({ error: 'Not your notice' });
      io.emit('noticesUpdated');
      res.json({ message: 'Notice updated' });
    }
  );
});

app.delete('/teacher/notice/:id', authenticateToken, (req, res) => {
  const user = req.user;
  if (user.role !== 'teacher' && user.role !== 'admin') return res.status(403).json({ error: 'Not allowed' });

  const noticeId = req.params.id;
  const query = user.role === 'admin'
    ? 'DELETE FROM notices WHERE id=?'
    : 'DELETE FROM notices WHERE id=? AND teacher_id=?';
  const params = user.role === 'admin' ? [noticeId] : [noticeId, user.id];

  db.run(query, params, function (err) {
    if (err) return res.status(500).json({ error: 'Failed to delete notice' });
    if (this.changes === 0) return res.status(403).json({ error: 'Not your notice' });
    io.emit('noticesUpdated');
    res.json({ message: 'Notice deleted' });
  });
});

// ---------------- Class & Attendance ----------------
// Replace the /teacher/create-class route in server.js
app.post("/teacher/create-class", authenticateToken, requireRole("teacher"), (req, res) => {
  const { class_name, session_time, year, department, division, latitude, longitude, radius } = req.body;
  const sql = `INSERT INTO class_sessions (class_name, session_time, college_code, year, department, division, latitude, longitude, radius) VALUES (?,?,?,?,?,?,?,?,?)`;
  
  db.run(sql, [class_name, session_time, req.user.college_code, year, department, division, latitude, longitude, radius], function (err) {
    if (err) return res.status(500).json({error: err.message});
    const sessionId = this.lastID;
    QRCode.toDataURL(`SESSION:${sessionId}`, (err, url) => {
      if (err) return res.status(500).json({error: err.message});
      io.emit("classSessionUpdated");
      res.json({ sessionId, qrCodeDataURL: url });
    });
  });
});

app.get("/teacher/latest-session", authenticateToken, requireRole("teacher"), (req, res) => {
  db.get(
    `SELECT * FROM class_sessions WHERE college_code=? ORDER BY id DESC LIMIT 1`,
    [req.user.college_code],
    (err, row) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(row || {});
    }
  );
});

app.get("/teacher/sessions", authenticateToken, requireRole("teacher"), (req, res) => {
  db.all(
    `SELECT id, class_name, session_time FROM class_sessions 
     WHERE college_code = ? ORDER BY id DESC`,
    [req.user.college_code],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows);
    }
  );
});

// Replace this entire function in server.js
app.get("/student/current-class", authenticateToken, (req, res) => {
    // This check is a failsafe. If the token is missing student details, it returns nothing.
    if (req.user.role !== 'student' || !req.user.year || !req.user.department || !req.user.division) {
        return res.json({}); 
    }

    const { id, college_code, year, department, division } = req.user;
    
    const sql = `
        SELECT cs.*, COALESCE(att.status, 'absent') as student_status
        FROM (
            SELECT * FROM class_sessions 
            WHERE college_code = ? AND year = ? AND department = ? AND division = ?
            ORDER BY id DESC LIMIT 1
        ) AS cs
        LEFT JOIN attendance att ON att.session_id = cs.id AND att.student_id = ?`;
        
    db.get(sql, [college_code, year, department, division, id], (err, row) => {
        if(err) return res.status(500).json({error: err.message});
        res.json(row || {}); // Return the found class or an empty object
    });
});

// Replace the /attendance/mark/:sessionId route in server.js
app.post("/attendance/mark/:sessionId", authenticateToken, (req, res) => {
  if (req.user.role !== "student") return res.status(403).json({ error: "Forbidden" });

  const { latitude: studentLat, longitude: studentLon } = req.body;
  const studentId = req.user.id;
  const sessionId = req.params.sessionId;

  if (!studentLat || !studentLon) {
      return res.status(400).json({ error: "Location data is required to mark attendance." });
  }

  db.get(`SELECT latitude, longitude, radius FROM class_sessions WHERE id = ?`, [sessionId], (err, session) => {
    if (err || !session) return res.status(404).json({ error: "Class session not found." });

    // Haversine formula to calculate distance between two lat/lon points in meters
    const getDistance = (lat1, lon1, lat2, lon2) => {
        const R = 6371e3; // metres
        const φ1 = lat1 * Math.PI/180;
        const φ2 = lat2 * Math.PI/180;
        const Δφ = (lat2-lat1) * Math.PI/180;
        const Δλ = (lon2-lon1) * Math.PI/180;
        const a = Math.sin(Δφ/2) * Math.sin(Δφ/2) + Math.cos(φ1) * Math.cos(φ2) * Math.sin(Δλ/2) * Math.sin(Δλ/2);
        const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
        return R * c;
    };

    const distance = getDistance(session.latitude, session.longitude, studentLat, studentLon);

    if (distance > session.radius) {
        return res.status(403).json({ error: `You are too far away (${Math.round(distance)}m). You must be within ${session.radius}m.` });
    }

    // If within radius, proceed to mark attendance
    db.get(`SELECT id FROM attendance WHERE student_id = ? AND session_id = ?`, [studentId, sessionId], (err, record) => {
        if (record) return res.json({ message: "Attendance already marked." });
        db.run(`INSERT INTO attendance (student_id, session_id, status) VALUES (?,?,?)`, [studentId, sessionId, 'present'], (err) => {
            io.emit("attendanceUpdated");
            res.json({ message: `Attendance marked successfully! (You are ${Math.round(distance)}m away)` });
        });
    });
  });
});
// Replace this entire function in your server.js file

app.get("/teacher/attendance/:sessionId", authenticateToken, requireRole("teacher"), (req, res) => {
  const sessionId = req.params.sessionId;
  
  // Step 1: Get the specific year, dept, and div from the session that was created.
  db.get(`SELECT year, department, division, college_code FROM class_sessions WHERE id = ?`, [sessionId], (err, session) => {
    if (err || !session) {
      // If the session doesn't exist, return an empty list.
      return res.status(404).json({error: "Session not found"});
    }
    
    // Step 2: Use those details to fetch ONLY the students who match the session's criteria.
    const sql = `
        SELECT u.id, u.name, COALESCE(a.status, 'absent') as status
        FROM users u
        LEFT JOIN attendance a ON u.id = a.student_id AND a.session_id = ?
        WHERE u.role = 'student' 
          AND u.college_code = ? 
          AND u.year = ? 
          AND u.department = ? 
          AND u.division = ?
        ORDER BY u.name`;
        
    db.all(sql, [sessionId, session.college_code, session.year, session.department, session.division], (err, rows) => {
        if (err) {
            console.error("DB Error fetching filtered attendance:", err.message);
            return res.status(500).json({error: err.message});
        }
        // This now returns the correctly filtered list of students.
        res.json(rows);
    });
  });
});

// Replace this entire route in your server.js file

app.post("/teacher/attendance/mark", authenticateToken, requireRole("teacher"), (req, res) => {
  const { studentId, sessionId, status } = req.body;

  db.get(`SELECT id FROM attendance WHERE student_id = ? AND session_id = ?`, [studentId, sessionId], (err, row) => {
    if (err) {
      return res.status(500).json({ error: "Database error." });
    }

    const dbCallback = (dbErr) => {
      if (dbErr) {
        return res.status(500).json({ error: "Failed to update attendance." });
      }
      // IMPORTANT: We now wait for the DB to finish, then emit the socket event
      io.emit("attendanceUpdated"); 
      res.json({ message: "Attendance successfully updated." });
    };

    if (row) {
      db.run(`UPDATE attendance SET status = ?, timestamp = CURRENT_TIMESTAMP WHERE id = ?`, [status, row.id], dbCallback);
    } else {
      db.run(`INSERT INTO attendance (student_id, session_id, status) VALUES (?,?,?)`, [studentId, sessionId, status], dbCallback);
    }
  });
});

// Add this new route to your server.js file

app.get("/student/attendance-percentage", authenticateToken, (req, res) => {
    // This route is only for students with complete profile information
    if (req.user.role !== 'student' || !req.user.year || !req.user.department || !req.user.division) {
        return res.json({ total_classes: 0, present_classes: 0, percentage: 0 });
    }

    const { id, college_code, year, department, division } = req.user;

    // This SQL query is the core of the feature. It counts total classes for the student's
    // specific division and also counts how many of those classes they were marked "present" for.
    const sql = `
        SELECT
            COUNT(cs.id) AS total_classes,
            SUM(CASE WHEN a.status = 'present' AND a.student_id = ? THEN 1 ELSE 0 END) AS present_classes
        FROM class_sessions cs
        LEFT JOIN attendance a ON cs.id = a.session_id
        WHERE 
            cs.college_code = ? AND 
            cs.year = ? AND 
            cs.department = ? AND 
            cs.division = ?
    `;

    db.get(sql, [id, college_code, year, department, division], (err, row) => {
        if (err) {
            console.error("DB Error calculating percentage:", err.message);
            return res.status(500).json({ error: "Database error" });
        }

        const total = row.total_classes || 0;
        const present = row.present_classes || 0;
        const percentage = total > 0 ? Math.round((present / total) * 100) : 0;

        // The server sends the final calculation back to the student's page
        res.json({
            total_classes: total,
            present_classes: present,
            percentage: percentage
        });
    });
});

// ---------------- Chatbot ----------------
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
app.post("/chatbot", authenticateToken, async (req, res) => {
  try {
    const completion = await openai.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: req.body.message }],
    });
    res.json({ reply: completion.choices[0].message.content });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------- Start ----------------
const PORT = process.env.PORT || 4000;
server.listen(PORT, () => console.log("Server running on port " + PORT));
