const express = require("express");
const cors = require("cors");
const bodyParser = require("body-parser");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2");

const app = express();

// CORS configuration - Updated for production
app.use(cors({
  origin: process.env.FRONTEND_URL || '*', // Allow your Netlify frontend
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(bodyParser.json());
app.use(express.static("Public"));

// Database connection - Using environment variables
const db = mysql.createConnection({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "123456",
  database: process.env.DB_NAME || "conference_app",
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : undefined
});

db.connect((err) => {
  if (err) {
    console.error("❌ MySQL connection failed:", err);
    process.exit(1);
  }
  console.log("✅ MySQL Connected...");
  
  // Create users table
  const createUsersTable = `
    CREATE TABLE IF NOT EXISTS users (
      id INT AUTO_INCREMENT PRIMARY KEY,
      fullname VARCHAR(255) NOT NULL,
      email VARCHAR(255) UNIQUE NOT NULL,
      password VARCHAR(255) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      last_login TIMESTAMP NULL DEFAULT NULL
    )
  `;
  
  // Create conferences table
  const createConferencesTable = `
    CREATE TABLE IF NOT EXISTS conferences (
      id INT AUTO_INCREMENT PRIMARY KEY,
      code VARCHAR(12) UNIQUE NOT NULL,
      title VARCHAR(255) NOT NULL,
      host_id INT NOT NULL,
      host_name VARCHAR(255) NOT NULL,
      is_active BOOLEAN DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      started_at TIMESTAMP NULL DEFAULT NULL,
      ended_at TIMESTAMP NULL DEFAULT NULL,
      FOREIGN KEY (host_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `;
  
  // Create participants table
  const createParticipantsTable = `
    CREATE TABLE IF NOT EXISTS participants (
      id INT AUTO_INCREMENT PRIMARY KEY,
      conference_id INT NOT NULL,
      user_id INT NOT NULL,
      user_name VARCHAR(255) NOT NULL,
      joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      is_host BOOLEAN DEFAULT 0,
      FOREIGN KEY (conference_id) REFERENCES conferences(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      UNIQUE KEY unique_participant (conference_id, user_id)
    )
  `;
  
  db.query(createUsersTable, (err) => {
    if (err) {
      console.error("❌ Users table creation failed:", err);
    } else {
      console.log("✅ Users table ready");
    }
  });
  
  db.query(createConferencesTable, (err) => {
    if (err) {
      console.error("❌ Conferences table creation failed:", err);
    } else {
      console.log("✅ Conferences table ready");
    }
  });
  
  db.query(createParticipantsTable, (err) => {
    if (err) {
      console.error("❌ Participants table creation failed:", err);
    } else {
      console.log("✅ Participants table ready");
    }
  });
});

// JWT Secret - Use environment variable in production
const SECRET_KEY = process.env.JWT_SECRET || "supersecretkey";

// Middleware: Verify JWT Token
const authenticateToken = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ message: "No token provided" });
  }
  
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid token" });
  }
};

// Middleware: Verify Host Privileges
const verifyHost = (req, res, next) => {
  const { conferenceId } = req.params;
  const userId = req.user.id;
  
  db.query(
    "SELECT * FROM conferences WHERE id = ? AND host_id = ?",
    [conferenceId, userId],
    (err, results) => {
      if (err) {
        return res.status(500).json({ message: "Server error" });
      }
      
      if (results.length === 0) {
        return res.status(403).json({ message: "Only the host can perform this action" });
      }
      
      req.conference = results[0];
      next();
    }
  );
};

// Test endpoint
app.get("/", (req, res) => {
  res.json({ 
    status: "Server is running!",
    message: "Conference API v1.0",
    endpoints: {
      health: "/health",
      register: "POST /register",
      login: "POST /login",
      profile: "GET /user-profile",
      createConference: "POST /create-conference",
      joinConference: "POST /join-conference",
      verifyConference: "POST /verify-conference"
    }
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "OK", timestamp: new Date().toISOString() });
});

// REGISTER
app.post("/register", async (req, res) => {
  try {
    const { fullname, email, password } = req.body;

    console.log("📝 Registration attempt:", { fullname, email });

    if (!fullname || !email || !password) {
      return res.status(400).json({ message: "All fields are required" });
    }

    db.query("SELECT id FROM users WHERE email = ?", [email], async (err, results) => {
      if (err) {
        console.error("MySQL error:", err);
        return res.status(500).json({ message: "Server error", error: err.message });
      }

      if (results.length > 0) {
        return res.status(409).json({ message: "Email already registered" });
      }

      const hashedPassword = await bcrypt.hash(password, 10);

      db.query(
        "INSERT INTO users (fullname, email, password) VALUES (?, ?, ?)",
        [fullname, email, hashedPassword],
        (err2, result) => {
          if (err2) {
            console.error("Insert error:", err2);
            return res.status(500).json({ message: "Registration failed", error: err2.message });
          }
          console.log("✅ User registered:", email);
          res.json({ message: "User registered successfully!" });
        }
      );
    });
  } catch (error) {
    console.error("Registration error:", error);
    res.status(500).json({ message: "Server error", error: error.message });
  }
});

// LOGIN
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  console.log("🔐 Login attempt:", email);

  if (!email || !password) {
    return res.status(400).json({ message: "Email and password required" });
  }

  db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
    if (err) {
      console.error("Login query error:", err);
      return res.status(500).json({ message: "Server error" });
    }

    if (results.length === 0) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const user = results[0];
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    db.query("UPDATE users SET last_login = NOW() WHERE id = ?", [user.id]);

    const token = jwt.sign({ id: user.id, email: user.email }, SECRET_KEY, {
      expiresIn: "24h",
    });

    console.log("✅ Login successful:", email);
    res.json({ message: "Login successful", token });
  });
});

// GET USER PROFILE
app.get("/user-profile", authenticateToken, (req, res) => {
  db.query(
    "SELECT id, fullname, email, created_at FROM users WHERE id = ?",
    [req.user.id],
    (err, results) => {
      if (err) {
        console.error("Profile fetch error:", err);
        return res.status(500).json({ message: "Server error" });
      }
      
      if (results.length === 0) {
        return res.status(404).json({ message: "User not found" });
      }
      
      res.json(results[0]);
    }
  );
});

// CREATE CONFERENCE (HOST ONLY)
app.post("/create-conference", authenticateToken, (req, res) => {
  const { title } = req.body;
  const hostId = req.user.id;

  if (!title) {
    return res.status(400).json({ message: "Conference title is required" });
  }

  db.query("SELECT fullname FROM users WHERE id = ?", [hostId], (err, userResults) => {
    if (err || userResults.length === 0) {
      return res.status(500).json({ message: "Failed to fetch user details" });
    }

    const hostName = userResults[0].fullname;
    const code = Math.random().toString(36).substring(2, 8).toUpperCase();

    db.query(
      "INSERT INTO conferences (code, title, host_id, host_name, started_at) VALUES (?, ?, ?, ?, NOW())",
      [code, title, hostId, hostName],
      (err, result) => {
        if (err) {
          console.error("Create conference error:", err);
          return res.status(500).json({ message: "Failed to create conference" });
        }

        const conferenceId = result.insertId;

        db.query(
          "INSERT INTO participants (conference_id, user_id, user_name, is_host) VALUES (?, ?, ?, 1)",
          [conferenceId, hostId, hostName],
          (err2) => {
            if (err2) console.error("Failed to add host as participant:", err2);
          }
        );

        console.log("✅ Conference created:", code);
        res.json({
          message: "Conference created successfully",
          code: code,
          conferenceId: conferenceId,
          title: title,
          hostName: hostName
        });
      }
    );
  });
});

// JOIN CONFERENCE
app.post("/join-conference", authenticateToken, (req, res) => {
  const { code } = req.body;
  const userId = req.user.id;

  if (!code) {
    return res.status(400).json({ message: "Conference code required" });
  }

  db.query(
    "SELECT * FROM conferences WHERE code = ? AND is_active = 1",
    [code],
    (err, confResults) => {
      if (err) {
        return res.status(500).json({ message: "Server error" });
      }

      if (confResults.length === 0) {
        return res.status(404).json({ message: "Invalid or expired conference code" });
      }

      const conference = confResults[0];

      db.query("SELECT fullname FROM users WHERE id = ?", [userId], (err2, userResults) => {
        if (err2 || userResults.length === 0) {
          return res.status(500).json({ message: "Failed to fetch user details" });
        }

        const userName = userResults[0].fullname;

        db.query(
          "INSERT INTO participants (conference_id, user_id, user_name, is_host) VALUES (?, ?, ?, 0) ON DUPLICATE KEY UPDATE joined_at = NOW()",
          [conference.id, userId, userName],
          (err3) => {
            if (err3) {
              console.error("Join conference error:", err3);
              return res.status(500).json({ message: "Failed to join conference" });
            }

            console.log("✅ User joined conference:", code);
            res.json({
              message: "Joined conference successfully",
              conference: {
                id: conference.id,
                code: conference.code,
                title: conference.title,
                host: conference.host_name,
                isHost: conference.host_id === userId
              }
            });
          }
        );
      });
    }
  );
});

// VERIFY CONFERENCE CODE
app.post("/verify-conference", (req, res) => {
  const { code } = req.body;

  if (!code) {
    return res.status(400).json({ message: "Conference code required" });
  }

  db.query("SELECT * FROM conferences WHERE code = ? AND is_active = 1", [code], (err, results) => {
    if (err) {
      console.error("Conference verification error:", err);
      return res.status(500).json({ message: "Server error" });
    }

    if (results.length === 0) {
      return res.status(404).json({ message: "Invalid or expired conference code" });
    }

    const conference = results[0];
    console.log("✅ Conference verified:", code);
    res.json({ 
      message: "Conference code verified",
      conference: {
        id: conference.id,
        title: conference.title,
        host: conference.host_name
      }
    });
  });
});

// START SERVER - Use PORT from environment variable
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📍 Environment: ${process.env.NODE_ENV || 'development'}`);
  console.log(`📍 Test health check: /health`);
});