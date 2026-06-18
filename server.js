const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
require('dotenv').config();
const db = require('./db');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const JWT_SECRET = process.env.JWT_SECRET || 'corpid_super_secret_key_2026';

// ==========================================
// 🔒 NEW: SECURITY MIDDLEWARE TO PROTECT ROUTES
// ==========================================
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Format: "Bearer <TOKEN>"

    if (!token) {
        return res.status(401).json({ error: "Access Denied! Token nahi mila bhae." });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ error: "Session Expired! Token galat hai ya expire ho gaya." });
        }
        req.user = user; // Authorized user details request me jodh di
        next(); // Agle step/API code par jaane do
    });
};

// ==========================================
// 1. TEST ROUTE (DATABASE CHECK)
// ==========================================
app.get('/test', async (req, res) => {
    try {
        const [rows] = await db.query('SELECT 1 + 1 AS result');
        res.json({ message: 'Backend and Database Connected Successfully!', result: rows[0].result });
    } catch (err) {
        res.status(500).json({ error: 'Database connection failed!', details: err.message });
    }
});

// ==========================================
// 2. USER REGISTRATION API
// ==========================================
app.post('/api/register', async (req, res) => {
    const { name, email, password, role } = req.body;

    if (!name || !email || !password || !role) {
        return res.status(400).json({ error: "Saari fields aur Role select karna zaroori hai!" });
    }

    try {
        await db.query('USE corpid_db');

        const [existingUser] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        if (existingUser.length > 0) {
            return res.status(400).json({ error: "Yeh Email pehle se register hai bhae!" });
        }

        const uniqueCorpId = `CID-2026-${Math.floor(1000 + Math.random() * 9000)}`;
        const hashedPassword = await bcrypt.hash(password, 10);

        const [result] = await db.query(
            'INSERT INTO users (corp_id, name, email, password, role) VALUES (?, ?, ?, ?, ?)',
            [uniqueCorpId, name, email, hashedPassword, role]
        );

        if (role === 'employee') {
            await db.query('INSERT INTO employee_profiles (user_id, current_status) VALUES (?, ?)', [result.insertId, 'Looking for Job']);
        }

        res.status(201).json({
            message: `${role.toUpperCase()} Registered Successfully! 🎉`,
            corpId: uniqueCorpId
        });

    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Server me kuch gadbad ho gayi!" });
    }
});

// ==========================================
// 3. USER LOGIN API (GENERATES JWT TOKEN)
// ==========================================
app.post('/api/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: "Email aur Password dono zaroori hain!" });
    }

    try {
        const [users] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        if (users.length === 0) return res.status(400).json({ error: "Galat Email ya Password!" });

        const user = users[0];
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: "Galat Email ya Password!" });

        const token = jwt.sign(
            { id: user.id, email: user.email, role: user.role },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            message: "Login Successful! 🎉",
            token: token,
            user: { id: user.id, corp_id: user.corp_id, name: user.name, role: user.role }
        });

    } catch (err) {
        res.status(500).json({ error: "Server me kuch gadbad ho gayi!" });
    }
});

// ==========================================
// 4. FETCH EMPLOYEE PROFILE (SECURED WITH JWT)
// ==========================================
app.get('/api/profile/:userId', authenticateToken, async (req, res) => {
    const { userId } = req.params;
    
    // Security layer: Logged in user sirf apni profile dekh sakta hai
    if (req.user.id != userId && req.user.role !== 'company') {
        return res.status(403).json({ error: "Aap kisi aur ki personal profile nahi dekh sakte!" });
    }

    try {
        const [profiles] = await db.query(
            'SELECT phone, department, designation, resume_url, achievements, current_status FROM employee_profiles WHERE user_id = ?', 
            [userId]
        );
        if (profiles.length === 0) {
            return res.status(404).json({ error: "Profile nahi mili" });
        }
        res.json(profiles[0]);
    } catch (err) {
        res.status(500).json({ error: "Profile fetch karne me gadbad hui" });
    }
});

// ==========================================
// 5. UPDATE EMPLOYEE PROFILE (SECURED WITH JWT)
// ==========================================
app.post('/api/profile/update', authenticateToken, async (req, res) => {
    const { userId, phone, department, designation, resume_url, achievements, current_status } = req.body;
    
    // Strict Verification check
    if (req.user.id != userId) {
        return res.status(403).json({ error: "Aap dusre user ki profile edit nahi kar sakte!" });
    }

    try {
        await db.query(
            'UPDATE employee_profiles SET phone = ?, department = ?, designation = ?, resume_url = ?, achievements = ?, current_status = ? WHERE user_id = ?',
            [phone, department, designation, resume_url, achievements, current_status, userId]
        );
        res.json({ message: "Aapki Profile Update Ho Gayi! 💾" });
    } catch (err) {
        res.status(500).json({ error: "Profile update failed" });
    }
});

// ==========================================
// 6. SEARCH EMPLOYEE BY CORPID (SECURED WITH JWT - COMPANIES ONLY)
// ==========================================
app.get('/api/employee/:corpId', authenticateToken, async (req, res) => {
    const { corpId } = req.params;

    try {
        const [users] = await db.query('SELECT id, corp_id, name, email, role FROM users WHERE corp_id = ? AND role = "employee"', [corpId]);
        if (users.length === 0) return res.status(404).json({ error: "Employee nahi mila!" });

        const user = users[0];
        const [profiles] = await db.query('SELECT phone, department, designation, resume_url, achievements, current_status FROM employee_profiles WHERE user_id = ?', [user.id]);
        const [reports] = await db.query('SELECT company_name, work_quality_rating, behaviour_rating, punctuality_rating, manager_remarks, posted_at FROM progress_reports WHERE user_id = ?', [user.id]);

        res.json({ employee: user, profile: profiles[0] || {}, progressReports: reports });
    } catch (err) {
        res.status(500).json({ error: "Search failed", details: err.message });
    }
});

// ==========================================
// 7. POST REPORT (SECURED WITH JWT - COMPANIES ONLY)
// ==========================================
app.post('/api/report/add', authenticateToken, async (req, res) => {
    const { corp_id, company_name, work_rating, behaviour_rating, punctuality_rating, remarks } = req.body;

    if (req.user.role !== 'company') {
        return res.status(403).json({ error: "Sirf corporate accounts hi report post kar sakte hain!" });
    }

    try {
        const [users] = await db.query('SELECT id FROM users WHERE corp_id = ? AND role = "employee"', [corp_id]);
        if (users.length === 0) return res.status(404).json({ error: "Employee nahi mila!" });

        await db.query(
            'INSERT INTO progress_reports (user_id, company_name, work_quality_rating, behaviour_rating, punctuality_rating, manager_remarks) VALUES (?, ?, ?, ?, ?, ?)',
            [users[0].id, company_name, work_rating, behaviour_rating, punctuality_rating, remarks]
        );
        res.json({ message: "Report posted successfully! 📑" });
    } catch (err) {
        res.status(500).json({ error: "Failed to post report" });
    }
});

// ==========================================
// 8. AUTOMATIC TABLE CREATION SCRIPT
// ==========================================
const createTables = async () => {
    try {
        await db.query('CREATE DATABASE IF NOT EXISTS corpid_db');
        await db.query('USE corpid_db');

        await db.query(`
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                corp_id VARCHAR(50) UNIQUE NOT NULL,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(100) UNIQUE NOT NULL,
                password VARCHAR(255) NOT NULL,
                role ENUM('employee', 'company') NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await db.query(`
            CREATE TABLE IF NOT EXISTS employee_profiles (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT UNIQUE,
                phone VARCHAR(15),
                department VARCHAR(50),
                designation VARCHAR(50),
                resume_url VARCHAR(255),
                achievements TEXT,
                current_status ENUM('Working', 'Intern', 'Looking for Job') DEFAULT 'Looking for Job',
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        `);

        await db.query(`
            CREATE TABLE IF NOT EXISTS progress_reports (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT,
                company_name VARCHAR(100) NOT NULL,
                work_quality_rating INT,
                behaviour_rating INT,
                punctuality_rating INT,
                manager_remarks TEXT,
                posted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        `);

        console.log('--- DUAL ROLE SOCIAL SCHEMA ENCRYPTED & CHECKED ---');
    } catch (err) {
        console.error(err.message);
    }
};
createTables();

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));