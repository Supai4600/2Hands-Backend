const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sql = require('mssql');
const poolPromise = require('./db');
require('dotenv').config();

const app = express();
const port = 3000;

app.use(cors());
app.use(bodyParser.json());

// ------------------------- SIGNUP -------------------------
app.post('/api/signup', async (req, res) => {
  const { username, email, password, confirmPassword } = req.body;

  if (!username || !email || !password || !confirmPassword) {
    return res.status(400).json({ message: 'Username, email, password, and confirmPassword are required' });
  }

  if (password !== confirmPassword) {
    return res.status(400).json({ message: 'Passwords do not match' });
  }

  try {
    const pool = await poolPromise;
    const check = await pool.request()
      .input('username', sql.VarChar(50), username)
      .input('email', sql.VarChar(100), email)
      .query('SELECT * FROM users WHERE username = @username OR email = @email');

    if (check.recordset.length > 0) {
      return res.status(400).json({ message: 'Username or email already exists' });
    }

    bcrypt.hash(password, 10, async (err, hashedPassword) => {
      if (err) return res.status(500).json({ message: 'Error hashing password' });

      // role ค่าเริ่มต้นเป็น USER
      const insertQuery = `
        INSERT INTO users (username, email, password, role)
        VALUES (@username, @email, @password, 'USER')
      `;
      await pool.request()
        .input('username', sql.VarChar(50), username)
        .input('email', sql.VarChar(100), email)
        .input('password', sql.VarChar(255), hashedPassword)
        .query(insertQuery);

      res.status(201).json({ message: 'User created successfully' });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Database error' });
  }
});

// ------------------------- LOGIN -------------------------
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }

  try {
    const pool = await poolPromise;
    const result = await pool.request()
      .input('username', sql.VarChar(50), username)
      .query('SELECT * FROM users WHERE username = @username');

    if (result.recordset.length === 0) {
      return res.status(400).json({ message: 'User not found' });
    }

    const user = result.recordset[0];

    bcrypt.compare(password, user.password, (err, isMatch) => {
      if (err) return res.status(500).json({ message: 'Error comparing password' });
      if (!isMatch) return res.status(400).json({ message: 'Incorrect password' });

      // JWT payload มี role ด้วย
      const token = jwt.sign(
        { userId: user.id, role: user.role },
        process.env.JWT_SECRET,
        { expiresIn: '1h' }
      );

      // ถ้าเป็นแอดมิน ส่ง flag admin กลับไปให้ frontend redirect
      res.json({
        message: 'Login successful',
        token,
        username: user.username,
        role: user.role
      });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Database error' });
  }
});

// ------------------------- ADMIN ROUTE -------------------------
app.get('/api/admin', async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: 'Missing token' });

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    if (decoded.role !== 'ADMIN') {
      return res.status(403).json({ message: 'Forbidden: Admin only' });
    }

    // ตัวอย่าง: ข้อมูลเฉพาะแอดมิน
    res.json({ message: `Welcome admin ${decoded.userId}` });
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired token' });
  }
});

 


// ------------------------- SERVER -------------------------
app.listen(port, () => {
  console.log(`Server is running at http://localhost:${port}`);
});
