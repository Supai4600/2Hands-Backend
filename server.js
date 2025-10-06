const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');  // เพิ่มการ import
const jwt = require('jsonwebtoken');
const sql = require('mssql');
const poolPromise = require('./db');

const app = express();
const port = 3000;

// ใช้ CORS สำหรับอนุญาตการเชื่อมต่อจากทุกโดเมน
app.use(cors());

// ใช้ middleware สำหรับแปลงข้อมูลจาก JSON
app.use(bodyParser.json());

// Signup API
app.post('/api/signup', async (req, res) => {
  const { username, email, password } = req.body;

  // ตรวจสอบว่ามีข้อมูลที่จำเป็นหรือไม่
  if (!username || !email || !password) {
    return res.status(400).send('Username, email, and password are required');
  }

  try {
    const pool = await poolPromise;
    const result = await pool.request()
      .input('username', sql.VarChar(50), username)
      .input('email', sql.VarChar(100), email)
      .query('SELECT * FROM users WHERE username = @username OR email = @email');

    if (result.recordset.length > 0) {
      return res.status(400).send('Username or email already exists');
    }

    // เข้ารหัสรหัสผ่าน
    bcrypt.hash(password, 10, async (err, hashedPassword) => {
      if (err) return res.status(500).send('Error hashing password');

      // แทรกข้อมูลผู้ใช้ใหม่ลงในฐานข้อมูล
      const insertQuery = 'INSERT INTO users (username, email, password) VALUES (@username, @email, @password)';
      await pool.request()
        .input('username', sql.VarChar(50), username)
        .input('email', sql.VarChar(100), email)
        .input('password', sql.VarChar(255), hashedPassword)
        .query(insertQuery);

      res.status(201).send('User created successfully');
    });
  } catch (err) {
    console.error(err);
    res.status(500).send('Error connecting to database');
  }
});

// Login API
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).send('Username and password are required');
  }

  try {
    const pool = await poolPromise;
    const result = await pool.request()
      .input('username', sql.VarChar(50), username)
      .query('SELECT * FROM users WHERE username = @username');

    if (result.recordset.length === 0) {
      return res.status(400).send('User not found');
    }

    const user = result.recordset[0];

    // ไม่ใช้การเปรียบเทียบรหัสผ่าน
    if (password !== user.password) {
      return res.status(400).send('Incorrect password');
    }

    // สร้าง JWT token
    const token = jwt.sign({ userId: user.id }, 'your_jwt_secret', { expiresIn: '1h' });
    res.json({ message: 'Login successful', token });
  } catch (err) {
    console.error(err);
    res.status(500).send('Error connecting to database');
  }
});

// Start server
app.listen(port, () => {
  console.log(`Server is running at http://localhost:${port}`);
});
