const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');  
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs'); // ใช้ bcryptjs สำหรับการแฮชรหัสผ่าน
const sql = require('mssql');
const poolPromise = require('./db');
require('dotenv').config(); // ใช้ dotenv สำหรับโหลด .env

const app = express();
const port = 3000;

// ใช้ CORS สำหรับอนุญาตการเชื่อมต่อจากทุกโดเมน
app.use(cors());

// ใช้ middleware สำหรับแปลงข้อมูลจาก JSON
app.use(bodyParser.json());

// Signup API
app.post('/api/signup', async (req, res) => {
  const { username, email, password, confirmPassword } = req.body;

  // ตรวจสอบว่ามีข้อมูลที่จำเป็นหรือไม่
  if (!username || !email || !password || !confirmPassword) {
    return res.status(400).json({ message: 'Username, email, password, and confirmPassword are required' });
  }

  // ตรวจสอบรหัสผ่านและยืนยันรหัสผ่านให้ตรงกัน
  if (password !== confirmPassword) {
    return res.status(400).json({ message: 'Passwords do not match' });
  }

  try {
    const pool = await poolPromise;
    const result = await pool.request()
      .input('username', sql.VarChar(50), username)
      .input('email', sql.VarChar(100), email)
      .query('SELECT * FROM users WHERE username = @username OR email = @email');

    if (result.recordset.length > 0) {
      return res.status(400).json({ message: 'Username or email already exists' });
    }

    // เข้ารหัสรหัสผ่าน
    bcrypt.hash(password, 10, async (err, hashedPassword) => {
      if (err) return res.status(500).json({ message: 'Error hashing password' });

      // แทรกข้อมูลผู้ใช้ใหม่ลงในฐานข้อมูล
      const insertQuery = 'INSERT INTO users (username, email, password) VALUES (@username, @email, @password)';
      await pool.request()
        .input('username', sql.VarChar(50), username)
        .input('email', sql.VarChar(100), email)
        .input('password', sql.VarChar(255), hashedPassword)
        .query(insertQuery);

      // ส่งข้อมูลในรูปแบบ JSON
      res.status(201).json({ message: 'User created successfully' });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Error connecting to database' });
  }
});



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

    // ตรวจสอบค่า username และส่งกลับ
    console.log('User found:', user.username);  // ตรวจสอบว่า username มีค่า
    bcrypt.compare(password, user.password, (err, isMatch) => {
      if (err) {
        return res.status(500).send('Error comparing password');
      }
      if (!isMatch) {
        return res.status(400).send('Incorrect password');
      }

      // สร้าง JWT token
      const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
      res.json({ message: 'Login successful', token, username: user.username });  // ส่ง username กลับด้วย
    });
  } catch (err) {
    console.error(err);
    res.status(500).send('Error connecting to database');
  }
});




// Start server
app.listen(port, () => {
  console.log(`Server is running at http://localhost:${port}`);
});
