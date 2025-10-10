const sql = require('mssql');

// การตั้งค่าการเชื่อมต่อฐานข้อมูล
const config = {
  user: 'sa',
  password: 'joygamguy232425',  // เปลี่ยนเป็นรหัสผ่านจริง
  server: 'LAPTOP-MJQMGNUS',  // SQL Server instance
  database: '2H',  // ชื่อฐานข้อมูล
  options: {
    encrypt: true,  // ใช้เมื่อ SQL Server อยู่บน Azure
    trustServerCertificate: true  // ใช้ถ้าไม่ใช่ Azure
  }
};

// เชื่อมต่อกับ SQL Server
const poolPromise = new sql.ConnectionPool(config)
  .connect()
  .then(pool => {
    console.log('Connected to SQL Server');  // เพิ่มข้อความเพื่อตรวจสอบ
    return pool;
  })
  .catch(err => {
    console.error('Database connection failed:', err);  // แสดงข้อผิดพลาดหากเชื่อมต่อล้มเหลว
    throw err;  // ข้อผิดพลาดในการเชื่อมต่อ
  });

module.exports = poolPromise;
