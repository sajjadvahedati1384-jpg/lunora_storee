require('dotenv').config();
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, 'lunora.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, category TEXT NOT NULL,
 price INTEGER NOT NULL CHECK(price >= 0), image TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
 stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0), active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT, customer_name TEXT NOT NULL, phone TEXT NOT NULL,
 address TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', items_json TEXT NOT NULL,
 total INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', payment_status TEXT NOT NULL DEFAULT 'unpaid',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const adminName = process.env.ADMIN_USERNAME || 'admin';
const adminPass = process.env.ADMIN_PASSWORD || 'ChangeThisPassword123!';
if (!db.prepare('SELECT id FROM admins WHERE username=?').get(adminName)) {
  db.prepare('INSERT INTO admins(username,password_hash) VALUES(?,?)').run(adminName, bcrypt.hashSync(adminPass, 12));
}
const count = db.prepare('SELECT COUNT(*) AS n FROM products').get().n;
if (!count) {
 const sample = [
  ['پیراهن لینن مینیمال','پوشاک',890000,'https://images.unsplash.com/photo-1598033129183-c4f50c736f10?auto=format&fit=crop&w=700&q=80','پیراهن روزمره با طراحی ساده',12],
  ['مانتو روزمره','پوشاک',1450000,'https://images.unsplash.com/photo-1539109136881-3be0616acf4b?auto=format&fit=crop&w=700&q=80','مانتو با استایل مینیمال',8],
  ['دفتر یادداشت مینیمال','لوازم تحریر',185000,'https://images.unsplash.com/photo-1531346878377-a5be20888e57?auto=format&fit=crop&w=700&q=80','دفتر یادداشت روزانه',20],
  ['ست خودکار و دفتر','لوازم تحریر',320000,'https://images.unsplash.com/photo-1455390582262-044c.de2d?auto=format&fit=crop&w=700&q=80','ست نوشت‌افزار',15],
  ['گلدان دکوراتیو','خانه',450000,'https://images.unsplash.com/photo-1578500494198-246f612d3b3d?auto=format&fit=crop&w=700&q=80','گلدان دکوراتیو منزل',7],
  ['ماگ سرامیکی','خانه',280000,'https://images.unsplash.com/photo-1514228742587-6b1558fcka?auto=format&fit=crop&w=700&q=80','ماگ سرامیکی روزمره',18],
  ['کیف روزمره','اکسسوری',760000,'https://images.unsplash.com/photo-1584917865442-de89df76afd3?auto=format&fit=crop&w=700&q=80','کیف مناسب استفاده روزانه',6],
  ['عینک آفتابی','اکسسوری',540000,'https://images.unsplash.com/photo-1511499767150-a48a237f0083?auto=format&fit=crop&w=700&q=80','عینک آفتابی مینیمال',10]
 ];
 const insert = db.prepare('INSERT INTO products(name,category,price,image,description,stock) VALUES(?,?,?,?,?,?)');
 const tx = db.transaction(rows => rows.forEach(row => insert.run(...row)));
 tx(sample);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '20kb' }));
app.use(session({ secret: process.env.SESSION_SECRET || 'development-only-change-me', resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 } }));
app.use(express.static(path.join(__dirname, 'public')));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false, message: { error: 'تعداد تلاش‌ها زیاد است. کمی بعد دوباره امتحان کنید.' } });
const adminOnly = (req, res, next) => req.session.adminId ? next() : res.status(401).json({ error: 'ابتدا وارد پنل مدیریت شوید.' });
const clean = v => String(v ?? '').trim();

app.get('/api/products', (req,res) => {
 const rows = db.prepare('SELECT id,name,category,price,image,description,stock FROM products WHERE active=1 ORDER BY id DESC').all();
 res.json(rows);
});
app.post('/api/orders', (req,res) => {
 const name=clean(req.body.name), phone=clean(req.body.phone), address=clean(req.body.address), note=clean(req.body.note);
 const items=Array.isArray(req.body.items) ? req.body.items : [];
 if(name.length<2 || phone.length<7 || address.length<8 || !items.length || items.length>30) return res.status(400).json({error:'اطلاعات سفارش کامل یا معتبر نیست.'});
 const ids=[...new Set(items.map(x=>Number(x.id)).filter(Number.isInteger))];
 if(ids.length!==items.length) return res.status(400).json({error:'محصول نامعتبر است.'});
 const products=db.prepare(`SELECT id,name,price,stock FROM products WHERE active=1 AND id IN (${ids.map(()=>'?').join(',')})`).all(...ids);
 if(products.length!==ids.length) return res.status(400).json({error:'یکی از محصولات در دسترس نیست.'});
 const normalized=[]; let total=0;
 for(const item of items){const p=products.find(x=>x.id===Number(item.id)); const qty=Number(item.qty); if(!Number.isInteger(qty)||qty<1||qty>20) return res.status(400).json({error:'تعداد محصول نامعتبر است.'}); if(qty>p.stock) return res.status(400).json({error:`موجودی ${p.name} کافی نیست.`}); total+=p.price*qty; normalized.push({id:p.id,name:p.name,price:p.price,qty});}
 const create=db.transaction(()=>{
  const result=db.prepare('INSERT INTO orders(customer_name,phone,address,note,items_json,total) VALUES(?,?,?,?,?,?)').run(name,phone,address,note,JSON.stringify(normalized),total);
  for(const item of normalized) db.prepare('UPDATE products SET stock=stock-? WHERE id=?').run(item.qty,item.id);
  return result.lastInsertRowid;
 });
 const orderId=create(); res.status(201).json({message:'سفارش با موفقیت ثبت شد. پرداخت هنوز فعال نشده است.',orderId,total,paymentStatus:'unpaid'});
});
app.post('/api/admin/login',loginLimiter,(req,res)=>{
 const username=clean(req.body.username), password=String(req.body.password||'');
 const admin=db.prepare('SELECT * FROM admins WHERE username=?').get(username);
 if(!admin || !bcrypt.compareSync(password,admin.password_hash)) return res.status(401).json({error:'نام کاربری یا رمز عبور اشتباه است.'});
 req.session.adminId=admin.id; res.json({message:'ورود موفق'});
});
app.post('/api/admin/logout',adminOnly,(req,res)=>req.session.destroy(()=>res.json({message:'خارج شدید.'})));
app.get('/api/admin/me',adminOnly,(req,res)=>res.json({ok:true}));
app.get('/api/admin/products',adminOnly,(req,res)=>res.json(db.prepare('SELECT * FROM products ORDER BY id DESC').all()));
app.post('/api/admin/products',adminOnly,(req,res)=>{
 const {name,category,price,image='',description='',stock=0}=req.body;
 if(clean(name).length<2||!clean(category)||!Number.isSafeInteger(Number(price))||Number(price)<0||!Number.isInteger(Number(stock))||Number(stock)<0) return res.status(400).json({error:'نام، دسته‌بندی، قیمت و موجودی را درست وارد کنید.'});
 const result=db.prepare('INSERT INTO products(name,category,price,image,description,stock) VALUES(?,?,?,?,?,?)').run(clean(name),clean(category),Number(price),clean(image),clean(description),Number(stock));
 res.status(201).json(db.prepare('SELECT * FROM products WHERE id=?').get(result.lastInsertRowid));
});
app.put('/api/admin/products/:id',adminOnly,(req,res)=>{
 const id=Number(req.params.id), {name,category,price,image='',description='',stock=0,active=1}=req.body;
 if(!Number.isInteger(id)||clean(name).length<2||!clean(category)||!Number.isSafeInteger(Number(price))||Number(price)<0||!Number.isInteger(Number(stock))||Number(stock)<0) return res.status(400).json({error:'اطلاعات محصول معتبر نیست.'});
 const result=db.prepare('UPDATE products SET name=?,category=?,price=?,image=?,description=?,stock=?,active=? WHERE id=?').run(clean(name),clean(category),Number(price),clean(image),clean(description),Number(stock),active?1:0,id);
 if(!result.changes)return res.status(404).json({error:'محصول پیدا نشد.'}); res.json({message:'ذخیره شد.'});
});
app.delete('/api/admin/products/:id',adminOnly,(req,res)=>{const r=db.prepare('UPDATE products SET active=0 WHERE id=?').run(Number(req.params.id)); if(!r.changes)return res.status(404).json({error:'محصول پیدا نشد.'});res.json({message:'محصول غیرفعال شد.'});});
app.get('/api/admin/orders',adminOnly,(req,res)=>res.json(db.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 300').all().map(o=>({...o,items:JSON.parse(o.items_json)}))));
app.patch('/api/admin/orders/:id',adminOnly,(req,res)=>{
 const allowed=['pending','processing','shipped','completed','cancelled']; const status=clean(req.body.status);
 if(!allowed.includes(status))return res.status(400).json({error:'وضعیت نامعتبر است.'});
 const r=db.prepare('UPDATE orders SET status=? WHERE id=?').run(status,Number(req.params.id)); if(!r.changes)return res.status(404).json({error:'سفارش پیدا نشد.'});res.json({message:'وضعیت سفارش به‌روزرسانی شد.'});
});
app.get('/admin',(req,res)=>res.sendFile(path.join(__dirname,'public','admin.html')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`LUNORA is running on http://localhost:${PORT}`));
