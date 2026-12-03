const express = require('express'), Database = require('better-sqlite3'), bcrypt = require('bcryptjs'),
  jwt = require('jsonwebtoken'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const app = express(), db = new Database(process.env.DB_FILE || 'store.db');
const SECRET = process.env.JWT_SECRET || (console.warn('⚠ Set JWT_SECRET (sessions reset on restart)'), crypto.randomBytes(32).toString('hex'));
const CATS = ['electronics','phones','computers','fashion','shoes','home','beauty','sports','gaming','watches','baby','grocery'];
const STATUSES = ['new','awaiting_payment','confirmed','shipped','delivered','cancelled'];
fs.mkdirSync('uploads', { recursive: true });
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, phone TEXT, hash TEXT, role TEXT DEFAULT 'customer', addresses TEXT DEFAULT '[]', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, slug TEXT UNIQUE, name_ar TEXT, name_en TEXT, desc_ar TEXT, desc_en TEXT, brand TEXT, cat TEXT, price REAL, old_price REAL DEFAULT 0, stock INTEGER, sold INTEGER DEFAULT 0, images TEXT DEFAULT '[]', colors TEXT DEFAULT '[]', sizes TEXT DEFAULT '[]', active INTEGER DEFAULT 1, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, code TEXT UNIQUE, user_id INTEGER, name TEXT, phone TEXT, city TEXT, address TEXT, items TEXT, subtotal REAL, discount REAL, shipping REAL, total REAL, payment TEXT, status TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS coupons(code TEXT PRIMARY KEY, pct REAL, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, product_id INTEGER, user_id INTEGER, name TEXT, rating INTEGER, text TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS wishlist(user_id INTEGER, product_id INTEGER, PRIMARY KEY(user_id, product_id));
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);`);

// ---- settings ----
const DEF = { announce_ar: 'شحن مجاني للطلبات فوق 1500 ج.م 🚚', announce_en: 'Free shipping over EGP 1500 🚚',
  hero_ar: 'عروض WAEL STORE الكبرى|خصومات تصل إلى 50%', hero_en: 'WAEL STORE Mega Deals|Up to 50% off',
  free_ship_over: 1500, shipping: { 'القاهرة': 50, 'الجيزة': 50, 'الإسكندرية': 65, 'الدلتا': 75, 'الصعيد': 90 },
  payments: { cod: true, bank: false, wallet: false, card: false },
  bank_info: '', wallet_info: '' };
const getSettings = () => { const o = { ...DEF }; for (const r of db.prepare('SELECT * FROM settings').all()) o[r.k] = JSON.parse(r.v); return o; };
const setSetting = (k, v) => db.prepare('INSERT INTO settings VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, JSON.stringify(v));

// ---- first-run admin + sample catalog ----
if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  const email = process.env.ADMIN_EMAIL || 'admin@waelstore.local', pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  db.prepare("INSERT INTO users(name,email,hash,role) VALUES('Admin',?,?,'admin')").run(email, bcrypt.hashSync(pw, 12));
  console.log(`\n🔐 ADMIN CREATED  email: ${email}  password: ${pw}  (change it from the account page)\n`);
}
const slugify = (s, id) => (s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'item') + '-' + id;
if (!db.prepare('SELECT 1 FROM products').get()) {
  const S = [['phones','Smartphone X5 128GB','هاتف ذكي X5 128 جيجا','Nova',7999,9499,25],['computers','UltraBook 14 Laptop','لابتوب ألترابوك 14','Nova',21999,24999,10],
    ['fashion','Cotton Hoodie','هودي قطن','Urban',499,699,60],['shoes','Running Shoes','حذاء جري','Stride',899,1199,40],['home','Air Fryer 5L','قلاية هوائية 5 لتر','Cook+',1899,2499,30],
    ['beauty','Vitamin C Serum','سيروم فيتامين سي','Glow',320,420,80],['gaming','Wireless Gamepad','يد تحكم لاسلكية','Nova',1199,1499,35],['watches','Smart Watch S2','ساعة ذكية S2','Nova',1799,2299,20]];
  for (const [cat, en, ar, brand, price, old, stock] of S) {
    const id = db.prepare('INSERT INTO products(slug,name_ar,name_en,desc_ar,desc_en,brand,cat,price,old_price,stock,colors,sizes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
      .run('tmp' + Math.random(), ar, en, 'منتج تجريبي — عدّله من لوحة التحكم.', 'Sample product — edit from the admin panel.', brand, cat, price, old, stock, '["أسود","فضي"]', cat == 'fashion' || cat == 'shoes' ? '["S","M","L","XL"]' : '[]').lastInsertRowid;
    db.prepare('UPDATE products SET slug=? WHERE id=?').run(slugify(en, id), id);
  }
}

// ---- helpers ----
app.use(express.json({ limit: '4mb' }));
app.use('/uploads', express.static('uploads', { maxAge: '30d' }));
const P = r => r && ({ ...r, images: JSON.parse(r.images), colors: JSON.parse(r.colors), sizes: JSON.parse(r.sizes) });
const clean = (v, m) => String(v ?? '').trim().slice(0, m);
const bad = (m) => { const e = new Error(m); e.status = 400; return e; };
const wrap = f => (q, s, n) => { try { f(q, s, n); } catch (e) { s.status(e.status || 500).json({ error: e.status ? e.message : 'Server error' }); if (!e.status) console.error(e); } };
const auth = (req, res, next) => { try { req.user = jwt.verify((req.headers.authorization || '').slice(7), SECRET); next(); } catch { res.status(401).json({ error: 'Unauthorized' }); } };
const admin = [auth, (q, s, n) => q.user.role === 'admin' ? n() : s.status(403).json({ error: 'Forbidden' })];
const token = u => jwt.sign({ id: u.id, role: u.role, name: u.name }, SECRET, { expiresIn: '7d' });
const attempts = {};
const limit = (q, s, n) => { const k = q.ip, t = Date.now(), a = (attempts[k] = (attempts[k] || []).filter(x => t - x < 600000)); if (a.length >= 20) return s.status(429).json({ error: 'Too many attempts, try later' }); a.push(t); n(); };
const pubUser = u => ({ id: u.id, name: u.name, email: u.email, phone: u.phone, role: u.role, addresses: JSON.parse(u.addresses) });

// ---- auth ----
app.post('/api/auth/register', limit, wrap((q, s) => {
  const name = clean(q.body.name, 80), email = clean(q.body.email, 120).toLowerCase(), phone = clean(q.body.phone, 15), pw = String(q.body.password || '');
  if (!name || !/^\S+@\S+\.\S+$/.test(email) || !/^01[0125]\d{8}$/.test(phone) || pw.length < 8) throw bad('بيانات غير صالحة (كلمة المرور 8+، هاتف مصري 01xxxxxxxxx)');
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) throw bad('البريد مسجل بالفعل');
  const id = db.prepare('INSERT INTO users(name,email,phone,hash) VALUES(?,?,?,?)').run(name, email, phone, bcrypt.hashSync(pw, 12)).lastInsertRowid;
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(id); s.json({ token: token(u), user: pubUser(u) });
}));
app.post('/api/auth/login', limit, wrap((q, s) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(clean(q.body.email, 120).toLowerCase());
  if (!u || !bcrypt.compareSync(String(q.body.password || ''), u.hash)) throw bad('بيانات الدخول غير صحيحة');
  s.json({ token: token(u), user: pubUser(u) });
}));
app.get('/api/me', auth, wrap((q, s) => s.json(pubUser(db.prepare('SELECT * FROM users WHERE id=?').get(q.user.id)))));
app.put('/api/me', auth, wrap((q, s) => {
  const phone = clean(q.body.phone, 15); if (phone && !/^01[0125]\d{8}$/.test(phone)) throw bad('رقم هاتف غير صالح');
  const addr = (Array.isArray(q.body.addresses) ? q.body.addresses : []).slice(0, 5).map(a => ({ city: clean(a.city, 40), address: clean(a.address, 250) }));
  db.prepare('UPDATE users SET name=?, phone=?, addresses=? WHERE id=?').run(clean(q.body.name, 80) || q.user.name, phone, JSON.stringify(addr), q.user.id); s.json({ ok: 1 });
}));
app.put('/api/me/password', auth, limit, wrap((q, s) => {
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(q.user.id), n = String(q.body.new || '');
  if (!bcrypt.compareSync(String(q.body.old || ''), u.hash) || n.length < 8) throw bad('كلمة المرور غير صحيحة أو قصيرة');
  db.prepare('UPDATE users SET hash=? WHERE id=?').run(bcrypt.hashSync(n, 12), u.id); s.json({ ok: 1 });
}));

// ---- catalog ----
app.get('/api/settings', (q, s) => { const { shipping, payments, bank_info, wallet_info, ...rest } = getSettings(); s.json({ ...rest, shipping, payments, bank_info, wallet_info }); });
app.get('/api/products', wrap((q, s) => {
  const { q: t, cat, brand, sort, limit: l } = q.query, w = ['active=1'], a = [];
  if (t) { w.push('(name_ar LIKE ? OR name_en LIKE ? OR brand LIKE ?)'); a.push(...Array(3).fill('%' + clean(t, 60) + '%')); }
  if (cat) { w.push('cat=?'); a.push(cat); } if (brand) { w.push('brand=?'); a.push(brand); }
  const o = { price_asc: 'price ASC', price_desc: 'price DESC', sold: 'sold DESC' }[sort] || 'id DESC';
  s.json(db.prepare(`SELECT * FROM products WHERE ${w.join(' AND ')} ORDER BY ${o} LIMIT ?`).all(...a, Math.min(+l || 60, 100)).map(P));
}));
app.get('/api/products/:slug', wrap((q, s) => {
  const p = P(db.prepare('SELECT * FROM products WHERE slug=? AND active=1').get(q.params.slug)); if (!p) return s.status(404).json({ error: 'Not found' });
  p.reviews = db.prepare('SELECT name,rating,text,created FROM reviews WHERE product_id=? ORDER BY id DESC LIMIT 50').all(p.id);
  p.related = db.prepare('SELECT * FROM products WHERE cat=? AND id!=? AND active=1 LIMIT 4').all(p.cat, p.id).map(P); s.json(p);
}));
app.post('/api/products/:id/reviews', auth, wrap((q, s) => {
  const r = +q.body.rating; if (!(r >= 1 && r <= 5)) throw bad('تقييم غير صالح');
  db.prepare('INSERT INTO reviews(product_id,user_id,name,rating,text) VALUES(?,?,?,?,?)').run(+q.params.id, q.user.id, q.user.name, Math.round(r), clean(q.body.text, 800)); s.json({ ok: 1 });
}));
app.get('/api/wishlist', auth, (q, s) => s.json(db.prepare('SELECT p.* FROM products p JOIN wishlist w ON w.product_id=p.id WHERE w.user_id=?').all(q.user.id).map(P)));
app.post('/api/wishlist/:id', auth, (q, s) => { const w = db.prepare('SELECT 1 FROM wishlist WHERE user_id=? AND product_id=?').get(q.user.id, +q.params.id);
  w ? db.prepare('DELETE FROM wishlist WHERE user_id=? AND product_id=?').run(q.user.id, +q.params.id) : db.prepare('INSERT INTO wishlist VALUES(?,?)').run(q.user.id, +q.params.id); s.json({ on: !w }); });

// ---- coupons / orders (all pricing computed server-side) ----
const coupon = c => c ? db.prepare('SELECT * FROM coupons WHERE code=? AND active=1').get(clean(c, 30).toUpperCase()) : null;
app.get('/api/coupon/:code', wrap((q, s) => { const c = coupon(q.params.code); if (!c) throw bad('كود غير صالح'); s.json({ pct: c.pct }); }));
app.post('/api/orders', auth, wrap((q, s) => {
  const b = q.body, st = getSettings(), name = clean(b.name, 80), phone = clean(b.phone, 15), city = clean(b.city, 40), address = clean(b.address, 250);
  if (!name || !/^01[0125]\d{8}$/.test(phone) || !address || !(city in st.shipping)) throw bad('بيانات التوصيل غير صالحة');
  if (!st.payments[b.payment]) throw bad('طريقة الدفع غير متاحة');
  if (!Array.isArray(b.items) || !b.items.length || b.items.length > 30) throw bad('السلة فارغة');
  const tx = db.transaction(() => {
    let sub = 0; const items = [];
    for (const it of b.items) {
      const p = db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(+it.id), qty = parseInt(it.qty);
      if (!p || !(qty >= 1 && qty <= 20)) throw bad('منتج غير صالح');
      if (p.stock < qty) throw bad('الكمية غير متوفرة: ' + p.name_ar);
      db.prepare('UPDATE products SET stock=stock-?, sold=sold+? WHERE id=?').run(qty, qty, p.id);
      sub += p.price * qty; items.push({ id: p.id, name_ar: p.name_ar, name_en: p.name_en, price: p.price, qty, color: clean(it.color, 30), size: clean(it.size, 10) });
    }
    const c = coupon(b.coupon), disc = c ? Math.round(sub * c.pct) / 100 : 0, ship = sub - disc >= st.free_ship_over ? 0 : st.shipping[city];
    const code = 'WS-' + crypto.randomBytes(4).toString('hex').toUpperCase(), status = b.payment === 'cod' ? 'new' : 'awaiting_payment';
    db.prepare('INSERT INTO orders(code,user_id,name,phone,city,address,items,subtotal,discount,shipping,total,payment,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(code, q.user.id, name, phone, city, address, JSON.stringify(items), sub, disc, ship, sub - disc + ship, b.payment, status);
    return { code, total: sub - disc + ship, status };
  });
  const r = tx(), note = { bank: st.bank_info, wallet: st.wallet_info }[b.payment] || '';
  s.json({ ...r, payment_note: note, online_gateway: b.payment === 'card' ? 'Gateway not configured: pay manually; order awaits payment confirmation.' : '' });
}));
const ord = o => ({ ...o, items: JSON.parse(o.items) });
app.get('/api/orders/mine', auth, (q, s) => s.json(db.prepare('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC').all(q.user.id).map(ord)));
app.get('/api/track/:code', wrap((q, s) => {
  const o = db.prepare('SELECT code,status,total,created,phone FROM orders WHERE code=?').get(clean(q.params.code, 20).toUpperCase());
  if (!o || o.phone !== clean(q.query.phone, 15)) return s.status(404).json({ error: 'لم يتم العثور على الطلب' }); delete o.phone; s.json(o);
}));

// ---- admin ----
const pv = b => {
  const n = (k, m) => clean(b[k], m), arr = k => JSON.stringify((Array.isArray(b[k]) ? b[k] : []).slice(0, 10).map(x => clean(x, 300)).filter(Boolean));
  const p = { name_ar: n('name_ar', 200), name_en: n('name_en', 200), desc_ar: n('desc_ar', 3000), desc_en: n('desc_en', 3000), brand: n('brand', 60), cat: n('cat', 30),
    price: +b.price, old_price: +b.old_price || 0, stock: parseInt(b.stock), images: arr('images'), colors: arr('colors'), sizes: arr('sizes'), active: b.active === 0 ? 0 : 1 };
  if (!p.name_ar || !p.name_en || !(p.price > 0) || !(p.stock >= 0) || !CATS.includes(p.cat)) throw bad('بيانات المنتج غير صالحة'); return p;
};
app.get('/api/admin/products', admin, (q, s) => s.json(db.prepare('SELECT * FROM products ORDER BY id DESC').all().map(P)));
app.post('/api/admin/products', admin, wrap((q, s) => {
  const p = pv(q.body), id = db.prepare('INSERT INTO products(slug,name_ar,name_en,desc_ar,desc_en,brand,cat,price,old_price,stock,images,colors,sizes,active) VALUES(@slug,@name_ar,@name_en,@desc_ar,@desc_en,@brand,@cat,@price,@old_price,@stock,@images,@colors,@sizes,@active)')
    .run({ ...p, slug: 'tmp' + crypto.randomUUID() }).lastInsertRowid;
  db.prepare('UPDATE products SET slug=? WHERE id=?').run(slugify(p.name_en, id), id); s.json({ id });
}));
app.put('/api/admin/products/:id', admin, wrap((q, s) => {
  db.prepare('UPDATE products SET name_ar=@name_ar,name_en=@name_en,desc_ar=@desc_ar,desc_en=@desc_en,brand=@brand,cat=@cat,price=@price,old_price=@old_price,stock=@stock,images=@images,colors=@colors,sizes=@sizes,active=@active WHERE id=@id').run({ ...pv(q.body), id: +q.params.id }); s.json({ ok: 1 });
}));
app.delete('/api/admin/products/:id', admin, (q, s) => { db.prepare('DELETE FROM products WHERE id=?').run(+q.params.id); s.json({ ok: 1 }); });
app.post('/api/admin/upload', admin, wrap((q, s) => {
  const m = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/.exec(q.body.data || ''); if (!m) throw bad('صورة غير مدعومة');
  const buf = Buffer.from(m[2], 'base64'); if (buf.length > 3e6) throw bad('الصورة أكبر من 3MB');
  const f = crypto.randomBytes(8).toString('hex') + '.' + (m[1] === 'jpeg' ? 'jpg' : m[1]); fs.writeFileSync(path.join('uploads', f), buf); s.json({ url: '/uploads/' + f });
}));
app.get('/api/admin/orders', admin, (q, s) => s.json(db.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 200').all().map(ord)));
app.put('/api/admin/orders/:id', admin, wrap((q, s) => {
  if (!STATUSES.includes(q.body.status)) throw bad('حالة غير صالحة');
  const o = db.prepare('SELECT * FROM orders WHERE id=?').get(+q.params.id); if (!o) throw bad('غير موجود');
  if (q.body.status === 'cancelled' && o.status !== 'cancelled') for (const i of JSON.parse(o.items)) db.prepare('UPDATE products SET stock=stock+?, sold=sold-? WHERE id=?').run(i.qty, i.qty, i.id);
  db.prepare('UPDATE orders SET status=? WHERE id=?').run(q.body.status, o.id); s.json({ ok: 1 });
}));
app.get('/api/admin/customers', admin, (q, s) => s.json(db.prepare("SELECT id,name,email,phone,created,(SELECT COUNT(*) FROM orders WHERE user_id=users.id) orders FROM users WHERE role='customer'").all()));
app.get('/api/admin/coupons', admin, (q, s) => s.json(db.prepare('SELECT * FROM coupons').all()));
app.post('/api/admin/coupons', admin, wrap((q, s) => {
  const c = clean(q.body.code, 30).toUpperCase(), pct = +q.body.pct; if (!/^[A-Z0-9]{3,30}$/.test(c) || !(pct > 0 && pct <= 90)) throw bad('كوبون غير صالح');
  db.prepare('INSERT INTO coupons VALUES(?,?,1) ON CONFLICT(code) DO UPDATE SET pct=excluded.pct, active=1').run(c, pct); s.json({ ok: 1 });
}));
app.delete('/api/admin/coupons/:c', admin, (q, s) => { db.prepare('DELETE FROM coupons WHERE code=?').run(q.params.c); s.json({ ok: 1 }); });
app.get('/api/admin/stats', admin, (q, s) => s.json({
  revenue: db.prepare("SELECT COALESCE(SUM(total),0) v FROM orders WHERE status!='cancelled'").get().v, orders: db.prepare('SELECT COUNT(*) v FROM orders').get().v,
  customers: db.prepare("SELECT COUNT(*) v FROM users WHERE role='customer'").get().v, lowStock: db.prepare('SELECT name_ar,name_en,stock FROM products WHERE stock<=5 AND active=1').all(),
  daily: db.prepare("SELECT date(created) d, SUM(total) t FROM orders WHERE status!='cancelled' GROUP BY d ORDER BY d DESC LIMIT 14").all(),
  top: db.prepare('SELECT name_ar,name_en,sold FROM products ORDER BY sold DESC LIMIT 5').all() }));
app.put('/api/admin/settings', admin, wrap((q, s) => {
  for (const k of Object.keys(DEF)) if (k in q.body) setSetting(k, ['free_ship_over'].includes(k) ? +q.body[k] || 0 : ['shipping', 'payments'].includes(k) ? q.body[k] : clean(q.body[k], 500));
  s.json({ ok: 1 });
}));

// ---- SEO-friendly product pages + SPA ----
const pub = path.join(__dirname, 'public'), esc = x => String(x || '').replace(/[&<>"]/g, c => '&#' + c.charCodeAt(0) + ';');
app.use(express.static(pub, { index: false, maxAge: '1h' }));
app.get('*', (q, s) => {
  let html = fs.readFileSync(path.join(pub, 'index.html'), 'utf8');
  const m = /^\/product\/([\w-]+)$/.exec(q.path), p = m && db.prepare('SELECT * FROM products WHERE slug=?').get(m[1]);
  if (p) html = html.replace(/<title>.*?<\/title>/, `<title>${esc(p.name_ar)} | WAEL STORE</title><meta name="description" content="${esc(p.desc_ar).slice(0, 150)}"><meta property="og:image" content="${esc(JSON.parse(p.images)[0] || '')}">`);
  s.send(html);
});
app.listen(process.env.PORT || 3000, () => console.log('WAEL STORE on http://localhost:' + (process.env.PORT || 3000)));
