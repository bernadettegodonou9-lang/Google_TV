// Petit serveur local - Node.js uniquement (aucune installation de paquet)
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os');

const PORT = Number(process.env.PORT) || 3000;
const ADMIN_EMAIL = 'mohamed999@gmail.com';
const PTS = {like: 15000, fav: 20000, seen: 25000};          // gains par action
const VIDEOS = 38, GIFT_MAX = 1000000000, GIFTS_PER_DAY = 15, MISSION_MIN = 2500000;
const DURS = [5, 10, 15, 20, 25, 30];
const DATA = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PUB = path.join(__dirname, 'public');

let db = {accounts: [], requests: [], gifts: {}, sessions: {}};
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin1234';
let pool = null, queue = Promise.resolve();
if (process.env.DATABASE_URL) {   // mode en ligne : base de donnees Postgres (Neon, Supabase...)
  if (!process.env.ADMIN_PASSWORD) { console.error('Definis la variable ADMIN_PASSWORD avant de mettre le site en ligne.'); process.exit(1); }
  const {Pool} = require('pg');
  pool = new Pool({connectionString: process.env.DATABASE_URL, ssl: {rejectUnauthorized: false}});
}
async function loadDb() {
  if (pool) {
    await pool.query('CREATE TABLE IF NOT EXISTS store (id int PRIMARY KEY, data jsonb NOT NULL)');
    const r = await pool.query('SELECT data FROM store WHERE id = 1');
    if (r.rows[0]) db = Object.assign(db, r.rows[0].data);
  } else { try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA, 'utf8'))); } catch (e) {} }
  if (!find(ADMIN_EMAIL)) {   // le compte admin est cree par le serveur : personne ne peut s'inscrire avec cet email
    const salt = crypto.randomBytes(16).toString('hex');
    db.accounts.push({name: 'Mohamed', email: ADMIN_EMAIL, salt, hash: hash(ADMIN_PASSWORD, salt), points: 0, likes: [], favs: [], seen: [], inbox: [], blocked: false, created: today(), playing: null});
    save();
  }
}
function save() {
  if (pool) {
    const txt = JSON.stringify(db);
    queue = queue.then(() => pool.query('INSERT INTO store (id, data) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET data = $1', [txt]))
      .catch(e => console.error('Sauvegarde impossible :', e.message));
  } else { fs.writeFileSync(DATA + '.tmp', JSON.stringify(db)); fs.renameSync(DATA + '.tmp', DATA); }
}

const now = () => new Date().toLocaleString('fr-FR'), today = () => new Date().toISOString().slice(0, 10);
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const find = e => db.accounts.find(a => a.email === String(e || '').toLowerCase());
class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (msg, code = 400) => { throw new HttpError(code, msg); };
const inbox = (a, text) => a.inbox.push({text, date: now(), read: false});

function view(a) {
  const rq = db.requests.filter(r => r.email === a.email).pop();
  return {name: a.name, email: a.email, points: a.points, likes: a.likes, favs: a.favs, seen: a.seen,
          inbox: a.inbox, created: a.created, admin: a.email === ADMIN_EMAIL,
          mission: rq ? rq.status : null, missionDate: rq ? rq.date : null};
}
function auth(req) {
  const e = db.sessions[req.headers['x-token']], a = e && find(e);
  if (!a) bad('Connecte-toi d\'abord.', 401);
  if (a.blocked) bad('Ce compte est bloqu\u00e9. Contacte l\'administrateur.', 403);
  return a;
}
function adminOnly(req) { const a = auth(req); if (a.email !== ADMIN_EMAIL) bad('R\u00e9serv\u00e9 \u00e0 l\'administrateur.', 403); return a; }
function session(email) { const t = crypto.randomBytes(24).toString('hex'); db.sessions[t] = email; return t; }
const fails = {};   // limite les essais de mot de passe

const routes = {
  'POST signup'(req, b) {
    const name = String(b.name || '').trim().slice(0, 40), email = String(b.email || '').trim().toLowerCase().slice(0, 100), pw = String(b.password || '');
    if (name.length < 2) bad('Entre ton pr\u00e9nom (2 lettres minimum).');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) bad('Entre une adresse email valide.');
    if (pw.length < 6) bad('Le mot de passe doit avoir au moins 6 caract\u00e8res.');
    if (find(email)) bad('Un compte existe d\u00e9j\u00e0 avec cet email. Connecte-toi.');
    const salt = crypto.randomBytes(16).toString('hex');
    const a = {name, email, salt, hash: hash(pw, salt), points: 0, likes: [], favs: [], seen: [], inbox: [], blocked: false, created: today(), playing: null};
    db.accounts.push(a); const token = session(email); save();
    return {token, me: view(a)};
  },
  'POST login'(req, b) {
    const email = String(b.email || '').trim().toLowerCase(), f = fails[email] || {n: 0, t: 0};
    if (f.n >= 5 && Date.now() - f.t < 10 * 60000) bad('Trop d\'essais. R\u00e9essaie dans 10 minutes.', 429);
    const a = find(email);
    const ok = a && crypto.timingSafeEqual(Buffer.from(hash(String(b.password || ''), a.salt), 'hex'), Buffer.from(a.hash, 'hex'));
    if (!ok) { fails[email] = {n: f.n + 1, t: Date.now()}; bad('Email ou mot de passe incorrect.', 400); }
    if (a.blocked) bad('Ce compte est bloqu\u00e9. Contacte l\'administrateur.', 400);
    delete fails[email]; const token = session(email); save();
    return {token, me: view(a)};
  },
  'POST logout'(req) { delete db.sessions[req.headers['x-token']]; save(); return {ok: true}; },
  'GET me'(req) { return view(auth(req)); },
  'POST event'(req, b) {
    const a = auth(req), id = Number(b.id);
    if (!Number.isInteger(id) || id < 1 || id > VIDEOS) bad('Vid\u00e9o inconnue.');
    const toggle = (list, pts) => { const i = list.indexOf(id); if (i < 0) { list.push(id); a.points += pts; } else { list.splice(i, 1); a.points -= pts; } };
    if (b.type === 'like') toggle(a.likes, PTS.like);
    else if (b.type === 'fav') toggle(a.favs, PTS.fav);
    else if (b.type === 'play') a.playing = {id, t: Date.now()};
    else if (b.type === 'seen') {
      const need = DURS[(id - 1) % DURS.length] * 1000 * 0.9;
      if (!a.playing || a.playing.id !== id || Date.now() - a.playing.t < need) bad('Regarde la vid\u00e9o en entier pour gagner des points.');
      a.playing = null;
      if (!a.seen.includes(id)) { a.seen.push(id); a.points += PTS.seen; }
    } else bad('Action inconnue.');
    save(); return view(a);
  },
  'POST profile'(req, b) {
    const a = auth(req), name = String(b.name || '').trim().slice(0, 40);
    if (name.length < 2) bad('Entre ton pr\u00e9nom (2 lettres minimum).');
    a.name = name; save(); return view(a);
  },
  'POST read'(req) { const a = auth(req); a.inbox.forEach(m => m.read = true); save(); return {ok: true}; },
  'POST delete'(req) {
    const a = auth(req); if (a.email === ADMIN_EMAIL) bad('Le compte admin ne peut pas \u00eatre supprim\u00e9.');
    db.accounts = db.accounts.filter(x => x !== a);
    for (const t in db.sessions) if (db.sessions[t] === a.email) delete db.sessions[t];
    save(); return {ok: true};
  },
  'POST mission'(req, b) {
    const a = auth(req), p = String(b.points || '').trim(), g = String(b.age || '').trim();
    if (a.email === ADMIN_EMAIL) bad('Non disponible pour l\'admin.');
    if (!/^\d+$/.test(p) || Number(p) < MISSION_MIN) bad('Il faut au moins ' + MISSION_MIN + ' FCFA.');
    if (!/^\d{1,10}$/.test(g) || Number(g) > 9000) bad('Entre un nombre entre 0 et 9000.');
    if (b.salutation !== 'USD' && b.salutation !== 'FCFA' && b.salutation !== 'XOF'&& b.salutation !== 'XAF'&& b.salutation !== 'CDF'&& b.salutation !== 'EGP'&& b.salutation !== 'GMD'&& b.salutation !== 'GHS'&& b.salutation !== 'GNF'&& b.salutation !== 'KES'&& b.salutation !== 'MGA'&& b.salutation !== 'GMD'&& b.salutation !== 'GHS'&& b.salutation !== 'GNF'&& b.salutation !== 'KES'&& b.salutation !== 'MGA'&& b.salutation !== '>MAD'&& b.salutation !== 'NGN'&& b.salutation !== 'RWF'&& b.salutation !== 'SDG'&& b.salutation !== 'SSP'&& b.salutation !== 'ZMW'&& b.salutation !== 'ZWL'&& b.salutation !== 'EUR'&& b.salutation !== '') bad('Choisis une devise_code.');
    if (db.requests.some(r => r.email === a.email && r.status === 'pending')) bad('Une demande est d\u00e9j\u00e0 en attente.');
    db.requests.push({id: Date.now(), email: a.email, name: a.name, FCFA: Number(p), Numéro de téléphone: Number(g), initial: b.salutation, date: now(), status: 'pending'});
    save(); return view(a);
  },
  'GET admin'(req) {
    adminOnly(req);
    return {
      accounts: db.accounts.map(u => ({name: u.name, email: u.email, points: u.points, seen: u.seen.length, blocked: u.blocked, created: u.created, admin: u.email === ADMIN_EMAIL})),
      requests: db.requests.filter(r => r.status === 'pending').map(r => ({...r, real: (find(r.email) || {points: 0}).points})),
      giftsToday: db.gifts[today()] || 0, giftMax: GIFT_MAX, giftsPerDay: GIFTS_PER_DAY, missionMin: MISSION_MIN
    };
  },
  'POST admin/block'(req, b) {
    adminOnly(req); const u = find(b.email);
    if (!u || u.email === ADMIN_EMAIL) bad('Compte introuvable.');
    u.blocked = !u.blocked; save(); return {blocked: u.blocked};
  },
  'POST admin/reset'(req, b) {
    adminOnly(req); const u = find(b.email);
    if (!u || u.email === ADMIN_EMAIL) bad('Compte introuvable.');
    u.points = 0; save(); return {ok: true};
  },
  'POST admin/message'(req, b) {
    adminOnly(req); const text = String(b.text || '').trim().slice(0, 1000);
    if (!text) bad('\u00c9cris un message d\'abord.');
    const targets = b.to === '*' ? db.accounts.filter(u => u.email !== ADMIN_EMAIL) : [find(b.to)].filter(Boolean);
    targets.forEach(u => inbox(u, text)); save(); return {sent: targets.length};
  },
  'POST admin/gift'(req, b) {
    adminOnly(req); const u = find(b.email), n = Number(b.points), note = String(b.note || '').trim().slice(0, 300);
    if (!u || u.email === ADMIN_EMAIL) bad('Choisis un compte.');
    if (!Number.isInteger(n) || n < 1 || n > GIFT_MAX) bad('Entre un nombre entre 1 et ' + GIFT_MAX + '.');
    if ((db.gifts[today()] || 0) >= GIFTS_PER_DAY) bad('Limite de ' + GIFTS_PER_DAY + ' cadeaux atteinte pour aujourd\'hui.');
    u.points += n; inbox(u, 'Cadeau de l\'administrateur : vous avez re\u00e7u ' + n + ' FCFA.' + (note ? '\n' + note : ''));
    db.gifts[today()] = (db.gifts[today()] || 0) + 1; save(); return {ok: true, name: u.name};
  },
  'POST admin/decide'(req, b) {
    adminOnly(req); const r = db.requests.find(x => x.id === Number(b.id) && x.status === 'pending'), u = r && find(r.email);
    if (!r || !u) bad('Demande introuvable.');
    const ok = 'F\u00e9licitations, merci d\'avoir regard\u00e9 toutes nos vid\u00e9os !', typed = String(b.text || '').trim().slice(0, 1000);
    const text = b.yes ? (typed || ok) : (typed && typed !== ok ? typed : 'Votre demande n\'a pas \u00e9t\u00e9 valid\u00e9e pour le moment.');
    r.status = b.yes ? 'approved' : 'refused'; inbox(u, text); save(); return {ok: true};
  }
};

const MIME = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.mp4': 'video/mp4', '.jpg': 'image/jpeg', '.png': 'image/png', '.ico': 'image/x-icon'};
function serve(req, res, p) {
  if (p === '/') p = '/index.html';
  const f = path.normalize(path.join(PUB, decodeURIComponent(p)));
  if (!f.startsWith(PUB + path.sep)) { res.writeHead(403); return res.end(); }
  fs.stat(f, (e, st) => {
    if (e || !st.isFile()) { res.writeHead(404); return res.end('Introuvable'); }
    const type = MIME[path.extname(f).toLowerCase()] || 'application/octet-stream', range = req.headers.range;
    if (range) {   // lecture des videos par morceaux (necessaire sur telephone)
      const m = /bytes=(\d*)-(\d*)/.exec(range); const s = m[1] ? parseInt(m[1]) : 0; let en = m[2] ? parseInt(m[2]) : st.size - 1;
      en = Math.min(en, st.size - 1);
      if (s > en) { res.writeHead(416, {'Content-Range': 'bytes */' + st.size}); return res.end(); }
      res.writeHead(206, {'Content-Type': type, 'Content-Range': `bytes ${s}-${en}/${st.size}`, 'Accept-Ranges': 'bytes', 'Content-Length': en - s + 1});
      return fs.createReadStream(f, {start: s, end: en}).pipe(res);
    }
    res.writeHead(200, {'Content-Type': type, 'Content-Length': st.size, 'Accept-Ranges': 'bytes', 'X-Content-Type-Options': 'nosniff'});
    fs.createReadStream(f).pipe(res);
  });
}

loadDb().then(() => http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x'), p = u.pathname;
  if (!p.startsWith('/api/')) return serve(req, res, p);
  const fn = routes[req.method + ' ' + p.slice(5)];
  let body = '';
  req.on('data', c => { body += c; if (body.length > 1e5) req.destroy(); });
  req.on('end', () => {
    const reply = (code, obj) => { res.writeHead(code, {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store'}); res.end(JSON.stringify(obj)); };
    if (!fn) return reply(404, {error: 'Introuvable'});
    try { reply(200, fn(req, body ? JSON.parse(body) : {})); }
    catch (e) { e instanceof HttpError ? reply(e.code, {error: e.message}) : (console.error(e), reply(500, {error: 'Erreur du serveur'})); }
  });
}).listen(PORT, '0.0.0.0', () => {
  console.log('\n  Site pr\u00eat. Ouvre sur CE PC :  http://localhost:' + PORT);
  for (const list of Object.values(os.networkInterfaces())) for (const i of list)
    if (i.family === 'IPv4' && !i.internal) console.log('  Sur le m\u00eame Wi-Fi (t\u00e9l\u00e9phones) :  http://' + i.address + ':' + PORT);
  if (!process.env.ADMIN_PASSWORD) console.log('  Admin : ' + ADMIN_EMAIL + '  /  mot de passe : ' + ADMIN_PASSWORD + '  (change-le avec ADMIN_PASSWORD)');
  console.log('\n  Pour arr\u00eater : Ctrl+C\n');
})).catch(e => { console.error(e); process.exit(1); });
