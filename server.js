const express = require('express'), Database = require('better-sqlite3'), bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'), cookieParser = require('cookie-parser'), rateLimit = require('express-rate-limit');
const Stripe = require('stripe'), twilio = require('twilio'), Anthropic = require('@anthropic-ai/sdk');
const E = process.env, PROD = E.NODE_ENV === 'production';
if (PROD && !E.JWT_SECRET) throw new Error('Set JWT_SECRET');
const SECRET = E.JWT_SECRET || 'dev-secret-change-me';

const db = new Database(E.DB_PATH || './data.db');
db.exec(`create table if not exists users(id integer primary key, email text unique not null, hash text not null,
  trial_end integer not null, sub_status text default 'none', stripe_customer text, created integer);
create table if not exists data(user_id integer primary key, json text not null);
create table if not exists optout(phone text primary key);`);

const stripe = E.STRIPE_SECRET_KEY ? new Stripe(E.STRIPE_SECRET_KEY) : null;
const tw = E.TWILIO_SID ? twilio(E.TWILIO_SID, E.TWILIO_TOKEN) : null;
const ai = E.ANTHROPIC_API_KEY ? new Anthropic({ apiKey: E.ANTHROPIC_API_KEY }) : null;

const app = express();
app.set('trust proxy', 1);

// Stripe webhook needs the raw body, so it is registered before express.json()
app.post('/api/billing/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  if (!stripe || !E.STRIPE_WEBHOOK_SECRET) return res.sendStatus(503);
  let ev;
  try { ev = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], E.STRIPE_WEBHOOK_SECRET); }
  catch (e) { return res.status(400).send('bad signature'); }
  const o = ev.data.object;
  if (ev.type === 'checkout.session.completed')
    db.prepare('update users set sub_status=?, stripe_customer=? where id=?').run('active', o.customer, Number(o.client_reference_id));
  if (ev.type === 'customer.subscription.updated' || ev.type === 'customer.subscription.deleted')
    db.prepare('update users set sub_status=? where stripe_customer=?').run(['active', 'trialing'].includes(o.status) ? 'active' : 'inactive', o.customer);
  res.json({ received: true });
});

// Twilio inbound texts: record opt-outs (STOP etc.)
app.post('/api/twilio/sms', express.urlencoded({ extended: false }), (req, res) => {
  const b = String(req.body.Body || '').trim().toUpperCase();
  if (['STOP', 'STOPALL', 'UNSUBSCRIBE', 'CANCEL', 'END', 'QUIT'].includes(b))
    db.prepare('insert or ignore into optout values(?)').run(req.body.From);
  res.type('text/xml').send('<Response></Response>');
});

app.use(express.json({ limit: '5mb' }));
app.use(cookieParser());
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, max: 30 }));

const now = () => Date.now();
const active = u => u.sub_status === 'active' || now() < u.trial_end;
const setCookie = (res, id) => res.cookie('t', jwt.sign({ id }, SECRET, { expiresIn: '30d' }),
  { httpOnly: true, sameSite: 'lax', secure: PROD, maxAge: 30 * 864e5 });
const need = (req, res, next) => {
  try {
    const { id } = jwt.verify(req.cookies.t, SECRET);
    req.u = db.prepare('select * from users where id=?').get(id);
    if (!req.u) throw 0;
    next();
  } catch (e) { res.status(401).json({ error: 'Sign in required' }); }
};
const member = (req, res, next) => active(req.u) ? next() : res.status(402).json({ error: 'Subscription required' });

// ---------- auth ----------
app.post('/api/auth/signup', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) return res.status(400).json({ error: 'Valid email and 8+ character password required' });
  if (db.prepare('select 1 from users where email=?').get(email)) return res.status(409).json({ error: 'Account exists. Sign in instead. One free trial per account.' });
  const r = db.prepare('insert into users(email,hash,trial_end,created) values(?,?,?,?)').run(email, bcrypt.hashSync(pw, 12), now() + 7 * 864e5, now());
  setCookie(res, r.lastInsertRowid);
  res.json({ ok: true });
});
app.post('/api/auth/login', (req, res) => {
  const u = db.prepare('select * from users where email=?').get(String(req.body.email || '').trim().toLowerCase());
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.hash)) return res.status(401).json({ error: 'Wrong email or password' });
  setCookie(res, u.id);
  res.json({ ok: true });
});
app.post('/api/auth/logout', (req, res) => { res.clearCookie('t'); res.json({ ok: true }); });
app.get('/api/me', need, (req, res) => {
  const u = req.u;
  res.json({ email: u.email, paid: u.sub_status === 'active', active: active(u), daysLeft: Math.max(0, Math.ceil((u.trial_end - now()) / 864e5)) });
});

// ---------- user data (leads, buyers, lenders, campaigns) ----------
app.get('/api/data', need, (req, res) => {
  const r = db.prepare('select json from data where user_id=?').get(req.u.id);
  res.json(r ? JSON.parse(r.json) : {});
});
app.put('/api/data', need, member, (req, res) => {
  db.prepare('insert into data(user_id,json) values(?,?) on conflict(user_id) do update set json=excluded.json').run(req.u.id, JSON.stringify(req.body));
  res.json({ ok: true });
});

// ---------- JD (Claude) ----------
const JD_SYS = 'You are JD, the AI assistant inside HeirLine, a wholesale real estate platform. Help wholesalers with probate and tax delinquent leads, outreach scripts, offers (MAO), assignment contracts, buyers, hard money and next steps. Be concise and practical. You are not a lawyer: for legal questions tell the user to confirm with a local real estate attorney. Wholesaling rules vary by state.';
app.post('/api/jd', need, member, rateLimit({ windowMs: 60000, max: 20 }), async (req, res) => {
  if (!ai) return res.status(503).json({ error: 'JD is not configured' });
  const h = (Array.isArray(req.body.history) ? req.body.history : []).slice(-10)
    .filter(m => ['user', 'assistant'].includes(m.role) && typeof m.content === 'string');
  try {
    const r = await ai.messages.create({
      model: E.JD_MODEL || 'claude-sonnet-5-5', max_tokens: 700, system: JD_SYS,
      messages: [...h, { role: 'user', content: String(req.body.message || '').slice(0, 2000) }]
    });
    res.json({ reply: r.content.map(b => b.text || '').join('') });
  } catch (e) { res.status(502).json({ error: 'JD is unavailable right now' }); }
});

// ---------- billing ----------
app.post('/api/billing/checkout', need, async (req, res) => {
  if (!stripe || !E.STRIPE_PRICE_ID) return res.status(503).json({ error: 'Billing is not configured' });
  try {
    const s = await stripe.checkout.sessions.create({
      mode: 'subscription', line_items: [{ price: E.STRIPE_PRICE_ID, quantity: 1 }],
      customer_email: req.u.email, client_reference_id: String(req.u.id),
      success_url: E.BASE_URL + '/?paid=1', cancel_url: E.BASE_URL + '/'
    });
    res.json({ url: s.url });
  } catch (e) { res.status(502).json({ error: 'Could not start checkout' }); }
});
app.post('/api/billing/portal', need, async (req, res) => {
  if (!stripe || !req.u.stripe_customer) return res.status(400).json({ error: 'No subscription found' });
  const s = await stripe.billingPortal.sessions.create({ customer: req.u.stripe_customer, return_url: E.BASE_URL + '/' });
  res.json({ url: s.url });
});

// ---------- text + call campaigns ----------
const e164 = p => { const d = String(p || '').replace(/\D/g, ''); return d.length === 10 ? '+1' + d : d.length === 11 && d[0] === '1' ? '+' + d : null; };
const xml = s => String(s).replace(/[<>&"']/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' }[c]));
const hourET = () => +new Intl.DateTimeFormat('en-US', { hour: 'numeric', hour12: false, timeZone: 'America/New_York' }).format(new Date()) % 24;
app.post('/api/campaign', need, member, async (req, res) => {
  if (!tw || !E.TWILIO_FROM) return res.status(503).json({ error: 'Texting and calling are not configured' });
  const h = hourET();
  if (h < 11 || h >= 20) return res.status(400).json({ error: 'Outreach is allowed 11am-8pm Eastern only (keeps every contiguous US recipient inside 8am-9pm local time).' });
  const { channel, message } = req.body, leads = (req.body.leads || []).slice(0, 200);
  let sent = 0, skipped = 0;
  for (const l of leads) {
    const to = e164(l.p);
    if (!to || db.prepare('select 1 from optout where phone=?').get(to)) { skipped++; continue; }
    const body = String(message || '').replace(/\{name\}/g, l.n || 'there').replace(/\{address\}/g, l.a || 'your property');
    try {
      if (channel === 'AI call') await tw.calls.create({ to, from: E.TWILIO_FROM, twiml: '<Response><Say>' + xml(body) + '</Say></Response>' });
      else await tw.messages.create({ to, from: E.TWILIO_FROM, body: /stop/i.test(body) ? body : body + ' Reply STOP to opt out.' });
      sent++;
    } catch (e) { skipped++; }
  }
  res.json({ sent, skipped });
});

app.get('/healthz', (req, res) => res.send('ok'));
app.use(express.static('public'));
app.listen(E.PORT || 3000, () => console.log('HeirLine running'));
