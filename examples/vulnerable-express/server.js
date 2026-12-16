const express = require('express');
const jwt = require('jsonwebtoken');

const API_SECRET = 'sk_live_super_secret_do_not_commit';

const app = express();
app.use(express.json());

// Intentionally vulnerable demo for BackendSentinel

app.get('/health', (req, res) => res.json({ ok: true }));

app.get('/api/users/:id', async (req, res) => {
  const user = await db.findById(req.params.id);
  res.json(user);
});

app.post('/api/admin/export', (req, res) => {
  const rows = db.query(`SELECT * FROM customers WHERE plan = '${req.body.plan}'`);
  res.json(rows);
});

app.post('/webhooks/stripe', (req, res) => {
  // Missing signature verification
  handleStripeEvent(req.body);
  res.sendStatus(200);
});

app.post('/login', (req, res) => {
  const token = jwt.sign({ sub: req.body.email }, API_SECRET, { algorithm: 'none' });
  res.json({ token });
});

function authMiddleware(req, res, next) {
  const token = req.headers.authorization;
  jwt.verify(token, API_SECRET);
  next();
}

app.listen(3000);