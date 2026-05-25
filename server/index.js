const express = require('express');

const app = express();
app.use(express.json());

// In-memory credential store — intentionally simple for demo purposes
const USERS = {
  admin: 'password123',
  alice: 'letmein',
  bob: 'hunter2',
};

// Rate limiting state keyed by IP address
const attemptLog = new Map();

const RATE_LIMIT_THRESHOLD = 5;   // lock after this many consecutive failures
const LOCKOUT_MS = 30_000;         // 30-second lockout window

function getAttemptState(ip) {
  if (!attemptLog.has(ip)) {
    attemptLog.set(ip, { count: 0, lockedUntil: 0 });
  }
  return attemptLog.get(ip);
}

// ─── Health ───────────────────────────────────────────────────────────────────

app.get('/health', (_req, res) => {
  res.json({ status: 'ok' });
});

// ─── Vulnerable endpoint ──────────────────────────────────────────────────────
// No rate limiting — an attacker can try unlimited passwords without consequence.
// This represents the most common mistake: treating authentication as a
// stateless check with no memory of prior failures.

app.post('/login/vulnerable', (req, res) => {
  const { username, password } = req.body || {};
  if (USERS[username] && USERS[username] === password) {
    return res.json({ success: true, message: 'Login successful' });
  }
  res.status(401).json({ success: false, message: 'Invalid credentials' });
});

// ─── Protected endpoint ───────────────────────────────────────────────────────
// Tracks failed attempts per IP. After RATE_LIMIT_THRESHOLD consecutive
// failures the IP is locked out for LOCKOUT_MS milliseconds. The lockout
// resets on a successful login so legitimate users are not permanently blocked.

app.post('/login/protected', (req, res) => {
  const ip = req.ip || '127.0.0.1';
  const now = Date.now();
  const state = getAttemptState(ip);

  if (state.lockedUntil > now) {
    const retryAfter = Math.ceil((state.lockedUntil - now) / 1000);
    return res.status(429).json({
      success: false,
      locked: true,
      message: `Too many failed attempts. Try again in ${retryAfter} second(s).`,
      retryAfter,
    });
  }

  const { username, password } = req.body || {};
  if (USERS[username] && USERS[username] === password) {
    state.count = 0;
    state.lockedUntil = 0;
    return res.json({ success: true, message: 'Login successful' });
  }

  state.count += 1;
  if (state.count >= RATE_LIMIT_THRESHOLD) {
    state.lockedUntil = now + LOCKOUT_MS;
    return res.status(429).json({
      success: false,
      locked: true,
      message: 'Too many failed attempts. Account locked for 30 seconds.',
      attemptsRemaining: 0,
      retryAfter: 30,
    });
  }

  res.status(401).json({
    success: false,
    message: 'Invalid credentials',
    attemptsRemaining: RATE_LIMIT_THRESHOLD - state.count,
  });
});

// ─── Utility endpoints (for testing / monitoring) ─────────────────────────────

app.get('/lockout-status', (req, res) => {
  const ip = req.ip || '127.0.0.1';
  const state = attemptLog.get(ip) || { count: 0, lockedUntil: 0 };
  const now = Date.now();
  res.json({
    ip,
    attempts: state.count,
    locked: state.lockedUntil > now,
    lockedUntil: state.lockedUntil > now ? new Date(state.lockedUntil).toISOString() : null,
    threshold: RATE_LIMIT_THRESHOLD,
  });
});

// Clears all attempt state — used by tests to get a clean slate between runs
app.post('/reset-lockout', (_req, res) => {
  attemptLog.clear();
  res.json({ success: true, message: 'All lockout state cleared' });
});

// ─── Server lifecycle ─────────────────────────────────────────────────────────

function start(port = 3000) {
  return new Promise((resolve) => {
    const server = app.listen(port, () => resolve(server));
  });
}

module.exports = { start };

if (require.main === module) {
  start().then(() => console.log(`Server running on port 3000`));
}
