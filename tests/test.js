const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const { exec } = require('node:child_process');
const { start } = require('../server/index.js');

let server;
let port;
let baseUrl;

before(async () => {
  port = 3000 + Math.floor(Math.random() * 1000);
  server = await start(port);
  baseUrl = `http://localhost:${port}`;
});

after(() => {
  server.close();
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function resetLockout() {
  await fetch(`${baseUrl}/reset-lockout`, { method: 'POST' });
}

// Using exec (async) instead of execSync so the test process's event loop
// keeps running while the tool is active. The Express server lives in this
// same process, so it must keep processing requests during the tool's scan.
function runTool(customTarget) {
  const target = customTarget || baseUrl;
  return new Promise((resolve, reject) => {
    exec(
      `node ../tool/index.js --target ${target}`,
      { encoding: 'utf-8', timeout: 30000 },
      (error, stdout) => {
        if (error && !stdout) reject(error);
        else resolve(stdout);
      }
    );
  });
}

// ─── Group 1: Server health ────────────────────────────────────────────────────

describe('Server health', () => {
  it('GET /health returns 200 and status ok', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.status, 'ok');
  });

  it('POST /login/vulnerable rejects wrong credentials with 401', async () => {
    const res = await fetch(`${baseUrl}/login/vulnerable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'nobody', password: 'nope' }),
    });
    assert.strictEqual(res.status, 401);
    const body = await res.json();
    assert.strictEqual(body.success, false);
  });

  it('POST /login/vulnerable accepts correct credentials', async () => {
    const res = await fetch(`${baseUrl}/login/vulnerable`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'password123' }),
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.success, true);
  });

  it('POST /login/protected exists and rejects wrong credentials with 401', async () => {
    await resetLockout();
    const res = await fetch(`${baseUrl}/login/protected`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'nobody', password: 'nope' }),
    });
    assert.strictEqual(res.status, 401);
    const body = await res.json();
    assert.ok('attemptsRemaining' in body, 'Protected endpoint should report attemptsRemaining');
  });
});

// ─── Group 2: Vulnerability detection (true positives) ────────────────────────

describe('Vulnerability detection (true positives)', () => {
  beforeEach(resetLockout);

  it('vulnerable endpoint allows 10+ consecutive failed attempts without 429', async () => {
    const statuses = [];
    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${baseUrl}/login/vulnerable`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: `wrong${i}` }),
      });
      statuses.push(res.status);
    }
    const got429 = statuses.includes(429);
    assert.strictEqual(got429, false, `Should never return 429 on vulnerable endpoint, got: ${statuses.join(',')}`);
  });

  it('tool flags /login/vulnerable as Missing Rate Limiting', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    const finding = result.findings.find((f) => f.endpoint === '/login/vulnerable');
    assert.ok(finding, 'Tool should find a vulnerability on /login/vulnerable');
    assert.strictEqual(finding.vulnerability, 'Missing Rate Limiting');
  });

  it('tool reports HIGH severity for the vulnerable endpoint', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    const finding = result.findings.find((f) => f.endpoint === '/login/vulnerable');
    assert.ok(finding, 'Vulnerable finding must exist');
    assert.strictEqual(finding.severity, 'HIGH');
  });

  it('tool includes evidence text describing the failed attempts', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    const finding = result.findings.find((f) => f.endpoint === '/login/vulnerable');
    assert.ok(finding && finding.evidence.length > 0, 'Finding must include evidence');
  });
});

// ─── Group 3: Safe endpoint validation (no false positives) ───────────────────

describe('Safe endpoint validation (no false positives)', () => {
  beforeEach(resetLockout);

  it('protected endpoint returns 429 after hitting the failure threshold', async () => {
    let got429 = false;
    let lockoutAttempt = null;

    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${baseUrl}/login/protected`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: `wrong${i}` }),
      });
      if (res.status === 429) {
        got429 = true;
        lockoutAttempt = i + 1;
        break;
      }
    }

    assert.ok(got429, 'Protected endpoint must return 429 after threshold failures');
    assert.ok(lockoutAttempt <= 6, `Lockout should occur within 6 attempts, got attempt ${lockoutAttempt}`);
  });

  it('attemptsRemaining decrements correctly on each failed attempt', async () => {
    const remainders = [];
    for (let i = 0; i < 4; i++) {
      const res = await fetch(`${baseUrl}/login/protected`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: `wrong${i}` }),
      });
      const body = await res.json();
      if (res.status === 401) remainders.push(body.attemptsRemaining);
    }
    for (let i = 1; i < remainders.length; i++) {
      assert.ok(
        remainders[i] < remainders[i - 1],
        `attemptsRemaining should decrease: ${remainders.join(' -> ')}`
      );
    }
  });

  it('tool does NOT flag /login/protected as vulnerable', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    const protectedFinding = result.findings.find((f) => f.endpoint === '/login/protected');
    assert.strictEqual(
      protectedFinding,
      undefined,
      'Tool must not flag the rate-limited endpoint as vulnerable'
    );
  });

  it('tool recognises /login/protected as a secure path', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    assert.ok(Array.isArray(result.securePaths), 'Result must include securePaths array');
    const secureEntry = result.securePaths.find((s) => s.endpoint === '/login/protected');
    assert.ok(secureEntry, 'Tool should identify /login/protected as secure');
  });
});

// ─── Group 4: Tool output format ──────────────────────────────────────────────

describe('Tool output format', () => {
  beforeEach(resetLockout);

  it('stdout is valid parseable JSON', async () => {
    const output = await runTool();
    let parsed;
    assert.doesNotThrow(() => {
      parsed = JSON.parse(output);
    }, 'Tool stdout must be valid JSON');
    assert.ok(parsed !== null && typeof parsed === 'object');
  });

  it('JSON contains required top-level fields: target, findings, summary', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    assert.ok('target' in result, 'Must have target field');
    assert.ok('findings' in result, 'Must have findings field');
    assert.ok('summary' in result, 'Must have summary field');
    assert.ok(Array.isArray(result.findings), 'findings must be an array');
  });

  it('each finding contains endpoint, vulnerability type, evidence, and severity', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    assert.ok(result.findings.length > 0, 'Should have at least one finding for the vulnerable endpoint');
    for (const finding of result.findings) {
      assert.ok('endpoint' in finding, 'Finding must have endpoint');
      assert.ok('vulnerability' in finding, 'Finding must have vulnerability type');
      assert.ok('evidence' in finding, 'Finding must have evidence');
      assert.ok('severity' in finding, 'Finding must have severity');
    }
  });

  it('target field in output matches the --target argument', async () => {
    const output = await runTool();
    const result = JSON.parse(output);
    assert.strictEqual(result.target, baseUrl);
  });
});

// ─── Group 5: Edge cases ──────────────────────────────────────────────────────

describe('Edge cases', () => {
  it('tool exits cleanly and outputs valid JSON when server is unreachable', async () => {
    const output = await runTool('http://localhost:19877');
    assert.ok(output && output.length > 0, 'Should produce output');
    let parsed;
    assert.doesNotThrow(() => {
      parsed = JSON.parse(output);
    }, 'Output must be valid JSON even for unreachable server');
    assert.ok(Array.isArray(parsed.findings), 'findings must be an array');
  });

  it('tool exits cleanly when target port is refused (port 1)', async () => {
    const output = await runTool('http://localhost:1');
    assert.ok(output && output.length > 0, 'Should produce output');
    let parsed;
    assert.doesNotThrow(() => {
      parsed = JSON.parse(output);
    }, 'Output must be valid JSON even for refused port');
    assert.ok(Array.isArray(parsed.findings), 'findings must be an array');
  });

  it('GET /lockout-status returns correct structure', async () => {
    await resetLockout();
    const res = await fetch(`${baseUrl}/lockout-status`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.ok('locked' in body, 'Must have locked field');
    assert.ok('attempts' in body, 'Must have attempts field');
    assert.strictEqual(body.locked, false, 'Should not be locked after reset');
    assert.strictEqual(body.attempts, 0, 'Attempt count should be 0 after reset');
  });

  it('POST /reset-lockout clears lockout state so requests resume returning 401', async () => {
    // Trigger lockout first
    for (let i = 0; i < 6; i++) {
      await fetch(`${baseUrl}/login/protected`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: `x${i}` }),
      });
    }

    // Verify lockout is active
    const locked = await fetch(`${baseUrl}/login/protected`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'anything' }),
    });
    assert.strictEqual(locked.status, 429, 'Should be locked before reset');

    // Reset and verify requests resume normally
    await resetLockout();
    const afterReset = await fetch(`${baseUrl}/login/protected`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    });
    assert.strictEqual(afterReset.status, 401, 'Should return 401 (not 429) after reset');
  });
});
