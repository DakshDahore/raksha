import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { rankHospitalsForCondition } from '../src/index.js';

const TEST_ENV = {
  OTP_SECRET: 'test-otp-secret-1234567890abcdef',
  SESSION_SECRET: 'test-session-secret-1234567890abcdef',
  ADMIN_EMAIL: 'dahoredaksh@gmail.com',
  ADMIN_PASSWORD: 'super-secure-test-password',
  DEV_MODE: 'true',
  ALLOWED_ORIGIN: '*',
  APP_BASE_URL: 'https://rakshaapp.netlify.app',
};

function makeReq(path, method = 'GET', body = null, headers = {}) {
  const init = { method, headers: { 'Content-Type': 'application/json', ...headers } };
  if (body) init.body = JSON.stringify(body);
  return new Request(`https://medilink-api.workers.dev${path}`, init);
}

test('GET /api/health returns ok', async () => {
  const res = await worker.fetch(makeReq('/api/health'), TEST_ENV);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.service, 'medilink-api');
});

test('Email OTP send + verify flow issues session token and rejects wrong OTP', async () => {
  const sendRes = await worker.fetch(
    makeReq('/api/auth/otp/send', 'POST', { email: 'citizen@example.com', role: 'Citizen' }),
    TEST_ENV
  );
  assert.equal(sendRes.status, 200);
  const sendData = await sendRes.json();
  assert.equal(sendData.ok, true);
  assert.match(sendData.devOtp, /^\d{6}$/);
  assert.ok(sendData.challengeToken);

  // Wrong OTP rejected
  const badRes = await worker.fetch(
    makeReq('/api/auth/otp/verify', 'POST', {
      email: 'citizen@example.com',
      otp: '000000',
      challengeToken: sendData.challengeToken,
    }),
    TEST_ENV
  );
  assert.equal(badRes.status, 401);

  // Correct OTP accepted
  const okRes = await worker.fetch(
    makeReq('/api/auth/otp/verify', 'POST', {
      email: 'citizen@example.com',
      otp: sendData.devOtp,
      challengeToken: sendData.challengeToken,
    }),
    TEST_ENV
  );
  assert.equal(okRes.status, 200);
  const okData = await okRes.json();
  assert.equal(okData.ok, true);
  assert.equal(okData.user.email, 'citizen@example.com');
  assert.ok(okData.token);

  // Session endpoint validates bearer token
  const sessRes = await worker.fetch(
    makeReq('/api/auth/session', 'GET', null, { Authorization: `Bearer ${okData.token}` }),
    TEST_ENV
  );
  const sessData = await sessRes.json();
  assert.equal(sessData.authenticated, true);
  assert.equal(sessData.user.role, 'Citizen');
});

test('Admin login validates against Worker secret and rejects bad password', async () => {
  const failRes = await worker.fetch(
    makeReq('/api/auth/admin/login', 'POST', { email: 'dahoredaksh@gmail.com', password: 'wrong' }),
    TEST_ENV
  );
  assert.equal(failRes.status, 401);

  const okRes = await worker.fetch(
    makeReq('/api/auth/admin/login', 'POST', {
      email: 'dahoredaksh@gmail.com',
      password: 'super-secure-test-password',
    }),
    TEST_ENV
  );
  assert.equal(okRes.status, 200);
  const data = await okRes.json();
  assert.equal(data.user.role, 'Admin');
});

test('Smart triage ranks suitable hospitals ahead of closer unsuitable hospitals', () => {
  const hospitals = [
    { id: 'h1', name: 'Nearest No-Vent', lat: 19.076, lng: 72.878, status: 'approved', beds: { ICU: 0, Ventilator: 0, Cardiac: 2, OT: 1 } },
    { id: 'h2', name: 'Mid Vent Ready', lat: 19.085, lng: 72.885, status: 'approved', beds: { ICU: 2, Ventilator: 3, Cardiac: 1, OT: 1 } },
    { id: 'h3', name: 'Far Vent Ready', lat: 19.120, lng: 72.900, status: 'approved', beds: { ICU: 4, Ventilator: 2, Cardiac: 0, OT: 2 } },
  ];
  const res = rankHospitalsForCondition({
    lat: 19.076,
    lng: 72.877,
    condition: 'respiratory',
    trafficFactor: 1.2,
    hospitals,
  });
  assert.equal(res.ranked[0].id, 'h2');
  assert.equal(res.ranked[0].suitable, true);
  assert.equal(res.ranked[2].id, 'h1');
  assert.equal(res.ranked[2].suitable, false);
  assert.deepEqual(res.fallbackChain, ['h2', 'h3']);
});

test('POST /api/triage/rank returns ranked list and fallbackChain', async () => {
  const res = await worker.fetch(
    makeReq('/api/triage/rank', 'POST', {
      lat: 19.076,
      lng: 72.877,
      condition: 'cardiac',
      hospitals: [
        { id: 'a', name: 'Cardiac Center', lat: 19.08, lng: 72.88, status: 'approved', beds: { Cardiac: 3, ICU: 2 } },
      ],
    }),
    TEST_ENV
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.ranked[0].id, 'a');
  assert.deepEqual(data.fallbackChain, ['a']);
});

test('Role privilege escalation via OTP send is rejected', async () => {
  const res = await worker.fetch(
    makeReq('/api/auth/otp/send', 'POST', { email: 'attacker@example.com', role: 'Admin' }),
    TEST_ENV
  );
  assert.equal(res.status, 400);
});

test('Open redirect in Google OAuth URL is rejected', async () => {
  const envWithGoogle = { ...TEST_ENV, GOOGLE_CLIENT_ID: 'test-client-id' };
  const res = await worker.fetch(
    makeReq('/api/auth/google/url?role=Citizen&redirect=https://evil.example.com'),
    envWithGoogle
  );
  assert.equal(res.status, 400);
});

