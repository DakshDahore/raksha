/**
 * MediLink — Emergency Response Network API (Cloudflare Worker)
 * Zero secrets in client code. Handles Email OTP, Google OAuth, Admin Auth,
 * TomTom Traffic Proxy, Smart Condition-Based Triage, and Notifications.
 */

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ALLOWED_SELF_ROLES = new Set(['Citizen', 'Driver', 'Police']);
const OTP_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_SEC = 7 * 24 * 60 * 60;

/* ---------------- CRYPTO, ESCAPE & TOKEN HELPERS ---------------- */
function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function b64urlEncode(bytes) {
  const u8 = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : new Uint8Array(bytes);
  let bin = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < u8.length; i += chunkSize) {
    bin += String.fromCharCode(...u8.subarray(i, i + chunkSize));
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacSign(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return b64urlEncode(sig);
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function generateNumericOtp(digits = 6) {
  const arr = new Uint32Array(digits);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => (n % 10).toString()).join('');
}

async function createSignedToken(payload, secret) {
  const body = b64urlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = await hmacSign(secret, body);
  return `${body}.${sig}`;
}

async function verifySignedToken(token, secret) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = await hmacSign(secret, body);
  if (!constantTimeEqual(sig, expected)) return null;
  try {
    const json = new TextDecoder().decode(b64urlDecode(body));
    const data = JSON.parse(json);
    if (data.exp && Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

/* ---------------- HTTP, CORS & REDIRECT ALLOWLIST ---------------- */
function getAllowedOrigins(env) {
  const list = [];
  if (env.APP_BASE_URL) {
    try { list.push(new URL(env.APP_BASE_URL).origin); } catch {}
  }
  if (env.ALLOWED_ORIGIN && env.ALLOWED_ORIGIN !== '*') {
    for (const part of env.ALLOWED_ORIGIN.split(',')) {
      const trimmed = part.trim();
      if (trimmed) list.push(trimmed);
    }
  }
  return list;
}

function isAllowedRedirectUrl(candidate, requestOrigin, env) {
  if (!candidate || typeof candidate !== 'string') return false;
  try {
    const parsed = new URL(candidate, requestOrigin);
    if (parsed.origin === requestOrigin) return true;
    if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') return true;
    return getAllowedOrigins(env).includes(parsed.origin);
  } catch {
    return false;
  }
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowedList = getAllowedOrigins(env);
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Vary': 'Origin',
  };

  if (origin && allowedList.includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Credentials'] = 'true';
  } else if (env.ALLOWED_ORIGIN === '*' && !origin) {
    headers['Access-Control-Allow-Origin'] = '*';
  } else if (env.ALLOWED_ORIGIN === '*' && origin) {
    // Allow cross-origin bearer-token calls in dev without reflecting credentials
    headers['Access-Control-Allow-Origin'] = '*';
  }
  return headers;
}

function jsonResponse(data, status = 200, request = null, env = {}, extraHeaders = {}) {
  const cors = request ? corsHeaders(request, env) : {};
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...cors,
      ...extraHeaders,
    },
  });
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try { cookies[k] = decodeURIComponent(v); } catch { cookies[k] = v; }
    }
  }
  return cookies;
}

function buildSessionCookie(token, maxAgeSec = SESSION_TTL_SEC) {
  return `medilink_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

/* ---------------- EMAIL DELIVERY (Resend -> EmailJS fallback) ---------------- */
async function sendEmail(env, { to, subject, html, text, templateParams = {} }) {
  if (env.RESEND_API_KEY) {
    try {
      const from = env.RESEND_FROM || 'MediLink Emergency <onboarding@resend.dev>';
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ from, to: [to], subject, html, text }),
      });
      if (res.ok) return { ok: true, provider: 'resend' };
      console.error('Resend error:', res.status, await res.text().catch(() => ''));
    } catch (err) {
      console.error('Resend network error:', err);
    }
  }

  if (env.EMAILJS_SERVICE_ID && env.EMAILJS_TEMPLATE_ID && env.EMAILJS_PUBLIC_KEY) {
    try {
      const payload = {
        service_id: env.EMAILJS_SERVICE_ID,
        template_id: env.EMAILJS_TEMPLATE_ID,
        user_id: env.EMAILJS_PUBLIC_KEY,
        template_params: {
          to_email: to,
          email: to,
          title: subject,
          message: text,
          time: new Date().toISOString(),
          ...templateParams,
        },
      };
      if (env.EMAILJS_PRIVATE_KEY) payload.accessToken = env.EMAILJS_PRIVATE_KEY;

      const res = await fetch('https://api.emailjs.com/api/v1.0/email/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.ok) return { ok: true, provider: 'emailjs' };
      console.error('EmailJS error:', res.status, await res.text().catch(() => ''));
    } catch (err) {
      console.error('EmailJS network error:', err);
    }
  }

  return { ok: false, error: 'No email provider configured or delivery failed.' };
}

/* ---------------- SMART TRIAGE & RANKING ---------------- */
export function haversineKm(lat1, lng1, lat2, lng2) {
  const R = 6371;
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLng = ((lng2 - lng1) * Math.PI) / 180;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos((lat1 * Math.PI) / 180) *
      Math.cos((lat2 * Math.PI) / 180) *
      Math.sin(dLng / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export const TRIAGE_RULES = {
  respiratory: { primary: 'Ventilator', secondary: 'ICU', label: 'Ventilator / Respiratory' },
  cardiac: { primary: 'Cardiac', secondary: 'ICU', label: 'Cardiac Emergency' },
  trauma: { primary: 'OT', secondary: 'ICU', label: 'Trauma / Heavy Bleeding' },
  critical_icu: { primary: 'ICU', secondary: 'Ventilator', label: 'Critical ICU' },
  general: { primary: null, secondary: null, label: 'General Emergency' },
};

export function rankHospitalsForCondition({ lat, lng, condition = 'general', trafficFactor = 1.0, hospitals = [] }) {
  const rule = TRIAGE_RULES[condition] || TRIAGE_RULES.general;
  const safeTraffic = Math.max(0.7, Math.min(3.5, Number(trafficFactor) || 1.0));

  const scored = hospitals
    .filter((h) => h && h.status === 'approved')
    .slice(0, 200)
    .map((h) => {
      const beds = h.beds || {};
      const distKm = haversineKm(lat, lng, Number(h.lat) || 0, Number(h.lng) || 0);
      const estMins = Math.max(2, Math.round((distKm / 28) * 60 * safeTraffic));
      const totalBeds = Object.values(beds).reduce((acc, v) => acc + (Number(v) || 0), 0);

      let suitable = totalBeds > 0;
      let isBackupOnly = false;
      let reason = 'Beds available';
      let penalty = 0;

      if (rule.primary) {
        const pCount = Number(beds[rule.primary]) || 0;
        const sCount = rule.secondary ? Number(beds[rule.secondary]) || 0 : 0;
        if (pCount > 0) {
          suitable = true;
          reason = `${rule.primary} ready (${pCount})`;
        } else if (sCount > 0) {
          suitable = true;
          isBackupOnly = true;
          penalty = 45;
          reason = `${rule.primary} full — ${rule.secondary} backup (${sCount})`;
        } else {
          suitable = false;
          penalty = 1000;
          reason = `No ${rule.primary} or ${rule.secondary} available`;
        }
      } else if (totalBeds === 0) {
        suitable = false;
        penalty = 1000;
        reason = 'All beds currently full';
      }

      const matchScore = Math.max(0, Math.round(100 - distKm * 2.5 - estMins * 0.6 - penalty));
      return {
        ...h,
        distanceKm: Number(distKm.toFixed(1)),
        estimatedMins: estMins,
        suitable,
        isBackupOnly,
        reason,
        matchScore,
      };
    })
    .sort((a, b) => {
      if (a.suitable !== b.suitable) return a.suitable ? -1 : 1;
      if (a.isBackupOnly !== b.isBackupOnly) return a.isBackupOnly ? 1 : -1;
      if (b.matchScore !== a.matchScore) return b.matchScore - a.matchScore;
      return a.distanceKm - b.distanceKm;
    });

  const fallbackChain = scored.filter((h) => h.suitable).slice(0, 3).map((h) => h.id);
  return { condition: rule.label, ranked: scored, fallbackChain };
}

/* ---------------- ROUTE HANDLERS ---------------- */
async function handleOtpSend(request, env) {
  const body = await request.json().catch(() => ({}));
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const rawRole = typeof body.role === 'string' ? body.role.trim() : 'Citizen';
  const role = ALLOWED_SELF_ROLES.has(rawRole) ? rawRole : null;

  if (!EMAIL_RE.test(email)) {
    return jsonResponse({ error: 'Enter a valid email address.' }, 400, request, env);
  }
  if (!role) {
    return jsonResponse({ error: 'Invalid role selection.' }, 400, request, env);
  }

  const secret = env.OTP_SECRET || env.SESSION_SECRET;
  if (!secret) {
    return jsonResponse({ error: 'Server OTP secret is not configured.' }, 500, request, env);
  }

  const otp = generateNumericOtp(6);
  const exp = Date.now() + OTP_TTL_MS;
  const nonce = b64urlEncode(crypto.getRandomValues(new Uint8Array(12)));
  const challengeToken = await createSignedToken({ email, role, otp, exp, nonce }, secret);

  const safeRole = escapeHtml(role);
  const delivery = await sendEmail(env, {
    to: email,
    subject: `MediLink Verification Code: ${otp}`,
    text: `Your MediLink verification code is ${otp}. It expires in 10 minutes. Role: ${role}.`,
    html: `<div style="font-family:sans-serif;padding:20px;background:#0e1114;color:#eef0f2;border-radius:12px;">
      <h2 style="color:#2bb67f;margin:0 0 10px;">MediLink — Emergency Response Network</h2>
      <p>Your one-time verification code for <b>${safeRole}</b> access is:</p>
      <div style="font-size:32px;font-weight:700;letter-spacing:6px;margin:16px 0;color:#ffffff;">${otp}</div>
      <p style="color:#8b929c;font-size:12px;">Valid for 10 minutes. If you did not request this, ignore this email.</p>
    </div>`,
    templateParams: { name: role, otp, passcode: otp },
  });

  if (!delivery.ok && env.DEV_MODE !== 'true') {
    return jsonResponse({ error: delivery.error }, 502, request, env);
  }

  const resp = { ok: true, challengeToken, expiresInSec: 600, provider: delivery.provider || 'dev' };
  if (env.DEV_MODE === 'true') resp.devOtp = otp;
  return jsonResponse(resp, 200, request, env);
}

async function handleOtpVerify(request, env) {
  const body = await request.json().catch(() => ({}));
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const otp = typeof body.otp === 'string' ? body.otp.trim() : '';
  const challengeToken = typeof body.challengeToken === 'string' ? body.challengeToken : '';

  const secret = env.OTP_SECRET || env.SESSION_SECRET;
  if (!secret) return jsonResponse({ error: 'Server secret missing.' }, 500, request, env);

  const data = await verifySignedToken(challengeToken, secret);
  if (!data || data.email !== email || !constantTimeEqual(String(data.otp), otp)) {
    return jsonResponse({ error: 'Invalid or expired verification code.' }, 401, request, env);
  }
  if (!ALLOWED_SELF_ROLES.has(data.role)) {
    return jsonResponse({ error: 'Unauthorized role.' }, 403, request, env);
  }

  if (env.MediLink_KV && data.nonce) {
    const used = await env.MediLink_KV.get(`otp_used:${data.nonce}`);
    if (used) return jsonResponse({ error: 'This code was already used.' }, 401, request, env);
    await env.MediLink_KV.put(`otp_used:${data.nonce}`, '1', { expirationTtl: 600 });
  }

  const sessionSecret = env.SESSION_SECRET || secret;
  const sessionToken = await createSignedToken(
    { email, role: data.role, provider: 'email_otp', exp: Date.now() + SESSION_TTL_SEC * 1000 },
    sessionSecret
  );

  return jsonResponse(
    { ok: true, token: sessionToken, user: { email, role: data.role, provider: 'email_otp' } },
    200,
    request,
    env,
    { 'Set-Cookie': buildSessionCookie(sessionToken) }
  );
}

async function handleGoogleUrl(request, env) {
  if (!env.GOOGLE_CLIENT_ID) {
    return jsonResponse({ error: 'Google Sign-In is not configured on this server.' }, 501, request, env);
  }
  const stateSecret = env.SESSION_SECRET || env.OTP_SECRET;
  if (!stateSecret) {
    return jsonResponse({ error: 'Server session secret is not configured.' }, 500, request, env);
  }

  const url = new URL(request.url);
  const rawRole = (url.searchParams.get('role') || 'Citizen').trim();
  const role = ALLOWED_SELF_ROLES.has(rawRole) ? rawRole : 'Citizen';
  const requestedRedirect = url.searchParams.get('redirect') || env.APP_BASE_URL || url.origin;

  if (!isAllowedRedirectUrl(requestedRedirect, url.origin, env)) {
    return jsonResponse({ error: 'Invalid redirect origin.' }, 400, request, env);
  }
  const redirectBack = new URL(requestedRedirect, url.origin).toString();
  const callbackUrl = `${url.origin}/api/auth/google/callback`;
  const state = await createSignedToken({ role, redirectBack, exp: Date.now() + 600_000 }, stateSecret);

  const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  authUrl.searchParams.set('client_id', env.GOOGLE_CLIENT_ID);
  authUrl.searchParams.set('redirect_uri', callbackUrl);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', 'openid email profile');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('prompt', 'select_account');

  return jsonResponse({ ok: true, url: authUrl.toString() }, 200, request, env);
}

async function handleGoogleCallback(request, env) {
  const url = new URL(request.url);
  const stateSecret = env.SESSION_SECRET || env.OTP_SECRET;
  const fallbackBase = env.APP_BASE_URL || url.origin;
  if (!stateSecret) {
    return Response.redirect(`${new URL(fallbackBase, url.origin).toString()}#auth_error=server_misconfigured`, 302);
  }

  const code = url.searchParams.get('code');
  const stateToken = url.searchParams.get('state');
  const stateData = await verifySignedToken(stateToken, stateSecret);
  const candidateTarget = (stateData && stateData.redirectBack) || fallbackBase;
  const redirectTarget = isAllowedRedirectUrl(candidateTarget, url.origin, env)
    ? new URL(candidateTarget, url.origin).toString()
    : new URL(fallbackBase, url.origin).toString();

  if (!code || !stateData || !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return Response.redirect(`${redirectTarget}#auth_error=google_auth_failed`, 302);
  }

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: `${url.origin}/api/auth/google/callback`,
      grant_type: 'authorization_code',
    }),
  });
  const tokenJson = await tokenRes.json().catch(() => ({}));
  if (!tokenRes.ok || !tokenJson.access_token) {
    return Response.redirect(`${redirectTarget}#auth_error=token_exchange_failed`, 302);
  }

  const userRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
    headers: { Authorization: `Bearer ${tokenJson.access_token}` },
  });
  const profile = await userRes.json().catch(() => ({}));
  if (!profile.email) {
    return Response.redirect(`${redirectTarget}#auth_error=no_email`, 302);
  }

  const safeRole = ALLOWED_SELF_ROLES.has(stateData.role) ? stateData.role : 'Citizen';
  const sessionToken = await createSignedToken(
    {
      email: profile.email.toLowerCase(),
      name: profile.name || '',
      picture: profile.picture || '',
      role: safeRole,
      provider: 'google',
      exp: Date.now() + SESSION_TTL_SEC * 1000,
    },
    stateSecret
  );

  const dest = new URL(redirectTarget);
  dest.hash = `auth_token=${encodeURIComponent(sessionToken)}`;
  return new Response(null, {
    status: 302,
    headers: {
      Location: dest.toString(),
      'Set-Cookie': buildSessionCookie(sessionToken),
    },
  });
}

async function handleSession(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const cookies = parseCookies(request.headers.get('Cookie'));
  const token = bearer || cookies.medilink_session;
  const secret = env.SESSION_SECRET || env.OTP_SECRET;
  if (!token || !secret) return jsonResponse({ authenticated: false }, 200, request, env);
  const user = await verifySignedToken(token, secret);
  if (!user) return jsonResponse({ authenticated: false }, 200, request, env);
  return jsonResponse({ authenticated: true, user }, 200, request, env);
}

async function handleAdminLogin(request, env) {
  const body = await request.json().catch(() => ({}));
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const adminEmail = (env.ADMIN_EMAIL || 'dahoredaksh@gmail.com').toLowerCase();
  const adminPass = env.ADMIN_PASSWORD || '';
  const sessionSecret = env.SESSION_SECRET || env.OTP_SECRET;

  if (!adminPass || !sessionSecret) {
    return jsonResponse({ error: 'Admin authentication is not configured in Worker secrets.' }, 500, request, env);
  }
  if (email !== adminEmail || !constantTimeEqual(password, adminPass)) {
    return jsonResponse({ error: 'Invalid admin credentials.' }, 401, request, env);
  }

  const token = await createSignedToken(
    { email: adminEmail, role: 'Admin', provider: 'admin_password', exp: Date.now() + 12 * 3600 * 1000 },
    sessionSecret
  );
  return jsonResponse(
    { ok: true, token, user: { email: adminEmail, role: 'Admin' } },
    200,
    request,
    env,
    { 'Set-Cookie': buildSessionCookie(token, 12 * 3600) }
  );
}

async function handleTraffic(request, env) {
  const url = new URL(request.url);
  const lat = Number(url.searchParams.get('lat'));
  const lng = Number(url.searchParams.get('lng'));
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
    return jsonResponse({ error: 'Valid lat [-90,90] and lng [-180,180] required.' }, 400, request, env);
  }
  if (!env.TOMTOM_API_KEY) {
    return jsonResponse({ label: 'Traffic key not configured', level: 'pending', trafficFactor: 1.15 }, 200, request, env);
  }
  try {
    const ttUrl = `https://api.tomtom.com/traffic/services/4/flowSegmentData/absolute/10/json?point=${lat},${lng}&key=${env.TOMTOM_API_KEY}`;
    const res = await fetch(ttUrl);
    if (!res.ok) {
      return jsonResponse({ label: 'Traffic data unavailable', level: 'pending', trafficFactor: 1.15 }, 200, request, env);
    }
    const data = await res.json();
    const seg = data.flowSegmentData;
    if (!seg || !seg.freeFlowSpeed) {
      return jsonResponse({ label: 'Traffic data unavailable', level: 'pending', trafficFactor: 1.15 }, 200, request, env);
    }
    const ratio = seg.currentSpeed / seg.freeFlowSpeed;
    const trafficFactor = Number((1 / Math.max(0.25, ratio)).toFixed(2));
    if (ratio > 0.8) return jsonResponse({ label: 'Light traffic', level: 'verified', trafficFactor }, 200, request, env);
    if (ratio > 0.5) return jsonResponse({ label: 'Moderate traffic', level: 'pending', trafficFactor }, 200, request, env);
    return jsonResponse({ label: 'Heavy traffic', level: 'danger', trafficFactor }, 200, request, env);
  } catch (err) {
    console.error('TomTom proxy error:', err);
    return jsonResponse({ label: 'Traffic check failed', level: 'pending', trafficFactor: 1.15 }, 200, request, env);
  }
}

async function handleTriageRank(request, env) {
  const body = await request.json().catch(() => ({}));
  const lat = Number(body.lat);
  const lng = Number(body.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180 || !Array.isArray(body.hospitals)) {
    return jsonResponse({ error: 'Valid lat, lng, and hospitals[] are required.' }, 400, request, env);
  }
  const result = rankHospitalsForCondition({
    lat,
    lng,
    condition: typeof body.condition === 'string' ? body.condition : 'general',
    trafficFactor: body.trafficFactor || 1.0,
    hospitals: body.hospitals,
  });
  return jsonResponse({ ok: true, ...result }, 200, request, env);
}

async function handleNotifyHospitalReg(request, env) {
  const body = await request.json().catch(() => ({}));
  const hospName = typeof body.hospName === 'string' ? body.hospName.trim().slice(0, 120) : '';
  const hospEmail = typeof body.hospEmail === 'string' ? body.hospEmail.trim().toLowerCase() : '';
  if (!hospName || !EMAIL_RE.test(hospEmail)) {
    return jsonResponse({ error: 'Valid hospital name and email required.' }, 400, request, env);
  }
  const adminEmail = env.ADMIN_EMAIL || 'dahoredaksh@gmail.com';
  const delivery = await sendEmail(env, {
    to: adminEmail,
    subject: `MediLink: New Hospital Registration — ${hospName}`,
    text: `${hospName} (${hospEmail}) registered on MediLink and is awaiting admin approval.`,
    html: `<p><b>${escapeHtml(hospName)}</b> (${escapeHtml(hospEmail)}) registered on MediLink and is awaiting admin approval.</p>`,
    templateParams: { name: hospName, email: hospEmail },
  });
  return jsonResponse({ ok: delivery.ok }, delivery.ok ? 200 : 202, request, env);
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    try {
      const url = new URL(request.url);
      const path = url.pathname;

      if (path === '/api/health' && request.method === 'GET') {
        return jsonResponse({ ok: true, service: 'medilink-api', version: '2.0.0' }, 200, request, env);
      }
      if (path === '/api/auth/otp/send' && request.method === 'POST') return await handleOtpSend(request, env);
      if (path === '/api/auth/otp/verify' && request.method === 'POST') return await handleOtpVerify(request, env);
      if (path === '/api/auth/google/url' && request.method === 'GET') return await handleGoogleUrl(request, env);
      if (path === '/api/auth/google/callback' && request.method === 'GET') return await handleGoogleCallback(request, env);
      if (path === '/api/auth/session' && request.method === 'GET') return await handleSession(request, env);
      if (path === '/api/auth/logout' && request.method === 'POST') {
        return jsonResponse({ ok: true }, 200, request, env, { 'Set-Cookie': buildSessionCookie('', 0) });
      }
      if (path === '/api/auth/admin/login' && request.method === 'POST') return await handleAdminLogin(request, env);
      if (path === '/api/traffic' && request.method === 'GET') return await handleTraffic(request, env);
      if (path === '/api/triage/rank' && request.method === 'POST') return await handleTriageRank(request, env);
      if (path === '/api/notify/hospital-registration' && request.method === 'POST') return await handleNotifyHospitalReg(request, env);

      return jsonResponse({ error: 'Not found' }, 404, request, env);
    } catch (err) {
      console.error('Unhandled worker error:', err);
      return jsonResponse({ error: 'Internal server error' }, 500, request, env);
    }
  },
};
