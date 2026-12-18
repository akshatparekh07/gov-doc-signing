// API client + session. The short-lived access token lives only in memory. The rotating refresh token is kept in
// sessionStorage (this tab only, cleared when the tab closes) so a page reload does not sign you out.
const RT = 'dc.rt', UN = 'dc.un';
export const session = { access: null, refresh: null, role: null, username: null };
const subs = new Set();
export const onSession = f => { subs.add(f); return () => subs.delete(f); };
const emit = () => subs.forEach(f => f(session));
const store = {
  get: k => { try { return sessionStorage.getItem(k); } catch { return null; } },
  set: (k, v) => { try { sessionStorage.setItem(k, v); } catch { /* private mode: reload will sign out */ } },
  del: k => { try { sessionStorage.removeItem(k); } catch { /* ignore */ } },
};

async function raw(path, opts = {}, token = session.access) {
  const o = { ...opts, headers: { ...(opts.headers || {}) } };
  if (token) o.headers.Authorization = 'Bearer ' + token;
  let r;
  try { r = await fetch(path, o); } catch { return { ok: false, status: 0, body: { detail: 'offline' }, headers: new Headers() }; }
  const ct = r.headers.get('content-type') || '';
  let body;
  if (ct.includes('json')) body = await r.json().catch(() => null);
  else if (ct.startsWith('text/')) body = await r.text();
  else body = await r.blob();
  return { ok: r.ok, status: r.status, body, headers: r.headers };
}

let refreshing = null;
async function doRefresh() {
  if (!session.refresh) return false;
  refreshing = refreshing || (async () => {
    const r = await raw('/api/v1/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: session.refresh }) }, null);
    if (r.ok) { setTokens(r.body); return true; }
    if (r.status !== 0) clearSession();   // refused (expired/revoked): sign out. A network error keeps the session.
    return false;
  })().finally(() => { refreshing = null; });
  return refreshing;
}
function setTokens(b, username) {
  session.access = b.access_token; session.refresh = b.refresh_token; session.role = b.role;
  if (username) session.username = username;
  store.set(RT, b.refresh_token); if (session.username) store.set(UN, session.username);
  emit();
}
export function clearSession() { session.access = session.refresh = session.role = session.username = null; store.del(RT); store.del(UN); emit(); }

export async function api(path, opts = {}) {
  let r = await raw(path, opts);
  if (r.status === 401 && session.refresh && !path.startsWith('/api/v1/auth/')) {
    if (await doRefresh()) r = await raw(path, opts);
  }
  return r;
}
export const post = (path, obj) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj ?? {}) });
export const form = (path, fd) => api(path, { method: 'POST', body: fd });

/* plain-language error text. Never shows raw server wording for things the person cannot act on. */
export function friendly(r, what = 'do that') {
  const d = r && r.body && (r.body.detail || r.body.title);
  switch (r.status) {
    case 0: return 'You seem to be offline, or the service cannot be reached. Check your connection and try again.';
    case 401: return typeof d === 'string' && d ? d : 'Your sign-in did not work. Check your details and try again.';
    case 403: return 'You do not have permission to ' + what + '.';
    case 404: return 'We could not find that.';
    case 413: return 'That file is too large.';
    case 422: return typeof d === 'string' ? d : Array.isArray(r.body && r.body.detail) ? r.body.detail.map(x => x.msg).join('; ') : 'Some details are not valid. Please check and try again.';
    case 429: return 'Too many attempts. Please wait a minute and try again.';
    case 503: return 'The service is busy or a required system is unavailable. Nothing was changed. Please try again shortly.';
    default:
      if (r.status >= 500) { const id = r.headers && r.headers.get('x-request-id'); return 'Something went wrong on our side. Please try again.' + (id ? ' Reference: ' + id.slice(0, 8) : ''); }
      return typeof d === 'string' && d ? d : 'Could not ' + what + '. Please try again.';
  }
}

/* ---- sign in ---- */
export async function login(username, password) {
  const r = await post('/api/v1/auth/login', { username, password });
  if (!r.ok) return { ok: false, error: friendly(r) };
  if (r.body.mfa_required) return { ok: true, mfa: { token: r.body.mfa_token, period: r.body.mfa_period_s || 30, username } };
  setTokens(r.body, username); return { ok: true, role: r.body.role };
}
export async function verifyCode(mfa, code) {
  const r = await post('/api/v1/auth/mfa/verify', { mfa_token: mfa.token, code });
  if (!r.ok) return { ok: false, error: r.status === 401 ? 'That code is not right. Use the current code from your authenticator app.' : friendly(r) };
  setTokens(r.body, mfa.username); return { ok: true, role: r.body.role };
}
export async function activate(code, username, password) {
  const r = await post('/api/v1/auth/holder/activate', { activation_code: code, username, password });
  if (!r.ok) {
    if (r.status === 422 && /exist|taken/i.test(JSON.stringify(r.body))) {
      // Already activated? If the same password works, just sign them in (a normal, rate-limited login).
      const l = await login(username, password);
      if (l.ok && !l.mfa) return l;
      return { ok: false, taken: true, error: 'That username is already taken. If it is yours, go to Sign in. Otherwise choose another username.' };
    }
    return { ok: false, error: r.status === 404 || r.status === 401 || r.status === 400 ? 'That activation code is not valid or has expired. Ask the office for a new one.' : friendly(r) };
  }
  return login(username, password);
}
export async function logout() {
  const rt = session.refresh, at = session.access;
  clearSession();
  if (rt && at) await raw('/api/v1/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ refresh_token: rt }) }, at).catch(() => 0);
}
export async function restore() {
  const rt = store.get(RT); if (!rt) return false;
  session.refresh = rt; session.username = store.get(UN);
  const ok = await doRefresh(); if (!ok) clearSession(); return ok;
}
export const isStaff = () => session.role === 'admin' || session.role === 'officer';

/* ---- automatic sign-out after inactivity (staff 15 min, holders 30 min), with a warning ---- */
let idleTimer = null, warnTimer = null, lastWarn = null;
export function watchIdle(onWarn, onExpire) {
  const limit = () => (isStaff() ? 15 : 30) * 60000;
  const reset = () => {
    if (!session.access) return;
    clearTimeout(idleTimer); clearTimeout(warnTimer);
    warnTimer = setTimeout(() => { lastWarn = Date.now(); onWarn(); }, limit() - 60000);
    idleTimer = setTimeout(onExpire, limit());
  };
  ['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(ev => addEventListener(ev, () => { if (!lastWarn || Date.now() - lastWarn > 61000) reset(); }, { passive: true }));
  onSession(s => { if (s.access) reset(); else { clearTimeout(idleTimer); clearTimeout(warnTimer); } });
  return reset;
}
