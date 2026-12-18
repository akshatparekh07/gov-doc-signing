// Admin area: people, audit trail, signing keys. Plus "my security keys" for every signed-in role.
import { h, icon, mount, busyButton, loading, msg, toast, copyText, download, passwordDialog, confirmDialog, fmtDate } from './dom.js';
import { api, post, friendly, session } from './api.js';

const back = (href = '#/staff', label = 'Administration') => h('a', { class: 'crumb', href }, icon('back'), label);

/* authenticator setup: a QR the person scans with their authenticator app, plus the secret to type by hand */
function authSetup(title, secret, uri, period) {
  const box = h('div', { class: 'qrsetup' });
  try {
    const q = window.qrcode(0, 'M'); q.addData(uri); q.make();
    box.append(h('img', { src: q.createDataURL(5, 2), alt: 'QR code to add this account to an authenticator app', width: '210', height: '210' }));
  } catch { /* the typed secret below still works */ }
  return h('div', { class: 'card pad stack', role: 'region', 'aria-label': title },
    h('h3', {}, title), h('p', { class: 'muted' }, 'Scan this with an authenticator app on the person\u2019s phone. It is shown once. Do not send it by email or chat.'), box,
    h('div', {}, h('div', { class: 'small muted' }, 'Or type this secret in the app:'), h('div', { class: 'mono' }, secret.replace(/(.{4})/g, '$1 ').trim())),
    h('button', { type: 'button', class: 'btn sec', onclick: () => copyText(secret) }, icon('link'), 'Copy secret'),
    h('div', { class: 'msg info' }, icon('clock'), h('div', {}, period >= 3600
      ? 'Officer codes change every hour. Use an authenticator app that supports a custom time period (for example Aegis, 2FAS or Ente Auth). If codes are refused, the app is using 30 seconds.'
      : 'Admin codes change every 30 seconds.')));
}

/* ------------------------------------------------------------------ people */
export async function viewPeople(root) {
  const list = h('div', {}, loading()); const out = h('div', { 'aria-live': 'polite' }); const setup = h('div', {});
  const u = h('input', { id: 'nu', type: 'text', autocomplete: 'off', autocapitalize: 'off', maxlength: '64' });
  const p = h('input', { id: 'np', type: 'password', autocomplete: 'new-password', maxlength: '256' });
  const role = h('select', { id: 'nr' }, h('option', { value: 'officer' }, 'Officer (issues documents)'), h('option', { value: 'admin' }, 'Administrator (full control)'));
  const create = async () => {
    mount(out); mount(setup);
    if (!u.value.trim() || !p.value) { mount(out, msg('err', 'Enter a username and a password.')); return; }
    const body = { username: u.value.trim(), password: p.value, role: role.value };
    if (body.role === 'admin') { const pw = await passwordDialog('Create an administrator', 'Administrators can do everything. Type your own password to confirm.'); if (!pw) return; body.current_password = pw; }
    const r = await post('/api/v1/admin/users', body);
    if (!r.ok) { mount(out, msg('err', friendly(r, 'create accounts'))); return; }
    p.value = ''; u.value = ''; mount(out, msg('ok', r.body.role + ' "' + r.body.username + '" created.'));
    mount(setup, authSetup('Authenticator for ' + r.body.username, r.body.totp_secret, r.body.totp_provisioning_uri, r.body.role === 'officer' ? 3600 : 30));
    load();
  };
  async function load() {
    const r = await api('/api/v1/admin/users?limit=200');
    if (!r.ok) { mount(list, msg('err', friendly(r))); return; }
    const staff = r.body.users.filter(x => x.role !== 'holder'); const holders = r.body.users.length - staff.length;
    const act = async (x, a) => {
      let r2;
      if (a === 'reactivate') r2 = await api('/api/v1/admin/users/' + encodeURIComponent(x.user_id) + '/reactivate', { method: 'POST' });
      else {
        const pw = await passwordDialog((a === 'reset-mfa' ? 'Reset the authenticator for ' : 'Switch off ') + x.username + '?'); if (!pw) return;
        r2 = await post('/api/v1/admin/users/' + encodeURIComponent(x.user_id) + '/' + a, { current_password: pw });
      }
      if (!r2.ok) { toast(friendly(r2, 'do that'), 'err'); return; }
      if (a === 'reset-mfa') { mount(setup, authSetup('New authenticator for ' + x.username, r2.body.totp_secret, r2.body.totp_provisioning_uri, x.role === 'officer' ? 3600 : 30)); toast('Authenticator reset. Their sessions were ended.', 'ok'); }
      else toast(x.username + (a === 'deactivate' ? ' switched off' : ' switched on'), 'ok');
      load();
    };
    mount(list, h('div', { class: 'tablewrap' }, h('table', { class: 'stackable' }, h('thead', {}, h('tr', {}, ['Username', 'Role', 'Status', 'Authenticator', ''].map(c => h('th', {}, c)))),
      h('tbody', {}, staff.map(x => h('tr', {},
        h('td', { 'data-l': 'Username' }, x.username), h('td', { 'data-l': 'Role' }, x.role),
        h('td', { 'data-l': 'Status' }, h('span', { class: 'chip ' + (x.active ? (x.locked ? 'warn' : 'ok') : 'bad') }, x.active ? (x.locked ? 'Locked out' : 'Active') : 'Switched off')),
        h('td', { 'data-l': 'Authenticator' }, x.mfa_enrolled ? 'Set up' : 'Not set up'),
        h('td', {}, h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec sm', onclick: () => act(x, 'reset-mfa') }, 'Reset authenticator'),
          x.active ? h('button', { type: 'button', class: 'btn dangerline sm', onclick: () => act(x, 'deactivate') }, 'Switch off') : h('button', { type: 'button', class: 'btn sec sm', onclick: () => act(x, 'reactivate') }, 'Switch on')))))))),
      h('p', { class: 'small muted' }, holders + ' holder account' + (holders === 1 ? '' : 's') + ' not shown. Holders keep their own login.'));
  }
  mount(root, back(), h('h1', {}, 'People'),
    h('div', { class: 'card pad stack' }, h('h2', {}, 'Add a staff account'),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', { for: 'nu' }, 'Username'), u), h('div', { class: 'field' }, h('label', { for: 'np' }, 'Temporary password'), p,
        h('div', { class: 'hint' }, '12+ characters, a capital letter and a number.')), h('div', { class: 'field full' }, h('label', { for: 'nr' }, 'Role'), role)),
      out, busyButton('Create account', create, 'btn big block', 'plus')), setup,
    h('div', { class: 'card pad' }, h('h2', {}, 'Staff accounts'), list));
  load();
}

/* ------------------------------------------------------------------ audit */
export async function viewAudit(root) {
  const list = h('div', {}, loading()); const out = h('div', { 'aria-live': 'polite' });
  const fa = h('input', { id: 'fa', type: 'text', placeholder: 'e.g. DOCUMENT_ISSUED', autocomplete: 'off' });
  const fu = h('input', { id: 'fu', type: 'text', placeholder: 'username', autocomplete: 'off' });
  const fd = h('input', { id: 'fd', type: 'text', placeholder: 'document reference', autocomplete: 'off' });
  async function load() {
    mount(list, loading());
    const q = new URLSearchParams({ limit: '50' }); if (fa.value.trim()) q.set('action', fa.value.trim()); if (fu.value.trim()) q.set('actor', fu.value.trim()); if (fd.value.trim()) q.set('doc_id', fd.value.trim());
    const r = await api('/api/v1/admin/audit?' + q);
    if (!r.ok) { mount(list, msg('err', friendly(r))); return; }
    if (!r.body.entries.length) { mount(list, h('p', { class: 'muted' }, 'No matching entries.')); return; }
    mount(list, h('div', { class: 'tablewrap' }, h('table', { class: 'stackable' }, h('thead', {}, h('tr', {}, ['#', 'When', 'Action', 'Who', 'Document'].map(c => h('th', {}, c)))),
      h('tbody', {}, r.body.entries.map(e => h('tr', {}, h('td', { 'data-l': '#' }, e.seq), h('td', { 'data-l': 'When', class: 'small' }, new Date(e.timestamp).toLocaleString()),
        h('td', { 'data-l': 'Action' }, e.action), h('td', { 'data-l': 'Who' }, e.actor ? (e.actor.username || e.actor.role || '-') : '-'),
        h('td', { 'data-l': 'Document', class: 'mono small' }, e.target ? (e.target.doc_id || e.target.user_id || '-') : '-')))))));
  }
  const verify = async () => {
    const r = await api('/api/v1/admin/audit/verify'); if (!r.ok) { mount(out, msg('err', friendly(r))); return; }
    const b = r.body; mount(out, b.ok ? msg('ok', 'The log is intact: ' + b.entries + ' entries and ' + b.anchors_checked + ' time-stamp anchors checked.') : msg('err', 'The log was changed. First broken entry: ' + b.first_broken_seq + '. ' + b.reason));
  };
  const anchor = async () => { const r = await post('/api/v1/admin/audit/anchor', {}); mount(out, r.ok ? msg(r.body.anchored ? 'ok' : 'info', r.body.anchored ? 'Time-stamped up to entry ' + r.body.seq + '.' : 'Nothing new to time-stamp.') : msg('err', friendly(r))); };
  const exp = async () => { const r = await api('/api/v1/admin/audit/export'); if (!r.ok) { mount(out, msg('err', friendly(r))); return; } download(typeof r.body === 'string' ? new Blob([r.body], { type: 'application/x-ndjson' }) : r.body, 'audit.jsonl'); toast('Downloaded audit.jsonl', 'ok'); };
  mount(root, back(), h('h1', {}, 'Audit trail'), h('p', { class: 'muted' }, 'Every action is recorded in a chained log. It holds ids and actions only, no personal details.'),
    h('div', { class: 'card pad stack' }, h('div', { class: 'row' }, busyButton('Check the log is intact', verify, 'btn', 'shieldok'), busyButton('Time-stamp now', anchor, 'btn sec'), busyButton('Export', exp, 'btn sec', 'download')), out),
    h('div', { class: 'card pad stack' }, h('h2', {}, 'Search'), h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', { for: 'fa' }, 'Action'), fa), h('div', { class: 'field' }, h('label', { for: 'fu' }, 'Who'), fu), h('div', { class: 'field full' }, h('label', { for: 'fd' }, 'Document'), fd)),
      busyButton('Search', load, 'btn', 'search'), list));
  load();
}

/* ------------------------------------------------------------------ signing keys */
export async function viewKeys(root) {
  const status = h('div', {}, loading()); const out = h('div', { 'aria-live': 'polite' }); const csrBox = h('div', {});
  const cert = h('textarea', { id: 'cert', rows: '7', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----' });
  const pick = h('select', { id: 'req', 'aria-label': 'Pending request' });
  async function load() {
    const r = await api('/api/v1/admin/signing-keys'); if (!r.ok) { mount(status, msg('err', friendly(r))); return; }
    mount(status, h('dl', { class: 'dl' }, h('dt', {}, 'Signing now'), h('dd', { class: 'mono small' }, r.body.active_kid || 'none'), h('dt', {}, 'Keys trusted'), h('dd', {}, r.body.keys.length)));
    mount(pick, r.body.pending.length ? r.body.pending.map(x => h('option', { value: x.request_id }, x.request_id.slice(0, 8) + ' made ' + new Date(x.created_at).toLocaleString())) : h('option', { value: '' }, 'No pending request'));
  }
  const makeCsr = async () => {
    mount(out); const r = await post('/api/v1/admin/signing-keys/csr', {});
    if (!r.ok) { mount(out, msg('err', friendly(r))); return; }
    await load(); pick.value = r.body.request_id;
    mount(csrBox, h('div', { class: 'stack' }, msg('ok', 'Request ' + r.body.request_id.slice(0, 8) + ' created.'), h('textarea', { rows: '6', readonly: true, 'aria-label': 'Certificate request', value: r.body.csr_pem }),
      h('button', { type: 'button', class: 'btn sec', onclick: () => download(new Blob([r.body.csr_pem], { type: 'application/x-pem-file' }), 'request.csr.pem') }, icon('download'), 'Download request file'),
      h('p', { class: 'muted small' }, 'Take this file to the offline root signing machine (scripts/sign_csr.py), then paste the certificate it makes below.')));
    csrBox.querySelector('textarea').value = r.body.csr_pem;
  };
  const activate = async () => {
    mount(out); if (!pick.value) { mount(out, msg('err', 'Make a request first.')); return; } if (!cert.value.trim()) { mount(out, msg('err', 'Paste the signed certificate.')); return; }
    const pw = await passwordDialog('Start signing with the new key', 'This changes the key that signs every new document.'); if (!pw) return;
    const r = await post('/api/v1/admin/signing-keys/activate', { request_id: pick.value, certificate_pem: cert.value.trim(), current_password: pw });
    if (!r.ok) { mount(out, msg('err', friendly(r))); return; }
    mount(out, msg('ok', 'The new key is active. Older documents keep verifying.')); cert.value = ''; mount(csrBox); load();
  };
  const cancel = async () => { if (!pick.value) return; const r = await api('/api/v1/admin/signing-keys/requests/' + encodeURIComponent(pick.value), { method: 'DELETE' }); if (r.ok || r.status === 204) { toast('Request cancelled', 'ok'); mount(csrBox); load(); } else toast(friendly(r), 'err'); };
  const revokeKey = async () => {
    const wk = await api('/.well-known/gov-doc-keys'); const keys = (wk.ok && wk.body.issuing_certificates && wk.body.issuing_certificates.jwks && wk.body.issuing_certificates.jwks.keys) || [];
    const kid = keys.filter(k => !k.revoked_at).map(k => k.kid)[0]; if (!kid) { toast('No key to revoke', 'err'); return; }
    if (!await confirmDialog({ title: 'Revoke the issuing key?', body: 'Key ' + kid + ' stops signing straight away. Documents time-stamped earlier stay valid. Only do this if the key may be stolen.', confirm: 'Continue', danger: true })) return;
    const pw = await passwordDialog('Revoke key ' + kid.slice(0, 8)); if (!pw) return;
    const r = await post('/api/v1/admin/keys/' + encodeURIComponent(kid) + '/revoke', { current_password: pw });
    toast(r.ok ? 'Key revoked' : friendly(r), r.ok ? 'ok' : 'err'); load();
  };
  mount(root, back(), h('h1', {}, 'Signing keys'),
    h('p', { class: 'muted' }, 'The root key stays offline. The server makes a new key, the offline root signs it, and then you switch to it here.'),
    h('div', { class: 'card pad stack' }, h('h2', {}, 'Now'), status),
    h('div', { class: 'card pad stack' }, h('h2', {}, '1. Make a request'), busyButton('Make a new key request', makeCsr, 'btn', 'key'), csrBox),
    h('div', { class: 'card pad stack' }, h('h2', {}, '2. Switch to the signed key'), h('label', { for: 'req' }, 'Pending request'), pick, h('label', { for: 'cert' }, 'Signed certificate'), cert,
      h('div', { class: 'row' }, busyButton('Start signing with it', activate, 'btn grow'), h('button', { type: 'button', class: 'btn dangerline', onclick: cancel }, 'Cancel request')), out),
    h('details', { class: 'card pad' }, h('summary', {}, 'Emergency: revoke the issuing key'), h('p', { class: 'muted' }, 'Use only if the key may have been stolen.'),
      h('button', { type: 'button', class: 'btn dangerline', onclick: revokeKey }, icon('ban'), 'Revoke the current key')));
  load();
}

/* ------------------------------------------------------------------ my security keys (any role) */
export async function viewAccount(root, { onLogout }) {
  const list = h('div', {}, loading()); const out = h('div', { 'aria-live': 'polite' }); const priv = h('div', {});
  const label = h('input', { id: 'kl', type: 'text', maxlength: '64', placeholder: 'e.g. Work laptop' });
  const algo = h('select', { id: 'ka' }, h('option', { value: 'ed25519' }, 'Ed25519 (recommended)'), h('option', { value: 'p256' }, 'P-256'));
  const pass = h('input', { id: 'kp', type: 'password', autocomplete: 'new-password', maxlength: '256' });
  async function load() {
    const r = await api('/api/v1/me/keys'); if (!r.ok) { mount(list, msg('err', friendly(r))); return; }
    if (!r.body.keys.length) { mount(list, h('p', { class: 'muted' }, 'You have no keys yet.')); return; }
    mount(list, h('ul', { class: 'list' }, r.body.keys.map(k => h('li', {}, icon('key'), h('div', { class: 'grow' }, h('div', { class: 'ttl' }, k.label), h('div', { class: 'small muted' }, k.algorithm + ' \u00b7 ' + (k.revoked_at ? 'revoked ' + fmtDate(k.revoked_at) : 'active')),
      h('div', { class: 'mono small muted' }, k.fingerprint)), k.revoked_at ? null : h('button', { type: 'button', class: 'btn dangerline sm', onclick: async () => {
        if (!await confirmDialog({ title: 'Revoke "' + k.label + '"?', body: 'It can no longer be used.', confirm: 'Revoke', danger: true })) return;
        const x = await post('/api/v1/me/keys/' + encodeURIComponent(k.key_id) + '/revoke', {}); if (x.ok) load(); else toast(friendly(x), 'err'); } }, 'Revoke')))));
  }
  const gen = async () => {
    mount(out); mount(priv);
    if (!label.value.trim()) { mount(out, msg('err', 'Give the key a name.')); return; }
    if (pass.value.length < 12) { mount(out, msg('err', 'The passphrase needs at least 12 characters. It protects your private key file.')); return; }
    const r = await post('/api/v1/me/keys/generate', { algorithm: algo.value, label: label.value.trim(), passphrase: pass.value });
    if (!r.ok) { mount(out, msg('err', friendly(r))); return; }
    pass.value = ''; label.value = '';
    mount(priv, h('div', { class: 'card pad stack' }, msg('warn', 'Save your private key now. It is shown only once and we cannot recover it.'),
      h('button', { type: 'button', class: 'btn', onclick: () => download(new Blob([r.body.private_key_encrypted_pem], { type: 'application/x-pem-file' }), 'my-private-key.pem') }, icon('download'), 'Download private key file'),
      h('div', { class: 'small muted' }, 'Fingerprint'), h('div', { class: 'mono small' }, r.body.fingerprint)));
    load();
  };
  mount(root, h('h1', {}, 'My account'),
    h('div', { class: 'card pad' }, h('p', {}, 'Signed in as ', h('strong', {}, session.username || ''), ' (' + session.role + ')'), h('button', { type: 'button', class: 'btn sec', onclick: onLogout }, icon('logout'), 'Sign out')),
    h('div', { class: 'card pad stack' }, h('h2', {}, 'Make a security key pair'), h('p', { class: 'muted' }, 'A key pair lets you sign things as yourself. The private key is encrypted with your passphrase.'),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', { for: 'kl' }, 'Name'), label), h('div', { class: 'field' }, h('label', { for: 'ka' }, 'Type'), algo),
        h('div', { class: 'field full' }, h('label', { for: 'kp' }, 'Passphrase for the private key'), pass)), out, busyButton('Make key pair', gen, 'btn big block', 'key')), priv,
    h('div', { class: 'card pad' }, h('h2', {}, 'My keys'), list));
  load();
}
