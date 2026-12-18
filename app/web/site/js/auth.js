// Sign in (password, then a 6-digit code for staff) and first-time activation for holders.
import { h, icon, mount, busyButton, msg, $ } from './dom.js';
import { login, verifyCode, activate, session } from './api.js';

export const homeFor = role => (role === 'holder' ? '#/wallet' : '#/staff');

function pwField(id, label, { autocomplete = 'current-password', hint } = {}) {
  const inp = h('input', { id, type: 'password', autocomplete, required: true, minlength: autocomplete === 'new-password' ? '12' : null, maxlength: '256' });
  const tg = h('button', { type: 'button', 'aria-label': 'Show password', 'aria-pressed': 'false', onclick: () => {
    const show = inp.type === 'password'; inp.type = show ? 'text' : 'password';
    tg.setAttribute('aria-pressed', String(show)); tg.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    mount(tg, icon(show ? 'eyeoff' : 'eye')); } }, icon('eye'));
  return { inp, el: h('div', { class: 'field' }, h('label', { for: id }, label), h('div', { class: 'pw' }, inp, tg), hint ? h('div', { class: 'hint' }, hint) : null) };
}
function strength(pw) {
  let s = 0; if (pw.length >= 12) s++; if (pw.length >= 16) s++; if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) s++; if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) s++;
  if (pw.length < 12 || !/[A-Z]/.test(pw) || !/\d/.test(pw)) s = Math.min(s, 1);
  return pw ? Math.max(1, s) : 0;
}

export function viewSignIn(root, { go, notice, next } = {}) {
  const out = h('div', { 'aria-live': 'polite' });
  const user = h('input', { id: 'su', type: 'text', autocomplete: 'username', autocapitalize: 'off', spellcheck: 'false', required: true, maxlength: '100' });
  const pw = pwField('sp', 'Password');
  const submit = async (_e, btn) => {
    mount(out);
    if (!user.value.trim() || !pw.inp.value) { mount(out, msg('err', 'Enter your username and password.')); return; }
    const r = await login(user.value.trim(), pw.inp.value);
    if (!r.ok) { mount(out, msg('err', r.error)); pw.inp.value = ''; pw.inp.focus(); return; }
    pw.inp.value = '';
    if (r.mfa) return stepCode(r.mfa);
    go(next || homeFor(r.role));
  };
  function stepCode(mfa) {
    const hourly = mfa.period >= 3600;
    const code = h('input', { id: 'sc', class: 'otp', inputmode: 'numeric', pattern: '[0-9]*', maxlength: '6', autocomplete: 'one-time-code', 'aria-label': '6-digit code' });
    const err = h('div', { 'aria-live': 'polite' });
    const send = async (_e, btn) => {
      mount(err); const v = code.value.replace(/\D/g, '');
      if (v.length !== 6) { mount(err, msg('err', 'Enter all 6 digits.')); return; }
      const r = await verifyCode(mfa, v);
      if (!r.ok) { code.value = ''; mount(err, msg('err', r.error)); code.focus(); return; }
      go(next || homeFor(r.role));
    };
    const btn = busyButton('Continue', send, 'btn big block');
    code.addEventListener('input', () => { code.value = code.value.replace(/\D/g, '').slice(0, 6); if (code.value.length === 6) btn.click(); });
    mount(root, h('div', { class: 'narrow' }, h('div', { class: 'card pad stack' },
      h('h1', {}, 'Enter your code'),
      h('p', { class: 'muted' }, hourly ? 'Open your authenticator app and type the 6-digit code for this account. Staff codes change every hour, so use the current one.'
        : 'Open your authenticator app and type the current 6-digit code. It changes every 30 seconds.'),
      h('label', { for: 'sc' }, '6-digit code'), code, err, btn,
      h('button', { type: 'button', class: 'btn ghost block', onclick: () => viewSignIn(root, { go, next }) }, icon('back'), 'Back'))));
    code.focus();
  }
  const btn = busyButton('Sign in', submit, 'btn big block');
  const form = h('form', { class: 'card pad stack', novalidate: true, onsubmit: e => { e.preventDefault(); btn.click(); } },
    h('h1', {}, 'Sign in'), notice ? msg('info', notice) : null,
    h('div', { class: 'field' }, h('label', { for: 'su' }, 'Username'), user), pw.el, out, btn,
    h('p', { class: 'center muted' }, 'Staff will be asked for a 6-digit code next.'),
    h('div', { class: 'center' }, 'First time here? ', h('a', { href: '#/activate' }, 'Activate with your code')));
  mount(root, h('div', { class: 'narrow' }, form, h('p', { class: 'center' }, h('a', { href: '#/' }, 'Just checking a document? No sign-in needed.'))));
  user.focus();
}

export function viewActivate(root, { go }) {
  const out = h('div', { 'aria-live': 'polite' });
  const code = h('input', { id: 'ac', type: 'text', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', maxlength: '19', placeholder: 'XXXX-XXXX-XXXX', required: true });
  code.addEventListener('input', () => {
    const raw = code.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
    code.value = raw.replace(/(.{4})(?=.)/g, '$1-');
  });
  const user = h('input', { id: 'au', type: 'text', autocomplete: 'username', autocapitalize: 'off', spellcheck: 'false', required: true, maxlength: '64' });
  const pw = pwField('ap', 'Choose a password', { autocomplete: 'new-password', hint: 'At least 12 characters, with a capital letter and a number.' });
  const pw2 = pwField('ap2', 'Type it again', { autocomplete: 'new-password' });
  const meter = h('div', { class: 'strength', 'aria-hidden': 'true' }, h('i'));
  pw.inp.addEventListener('input', () => { meter.className = 'strength s' + strength(pw.inp.value); });
  const submit = async () => {
    mount(out);
    if (code.value.replace(/-/g, '').length < 8) { mount(out, msg('err', 'Type the activation code you were given.')); return; }
    if (!user.value.trim()) { mount(out, msg('err', 'Choose a username.')); return; }
    if (pw.inp.value.length < 12 || !/[A-Z]/.test(pw.inp.value) || !/\d/.test(pw.inp.value)) { mount(out, msg('err', 'Your password needs at least 12 characters, a capital letter and a number.')); pw.inp.focus(); return; }
    if (pw.inp.value !== pw2.inp.value) { mount(out, msg('err', 'The two passwords are not the same.')); pw2.inp.focus(); return; }
    const r = await activate(code.value.trim(), user.value.trim(), pw.inp.value);
    if (!r.ok) { mount(out, msg('err', r.error)); return; }
    pw.inp.value = pw2.inp.value = '';
    go('#/wallet');
  };
  const btn = busyButton('Create my account', submit, 'btn big block');
  mount(root, h('div', { class: 'narrow' }, h('form', { class: 'card pad stack', novalidate: true, onsubmit: e => { e.preventDefault(); btn.click(); } },
    h('h1', {}, 'Activate your account'),
    h('p', { class: 'muted' }, 'The office gave you a one-time activation code when your document was issued. Use it once to create your own login.'),
    h('div', { class: 'field' }, h('label', { for: 'ac' }, 'Activation code'), code),
    h('div', { class: 'field' }, h('label', { for: 'au' }, 'Choose a username'), user), pw.el, meter, pw2.el, out, btn,
    h('div', { class: 'center' }, 'Already activated? ', h('a', { href: '#/signin' }, 'Sign in')))));
  code.focus();
}
export { session, $ };
