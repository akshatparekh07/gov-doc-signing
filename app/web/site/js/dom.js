// Small DOM helpers. Everything is built with createElement/textContent, so server data can never become markup.
const SVGNS = 'http://www.w3.org/2000/svg';

const ICONS = {
  check: 'M20 6L9 17l-5-5', x: 'M18 6L6 18M6 6l12 12', plus: 'M12 5v14M5 12h14', 'chev': 'M9 18l6-6-6-6',
  back: 'M19 12H5M12 19l-7-7 7-7', info: 'M12 22a10 10 0 100-20 10 10 0 000 20zM12 16v-4M12 8h.01',
  alert: 'M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0zM12 9v4M12 17h.01',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  shieldok: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4',
  shieldx: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9.5 9.5l5 5M14.5 9.5l-5 5',
  scan: 'M3 7V5a2 2 0 012-2h2M17 3h2a2 2 0 012 2v2M21 17v2a2 2 0 01-2 2h-2M7 21H5a2 2 0 01-2-2v-2M7 12h10',
  upload: 'M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12',
  download: 'M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3',
  link: 'M10 13a5 5 0 007.5.5l3-3a5 5 0 00-7-7l-1.7 1.7M14 11a5 5 0 00-7.5-.5l-3 3a5 5 0 007 7l1.7-1.7',
  file: 'M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M8 13h8M8 17h8',
  user: 'M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2M12 11a4 4 0 100-8 4 4 0 000 8z',
  lock: 'M5 11h14v10H5zM8 11V7a4 4 0 018 0v4',
  key: 'M15.5 7.5a4.5 4.5 0 11-9 0 4.5 4.5 0 019 0zM12 12l9 9M17 17l3-3M14.5 14.5l3 3',
  search: 'M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3',
  camera: 'M23 19a2 2 0 01-2 2H3a2 2 0 01-2-2V8a2 2 0 012-2h4l2-3h6l2 3h4a2 2 0 012 2zM12 17a4 4 0 100-8 4 4 0 000 8z',
  share: 'M4 12v8a2 2 0 002 2h12a2 2 0 002-2v-8M16 6l-4-4-4 4M12 2v13',
  printer: 'M6 9V2h12v7M6 18H4a2 2 0 01-2-2v-5a2 2 0 012-2h16a2 2 0 012 2v5a2 2 0 01-2 2h-2M6 14h12v8H6z',
  logout: 'M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9',
  clock: 'M12 22a10 10 0 100-20 10 10 0 000 20zM12 6v6l4 2',
  eye: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 100-6 3 3 0 000 6z',
  eyeoff: 'M17.9 17.9A10.9 10.9 0 0112 20c-7 0-11-8-11-8a18.5 18.5 0 015.1-5.9M9.9 4.2A9 9 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.2 3.2M1 1l22 22',
  list: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
  home: 'M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2zM9 22V12h6v10',
  idcard: 'M3 5h18a1 1 0 011 1v12a1 1 0 01-1 1H3a1 1 0 01-1-1V6a1 1 0 011-1zM8 11a2 2 0 100-4 2 2 0 000 4zM5 16c.6-2.4 4.4-2.4 6 0M14 9h5M14 13h5',
  car: 'M5 17h14M3 13l2-6h14l2 6v4H3zM7 17v2M17 17v2M7 13h.01M17 13h.01',
  globe: 'M12 22a10 10 0 100-20 10 10 0 000 20zM2 12h20M12 2a15 15 0 010 20M12 2a15 15 0 000 20',
  heart: 'M20.8 4.6a5.5 5.5 0 00-7.8 0L12 5.7l-1-1.1a5.5 5.5 0 00-7.8 7.8l1 1.1L12 21l7.8-7.5 1-1.1a5.5 5.5 0 000-7.8z',
  refresh: 'M23 4v6h-6M1 20v-6h6M3.5 9a9 9 0 0114.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0020.5 15',
  ban: 'M12 22a10 10 0 100-20 10 10 0 000 20zM4.9 4.9l14.2 14.2',
  users: 'M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.9M16 3.1a4 4 0 010 7.8',
  wallet: 'M3 7a2 2 0 012-2h13v4M3 7v11a2 2 0 002 2h15a1 1 0 001-1V9a1 1 0 00-1-1H5a2 2 0 01-2-2zM17 14h.01',
  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z',
  qr: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h-3zM20 14v3M14 20h3M20 20h1',
};

export function icon(name, cls = '') {
  const s = document.createElementNS(SVGNS, 'svg');
  s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('class', 'i ' + cls); s.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS(SVGNS, 'path'); p.setAttribute('d', ICONS[name] || ICONS.info); s.append(p);
  return s;
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'style') throw new Error('inline styles are blocked by the page policy; use a class');
    else if (v === true) e.setAttribute(k, '');
    else e.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) { if (c == null || c === false) continue; e.append(c.nodeType ? c : document.createTextNode(String(c))); }
  return e;
}
export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
export function mount(el, ...kids) { clear(el); el.append(...kids.flat(Infinity).filter(Boolean)); return el; }

export function toast(text, kind = '') {
  const t = h('div', { class: 'toast ' + kind, role: kind === 'err' ? 'alert' : 'status' }, text);
  $('#toasts').append(t);
  setTimeout(() => { t.remove(); }, kind === 'err' ? 7000 : 3200);
}

export function msg(kind, text) {   // inline message box
  const ic = { err: 'alert', ok: 'check', info: 'info', warn: 'alert' }[kind] || 'info';
  return h('div', { class: 'msg ' + kind, role: kind === 'err' ? 'alert' : 'status' }, icon(ic), h('div', {}, text));
}

export function loading(text = 'Loading...') {
  return h('div', { class: 'loading', role: 'status' }, h('div', { class: 'spinner' }), text);
}

/* button helper: shows a spinner and blocks double clicks while the async handler runs */
export function busyButton(label, onclick, cls = 'btn', ic) {
  const b = h('button', { type: 'button', class: cls }, ic ? icon(ic) : null, label);
  b.addEventListener('click', async e => {
    if (b.classList.contains('busy')) return;
    b.classList.add('busy'); b.setAttribute('aria-busy', 'true');
    try { await onclick(e, b); } finally { b.classList.remove('busy'); b.removeAttribute('aria-busy'); }
  });
  return b;
}

/* modal dialog with focus trap + Escape */
function modal(build) {
  return new Promise(resolve => {
    const prev = document.activeElement;
    let ov;
    const done = v => { ov.remove(); document.removeEventListener('keydown', onKey, true); if (prev && prev.focus) prev.focus(); resolve(v); };
    const box = build(done);
    ov = h('div', { class: 'overlay' }, box);
    const onKey = e => {
      if (e.key === 'Escape') { e.preventDefault(); done(null); }
      if (e.key === 'Tab') {
        const f = $$('button,input,select,textarea,a[href]', box).filter(x => !x.disabled);
        if (!f.length) return; const first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    document.addEventListener('keydown', onKey, true);
    $('#dialogs').append(ov);
    const f = $('input,button', box); if (f) f.focus();
  });
}
export function confirmDialog({ title, body, confirm = 'Confirm', danger = false }) {
  return modal(done => h('div', { class: 'modal', role: 'alertdialog', 'aria-modal': 'true', 'aria-labelledby': 'dlgT' },
    h('h2', { id: 'dlgT' }, title), h('p', { class: 'muted' }, body),
    h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec', onclick: () => done(false) }, 'Cancel'),
      h('button', { type: 'button', class: 'btn ' + (danger ? 'danger' : ''), onclick: () => done(true) }, confirm)))).then(v => v === true);
}
export function passwordDialog(title, detail = 'For your safety, type your password again to confirm.') {
  return modal(done => {
    const inp = h('input', { type: 'password', autocomplete: 'current-password', 'aria-label': 'Your password', id: 'dlgPw' });
    const err = h('div', { class: 'small', role: 'alert' });
    const ok = () => { if (!inp.value) { err.textContent = 'Enter your password.'; return; } done(inp.value); };
    inp.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); ok(); } });
    return h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlgT' },
      h('h2', { id: 'dlgT' }, title), h('p', { class: 'muted' }, detail), h('label', { for: 'dlgPw' }, 'Your password'), inp, err,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec', onclick: () => done(null) }, 'Cancel'),
        h('button', { type: 'button', class: 'btn', onclick: ok }, 'Confirm')));
  });
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied', 'ok'); return true; }
  catch { const t = h('textarea', {}); t.value = text; document.body.append(t); t.select();
    let ok = false; try { ok = document.execCommand('copy'); } catch { /* ignore */ } t.remove(); toast(ok ? 'Copied' : 'Could not copy', ok ? 'ok' : 'err'); return ok; }
}
export function download(blob, name) {
  const url = URL.createObjectURL(blob); const a = h('a', { href: url, download: name }); document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
export function fmtDate(iso) {
  if (!iso) return '-';
  // a date without a time (a birth date, an expiry day) is a calendar day, not a moment: never shift it by the time zone
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(iso));
  const d = m ? new Date(+m[1], +m[2] - 1, +m[3]) : new Date(iso); if (isNaN(d)) return String(iso).slice(0, 10);
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
export function daysUntil(iso) { const d = new Date(iso); return isNaN(d) ? null : Math.ceil((d - Date.now()) / 86400000); }
export function b64u(bytes) { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export const DOC = {
  DRIVERS_LICENCE: { name: "Driver's licence", icon: 'car' }, PASSPORT: { name: 'Passport', icon: 'globe' },
  NATIONAL_ID: { name: 'National ID card', icon: 'idcard' }, HEALTH_CARD: { name: 'Health card', icon: 'heart' },
};
