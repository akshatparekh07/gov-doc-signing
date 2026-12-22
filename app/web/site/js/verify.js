// Home page: check any document by scanning its QR code, uploading the PDF, or pasting its link.
import { h, icon, mount, busyButton, DOC, fmtDate, toast, msg } from './dom.js';
import { post, form, friendly } from './api.js';
import { scanWithCamera, decodeImageFile, qrToVerifyBody } from './scan.js';

const VERDICT = {
  VALID: ['ok', 'shieldok', 'Genuine and unchanged', 'Issued by the authority and not altered since. Safe to accept.'],
  VALID_WITH_WARNINGS: ['warn', 'shieldok', 'Genuine, with notes', 'The document is genuine, but please read the notes below.'],
  EXPIRED: ['warn', 'clock', 'Expired', 'This document is genuine but it is past its expiry date. Do not accept it as current.'],
  NOT_YET_VALID: ['warn', 'clock', 'Not valid yet', 'This document is genuine but its start date has not arrived.'],
  REVOKED: ['bad', 'ban', 'Revoked: do not accept', 'The authority has cancelled this document.'],
  INVALID_SIGNATURE: ['bad', 'shieldx', 'Not genuine', 'The signature does not match. The document was changed or is a forgery.'],
  UNKNOWN_ISSUER: ['bad', 'shieldx', 'Unknown issuer', 'This was not signed by a trusted issuing key.'],
  TIMESTAMP_INVALID: ['bad', 'shieldx', 'Time stamp problem', 'The independent time stamp could not be confirmed.'],
  PHOTO_MISMATCH: ['bad', 'shieldx', 'Photo was changed', 'The photo does not match what was signed.'],
  PDF_ALTERED: ['bad', 'shieldx', 'This PDF was altered', 'The file was changed after it was issued. Do not trust it.'],
  MALFORMED: ['bad', 'alert', 'We can\'t verify this', 'We couldn\'t read a licence in this file. Please upload the original PDF from the Gov-Doc app.'],
};
const CHECKS = {
  format: 'File is readable', algorithm: 'Approved signature type', issuer: 'Signed by a trusted issuer', signature: 'Not changed since signing',
  timestamp: 'Independent time stamp', schema: 'All fields well-formed', validity_period: 'Within issue and expiry dates',
  photo: 'Photo matches the signature', revocation: 'Not revoked', pdf_signature: 'PDF file is signed and unchanged',
};
const STATE = { pass: 'Pass', fail: 'Fail', warn: 'Warning', skipped: 'Skipped', not_run: 'Not run' };
const NUM = ['licence_number', 'passport_number', 'id_number', 'card_number'];
const LABELS = { given_names: 'Given names', family_name: 'Family name', date_of_birth: 'Date of birth', expiry_date: 'Expires', issue_date: 'Issued',
  nationality: 'Nationality', place_of_birth: 'Place of birth', sex: 'Sex', region: 'Region', licence_classes: 'Classes', eye_colour: 'Eye colour',
  height_cm: 'Height (cm)', conditions: 'Conditions' };

export function renderResult(r, { onAgain } = {}) {
  const b = r.body;
  if (!r.ok || !b || !b.result) return h('div', { class: 'stack' }, msg('err', friendly(r, 'check that')), onAgain ? againBtn(onAgain) : null);
  let [kind, ic, title, text] = VERDICT[b.result] || VERDICT.MALFORMED;
  if ((b.warnings || []).some(w => w.code === 'PDF_MODIFIED')) {   // the signed data is fine, but the file around it was changed
    [kind, ic, title, text] = ['warn', 'alert', 'This PDF file was modified',
      'The signed details below are genuine, but the PDF itself was changed after it was issued. Trust only the details shown here, not what the pages of the PDF say.'];
  }
  const d = b.document;
  const out = h('div', { class: 'stack', id: 'result' });
  out.append(h('div', { class: 'verdict ' + kind, role: 'status' }, icon(ic), h('div', {}, h('h2', {}, title),
    h('p', {}, b.result === 'MALFORMED' && b.message ? b.message.replace(/^unreadable QR content:.*$/, text) : text))));
  if (d) {
    const num = NUM.map(k => d[k]).find(Boolean) || '';
    const dl = h('dl', { class: 'dl' });
    const add = (k, v) => { if (v != null && v !== '') dl.append(h('dt', {}, k), h('dd', {}, Array.isArray(v) ? v.join(', ') : String(v))); };
    add('Date of birth', fmtDate(d.date_of_birth)); add('Valid until', fmtDate(d.expiry_date)); add('Issued by', b.issuance && b.issuance.issuer);
    for (const k of ['nationality', 'place_of_birth', 'sex', 'region', 'licence_classes']) add(LABELS[k], d[k]);
    out.append(h('div', { class: 'card docview' }, h('div', { class: 'head' },
      d.photo && d.photo.startsWith('data:image/') ? h('img', { src: d.photo, alt: 'Photo on the document' }) : null,
      h('div', {}, h('div', { class: 'kind' }, (DOC[d.doc_type] || {}).name || 'Document'), h('div', { class: 'nm' }, `${d.given_names || ''} ${d.family_name || ''}`.trim()), h('div', { class: 'num' }, num))), dl));
    if (b.derived) out.append(h('div', { class: 'card pad' }, h('h3', {}, 'Age check'),
      h('p', { class: 'muted' }, 'Worked out from the signed date of birth.'),
      h('div', { class: 'row' }, ...[['age_over_18', '18+'], ['age_over_19', '19+'], ['age_over_21', '21+']].map(([k, l]) =>
        h('span', { class: 'chip ' + (b.derived[k] ? 'ok' : 'bad') }, icon(b.derived[k] ? 'check' : 'x'), l)))));
  }
  if (b.warnings && b.warnings.length) out.append(h('div', { class: 'msg warn' }, icon('alert'), h('div', {}, b.warnings.map(w => h('div', {}, w.message || w.code || String(w))))));
  const order = Object.keys(CHECKS).concat(Object.keys(b.checks || {}).filter(k => !(k in CHECKS)));
  const ul = h('ul', { class: 'checks' }, order.filter(k => k in (b.checks || {})).map(k => {
    const s = b.checks[k];
    return h('li', {}, icon(s === 'pass' ? 'check' : s === 'fail' ? 'x' : 'info'), h('span', {}, CHECKS[k] || k), h('span', { class: 'st ' + s }, STATE[s] || s));
  }));
  out.append(h('div', { class: 'card pad' }, h('details', {}, h('summary', {}, 'Technical checks'), ul,
    h('p', { class: 'small muted' }, 'Checked ' + (b.checked_at ? new Date(b.checked_at).toLocaleString() : 'just now') +
      (b.issuance && b.issuance.timestamp_authority ? '. Time stamp by ' + b.issuance.timestamp_authority + '.' : '.')))));
  if (onAgain) out.append(againBtn(onAgain));
  return out;
}
const againBtn = fn => h('button', { type: 'button', class: 'btn big block', onclick: fn }, icon('scan'), 'Check another document');

async function verifyFile(file) {
  const head = new Uint8Array(await file.slice(0, 5).arrayBuffer());
  if (String.fromCharCode(...head) === '%PDF-') { const fd = new FormData(); fd.append('file', file); return form('/api/v1/verify/pdf', fd); }
  try { const c = await decodeImageFile(file); if (c) return post('/api/v1/verify/qr', qrToVerifyBody(c)); } catch { /* the server will try */ }
  const fd = new FormData(); fd.append('image', file); return form('/api/v1/verify/qr', fd);
}

export function viewHome(root, { autoScan = false } = {}) {
  const result = h('div', { id: 'vresult', 'aria-live': 'polite' });
  const intro = h('div', {});
  const fileIn = h('input', { type: 'file', accept: 'application/pdf,image/*', class: 'vh', id: 'vfile', 'aria-label': 'Choose a PDF or a QR picture' });
  const link = h('input', { type: 'text', id: 'vlink', placeholder: 'Paste a verification link', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': 'Verification link' });

  async function show(promise) {
    mount(result, h('div', { class: 'loading', role: 'status' }, h('div', { class: 'spinner' }), 'Checking the signature...'));
    intro.hidden = true;
    const r = await promise;
    mount(result, renderResult(r, { onAgain: reset }));
    result.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function reset() { mount(result); intro.hidden = false; fileIn.value = ''; link.value = ''; window.scrollTo({ top: 0, behavior: 'smooth' }); }
  async function scan() {
    const c = await scanWithCamera(); if (!c) return;
    show(post('/api/v1/verify/qr', qrToVerifyBody(c)));
  }
  fileIn.addEventListener('change', () => { if (fileIn.files[0]) show(verifyFile(fileIn.files[0])); });
  const drop = h('label', { class: 'drop', for: 'vfile' }, icon('upload', 'lg'), h('div', {}, h('strong', {}, 'Choose a PDF or a QR picture'), h('div', { class: 'small' }, 'or drop it here')));
  ['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => { const f = e.dataTransfer.files[0]; if (f) show(verifyFile(f)); });
  const checkLink = () => { const t = link.value.trim(); if (!t) { toast('Paste a link first.', 'err'); return; } show(post('/api/v1/verify/qr', { jws: t })); };
  link.addEventListener('keydown', e => { if (e.key === 'Enter') checkLink(); });

  intro.append(
    h('section', { class: 'hero' }, h('h1', {}, 'Check a document in seconds'),
      h('p', {}, 'Scan the QR code on a driver\u2019s licence, passport, ID or health card to see if it is genuine, unchanged and still valid.'),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'btn big', id: 'scanBtn', onclick: scan }, icon('scan'), 'Scan a QR code'),
        h('label', { class: 'btn big sec', for: 'vfile', tabindex: '0', role: 'button', onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileIn.click(); } } }, icon('upload'), 'Upload a file'))),
    h('div', { class: 'cols two' },
      h('div', { class: 'card pad' }, h('h3', {}, 'Have the file?'), drop),
      h('div', { class: 'card pad' }, h('h3', {}, 'Have a link?'), h('p', { class: 'muted small' }, 'Paste the link from the QR code.'),
        h('div', { class: 'row' }, h('div', { class: 'grow' }, link), busyButton('Check', checkLink, 'btn')))),
    h('h2', { class: 'center' }, 'How it works'),
    h('div', { class: 'steps' },
      step(1, 'Scan', 'Use your phone camera app, or the Scan button here. Nothing is installed.'),
      step(2, 'We check', 'The digital signature, the independent time stamp, the expiry date and the cancelled list.'),
      step(3, 'You see the answer', 'Green means genuine and unchanged. Red means do not accept it.')),
    h('div', { class: 'card pad' }, h('h3', {}, 'Have your own documents?'),
      h('p', { class: 'muted' }, 'Sign in to keep them in your wallet, show a QR code, and download the signed PDF.'),
      h('div', { class: 'row' }, h('a', { class: 'btn', href: '#/signin' }, icon('user'), 'Sign in'), h('a', { class: 'btn sec', href: '#/activate' }, icon('key'), 'I have an activation code'))));
  intro.append(fileIn);
  mount(root, intro, result);
  if (autoScan) setTimeout(scan, 50);
}
const step = (n, t, d) => h('div', { class: 'card step' }, h('div', { class: 'n' }, n), h('h3', {}, t), h('p', { class: 'muted' }, d));
