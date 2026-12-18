// Staff area: dashboard, issuing documents (step by step), finding and revoking them.
import { h, icon, mount, busyButton, loading, msg, toast, confirmDialog, copyText, DOC, fmtDate } from './dom.js';
import { api, post, form, friendly, session } from './api.js';
import { scanWithCamera, docIdFromQr } from './scan.js';

export function viewStaffHome(root) {
  const officer = session.role === 'officer';
  const tile = (href, ic, t, d) => h('a', { class: 'tile', href }, icon(ic), h('b', {}, t), h('span', {}, d));
  mount(root, h('h1', {}, officer ? 'Officer desk' : 'Administration'),
    h('p', { class: 'muted' }, 'Signed in as ' + session.username + '.'),
    h('div', { class: 'tiles' },
      officer ? [tile('#/staff/issue', 'plus', 'Issue a document', 'Sign a new licence, passport, ID or health card'),
        tile('#/staff/find', 'search', 'Find or revoke', 'Scan a QR code or pick a recent document')] : null,
      !officer ? [tile('#/staff/people', 'users', 'People', 'Create staff, reset codes, switch accounts off'),
        tile('#/staff/audit', 'list', 'Audit trail', 'Search and verify the tamper-proof log'),
        tile('#/staff/keys', 'key', 'Signing keys', 'Rotate the key that signs documents')] : null,
      tile('#/account', 'lock', 'My security keys', 'Your own key pairs')));
}

/* ------------------------------------------------------------------ issue */
const EYES = ['BLK', 'BLU', 'BRN', 'GRY', 'GRN', 'HAZ', 'MAR', 'PNK', 'DIC', 'UNK'];
const EYE_NAMES = { BLK: 'Black', BLU: 'Blue', BRN: 'Brown', GRY: 'Grey', GRN: 'Green', HAZ: 'Hazel', MAR: 'Maroon', PNK: 'Pink', DIC: 'Dichromatic', UNK: 'Unknown' };
const CONDS = { CORRECTIVE_LENSES: 'Corrective lenses', HEARING_AID: 'Hearing aid', AUTOMATIC_ONLY: 'Automatic only', DAYLIGHT_ONLY: 'Daylight only', PROSTHETIC: 'Prosthetic' };
const NEEDS_ADDRESS = ['DRIVERS_LICENCE', 'NATIONAL_ID'];

export async function viewIssue(root, { go, holderId } = {}) {
  const st = { type: null, v: {}, conds: new Set(), photo: null, photoUrl: null, holder: holderId || '' };
  const body = h('div', {});
  const steps = ['Type', 'Details', 'Photo', 'Review'];
  let cur = 0;
  const bar = () => h('ol', { class: 'stepper', 'aria-label': 'Progress' }, steps.map((s, i) => h('li', { class: i === cur ? 'on' : i < cur ? 'done' : '', 'aria-current': i === cur ? 'step' : null }, (i + 1) + '. ' + s)));
  const draw = (...kids) => { mount(root, h('a', { class: 'crumb', href: '#/staff' }, icon('back'), 'Officer desk'), h('h1', {}, 'Issue a document'), bar(), ...kids); window.scrollTo({ top: 0 }); };
  const field = (id, label, opts = {}) => {
    const inp = opts.select ? h('select', { id }, opts.select.map(([v, t]) => h('option', { value: v }, t)))
      : h('input', { id, type: opts.type || 'text', autocomplete: 'off', maxlength: opts.max || '100', inputmode: opts.mode, placeholder: opts.ph, autocapitalize: opts.cap });
    inp.value = st.v[id] || ''; inp.addEventListener('input', () => { st.v[id] = inp.value; inp.removeAttribute('aria-invalid'); });
    if (opts.select && !st.v[id]) st.v[id] = inp.value;
    return h('div', { class: 'field' + (opts.full ? ' full' : '') }, h('label', { for: id }, label + (opts.req ? ' *' : '')), inp, opts.hint ? h('div', { class: 'hint' }, opts.hint) : null);
  };

  function stepType() {
    cur = 0;
    const btns = Object.entries(DOC).map(([code, m]) => h('button', { type: 'button', 'aria-pressed': String(st.type === code), onclick: () => { st.type = code; stepDetails(); } }, icon(m.icon), m.name));
    draw(h('div', { class: 'card pad stack' }, h('h2', {}, 'What are you issuing?'), h('div', { class: 'typepick' }, btns),
      holderId ? msg('info', 'This will be added to the same holder account as the document you just issued.') : null));
  }

  function stepDetails() {
    cur = 1; const t = st.type;
    const f = h('div', { class: 'grid2' },
      field('given_names', 'Given names', { req: true }), field('family_name', 'Family name', { req: true }),
      field('date_of_birth', 'Date of birth', { req: true, type: 'date' }),
      t === 'PASSPORT' ? field('sex', 'Sex', { req: true, select: [['', 'Choose...'], ['F', 'Female'], ['M', 'Male'], ['X', 'Another / unspecified']] })
        : t !== 'HEALTH_CARD' ? field('sex', 'Sex (optional)', { select: [['', 'Not stated'], ['F', 'Female'], ['M', 'Male'], ['X', 'Another / unspecified']] }) : null,
      t === 'DRIVERS_LICENCE' ? field('classes', 'Licence classes', { req: true, ph: 'G, M', hint: 'Separate several with commas.', full: true }) : null,
      t === 'PASSPORT' ? [field('nationality', 'Nationality (2-letter country code)', { req: true, max: '2', ph: 'CA', cap: 'characters' }), field('place_of_birth', 'Place of birth', { req: true })] : null,
      t === 'HEALTH_CARD' ? field('region', 'Province or region', { req: true, full: true }) : null,
      NEEDS_ADDRESS.includes(t) ? [field('street', 'Street address', { req: true, full: true }), field('city', 'City', { req: true }), field('reg', 'Province or region', { req: true }),
        field('postal', 'Postal code', { req: true }), field('country', 'Country (2-letter code)', { req: true, max: '2', ph: 'CA', cap: 'characters' })] : null,
      t === 'DRIVERS_LICENCE' ? [field('eye', 'Eye colour', { select: [['', 'Not stated'], ...EYES.map(e => [e, EYE_NAMES[e]])] }), field('height', 'Height in cm', { type: 'number', mode: 'numeric', max: '3' })] : null);
    const conds = t === 'DRIVERS_LICENCE' ? h('fieldset', { class: 'full' }, h('legend', { class: 'small muted' }, 'Conditions (optional)'),
      Object.entries(CONDS).map(([k, l]) => h('div', { class: 'check' }, (() => { const c = h('input', { type: 'checkbox', id: 'c_' + k }); c.checked = st.conds.has(k); c.addEventListener('change', () => c.checked ? st.conds.add(k) : st.conds.delete(k)); return c; })(), h('label', { for: 'c_' + k }, l)))) : null;
    const adv = h('details', {}, h('summary', {}, 'More options'),
      h('div', { class: 'grid2' }, field('issue_date', 'Issue date (default: today)', { type: 'date' }), field('expiry_date', 'Expiry date (default by type)', { type: 'date' }),
        h('div', { class: 'field full' }, h('label', { for: 'holder' }, 'Add to an existing holder (holder id)'), (() => { const i = h('input', { id: 'holder', type: 'text', autocomplete: 'off', value: st.holder }); i.addEventListener('input', () => { st.holder = i.value.trim(); }); return i; })(),
          h('div', { class: 'hint' }, 'Leave empty for a new holder. Fill it in to give the same person another document.'))));
    const err = h('div', { 'aria-live': 'polite' });
    const next = () => {
      const need = { given_names: 'given names', family_name: 'family name', date_of_birth: 'date of birth' };
      if (t === 'DRIVERS_LICENCE') need.classes = 'licence classes';
      if (t === 'PASSPORT') Object.assign(need, { sex: 'sex', nationality: 'nationality', place_of_birth: 'place of birth' });
      if (t === 'HEALTH_CARD') need.region = 'province or region';
      if (NEEDS_ADDRESS.includes(t)) Object.assign(need, { street: 'street address', city: 'city', reg: 'province or region', postal: 'postal code', country: 'country' });
      for (const [k, n] of Object.entries(need)) if (!(st.v[k] || '').trim()) { mount(err, msg('err', 'Please fill in the ' + n + '.')); const el = document.getElementById(k); if (el) { el.setAttribute('aria-invalid', 'true'); el.focus(); } return; }
      if ((st.v.nationality && !/^[A-Za-z]{2}$/.test(st.v.nationality)) || (st.v.country && !/^[A-Za-z]{2}$/.test(st.v.country))) { mount(err, msg('err', 'Country codes are 2 letters, for example CA.')); return; }
      stepPhoto();
    };
    draw(h('div', { class: 'card pad stack' }, h('h2', {}, DOC[t].name + ': details'), f, conds, adv, err,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec', onclick: stepType }, icon('back'), 'Back'), h('button', { type: 'button', class: 'btn grow', onclick: next }, 'Next: photo'))));
  }

  function stepPhoto() {
    cur = 2;
    const img = h('img', { alt: 'Photo preview', width: '96', height: '128' }); if (st.photoUrl) img.src = st.photoUrl;
    const set = blob => { st.photo = blob; if (st.photoUrl) URL.revokeObjectURL(st.photoUrl); st.photoUrl = URL.createObjectURL(blob); img.src = st.photoUrl; img.hidden = false; err.replaceChildren(); };
    const cam = h('input', { type: 'file', accept: 'image/*', capture: 'user', class: 'vh', id: 'pcam', 'aria-label': 'Take a photo' });
    const lib = h('input', { type: 'file', accept: 'image/jpeg,image/png', class: 'vh', id: 'pfile', 'aria-label': 'Choose a photo file' });
    [cam, lib].forEach(i => i.addEventListener('change', () => { const f = i.files[0]; if (!f) return; if (f.size > 2 * 1024 * 1024) { mount(err, msg('err', 'That photo is larger than 2 MB. Choose a smaller one.')); return; } set(f); }));
    const sample = () => { const c = h('canvas', { width: 300, height: 400 }); const g = c.getContext('2d');
      g.fillStyle = '#c8d2e1'; g.fillRect(0, 0, 300, 400); g.fillStyle = '#96786a'; g.beginPath(); g.ellipse(150, 140, 60, 75, 0, 0, 7); g.fill();
      g.fillStyle = '#3c5078'; g.fillRect(60, 230, 180, 170); g.fillStyle = '#780000'; g.font = '16px sans-serif'; g.fillText('SPECIMEN PHOTO', 80, 28);
      c.toBlob(b => set(b), 'image/jpeg', 0.9); };
    const err = h('div', { 'aria-live': 'polite' });
    if (!st.photo) img.hidden = true;
    draw(h('div', { class: 'card pad stack' }, h('h2', {}, 'Photo of the holder'),
      h('p', { class: 'muted' }, 'A clear, front-facing photo (JPEG or PNG, up to 2 MB). On a phone you can take it now.'),
      h('div', { class: 'photo' }, img, h('div', { class: 'stack' },
        h('label', { class: 'btn', for: 'pcam', role: 'button', tabindex: '0', onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); cam.click(); } } }, icon('camera'), 'Take a photo'),
        h('label', { class: 'btn sec', for: 'pfile', role: 'button', tabindex: '0', onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); lib.click(); } } }, icon('upload'), 'Choose a file'),
        h('button', { type: 'button', class: 'btn ghost sm', onclick: sample }, 'Use a sample photo (demo)'), cam, lib)), err,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec', onclick: stepDetails }, icon('back'), 'Back'),
        h('button', { type: 'button', class: 'btn grow', onclick: () => { if (!st.photo) { mount(err, msg('err', 'Add a photo first.')); return; } stepReview(); } }, 'Next: review'))));
  }

  function buildData() {
    const v = Object.fromEntries(Object.entries(st.v).map(([k, x]) => [k, (x || '').trim()])); const t = st.type;
    const d = { family_name: v.family_name, given_names: v.given_names, date_of_birth: v.date_of_birth };
    const addr = () => ({ street: v.street, city: v.city, region: v.reg, postal_code: v.postal, country: v.country.toUpperCase() });
    if (t === 'DRIVERS_LICENCE') { d.licence_classes = v.classes.split(',').map(s => s.trim()).filter(Boolean); d.address = addr(); if (v.eye) d.eye_colour = v.eye; if (v.height) d.height_cm = parseInt(v.height, 10); if (st.conds.size) d.conditions = [...st.conds]; }
    if (t === 'NATIONAL_ID') d.address = addr();
    if (t === 'PASSPORT') { d.nationality = v.nationality.toUpperCase(); d.place_of_birth = v.place_of_birth; }
    if (t === 'HEALTH_CARD') d.region = v.region;
    if (v.sex && t !== 'HEALTH_CARD') d.sex = v.sex;
    if (v.issue_date) d.issue_date = v.issue_date; if (v.expiry_date) d.expiry_date = v.expiry_date;
    if (st.holder) d.holder_id = st.holder;
    return d;
  }

  function stepReview() {
    cur = 3; const d = buildData(); const err = h('div', { 'aria-live': 'polite' });
    const dl = h('dl', { class: 'dl' }); const add = (k, v) => { if (v) dl.append(h('dt', {}, k), h('dd', {}, String(v))); };
    add('Document', DOC[st.type].name); add('Name', d.given_names + ' ' + d.family_name); add('Date of birth', fmtDate(d.date_of_birth));
    add('Sex', d.sex); add('Classes', d.licence_classes && d.licence_classes.join(', ')); add('Nationality', d.nationality); add('Place of birth', d.place_of_birth);
    add('Region', d.region); if (d.address) add('Address', `${d.address.street}, ${d.address.city}, ${d.address.region} ${d.address.postal_code}, ${d.address.country}`);
    add('Adds to holder', d.holder_id ? d.holder_id.slice(0, 8) + '...' : 'New holder account');
    const issue = async () => {
      mount(err);
      const fd = new FormData(); fd.append('doc_type', st.type); fd.append('data', JSON.stringify(d)); fd.append('photo', st.photo, 'photo.jpg');
      const r = await form('/api/v1/issuer/documents', fd);
      if (!r.ok) { mount(err, msg('err', friendly(r, 'issue documents'))); return; }
      done(r.body, d);
    };
    draw(h('div', { class: 'card pad stack' }, h('h2', {}, 'Check before signing'),
      h('div', { class: 'photo' }, h('img', { src: st.photoUrl, alt: 'Holder photo', width: '96', height: '128' }), dl),
      msg('warn', 'Signing is permanent. If something is wrong later you can only revoke the document and issue a new one.'), err,
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec', onclick: stepPhoto }, icon('back'), 'Back'), busyButton('Sign and issue', issue, 'btn grow big', 'shieldok'))));
  }

  function done(b, d) {
    const name = d.given_names + ' ' + d.family_name;
    document.querySelectorAll('.slip').forEach(x => x.remove());
    const site = location.origin;
    if (b.activation_code) document.body.append(h('div', { class: 'slip' }, h('h1', {}, 'Your ' + DOC[b.doc_type].name.toLowerCase() + ' is ready'),
      h('p', {}, 'For: ' + name), h('p', {}, 'Use this one-time code to create your login. Keep it private.'), h('div', { class: 'code' }, b.activation_code),
      h('ol', {}, h('li', {}, 'Open ' + site + '/#/activate'), h('li', {}, 'Type the code above and choose your own username and password.'), h('li', {}, 'Your document and its QR code will be in your wallet.')),
      h('p', {}, 'SPECIMEN / DEMO service.')));
    mount(root, h('a', { class: 'crumb', href: '#/staff' }, icon('back'), 'Officer desk'),
      h('div', { class: 'card pad stack' }, h('div', { class: 'verdict ok' }, icon('shieldok'), h('div', {}, h('h2', {}, DOC[b.doc_type].name + ' issued'), h('p', {}, name + ' \u00b7 ' + b.document_number))),
        b.activation_code ? [h('h3', {}, 'Give this code to the holder'), h('div', { class: 'code', id: 'actcode' }, b.activation_code),
          h('p', { class: 'muted' }, 'It is shown only once and works once. The holder uses it at ' + location.host + ' to create a login.'),
          h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn grow', onclick: () => copyText(b.activation_code) }, icon('link'), 'Copy code'),
            h('button', { type: 'button', class: 'btn sec grow', onclick: () => window.print() }, icon('printer'), 'Print handover slip'))]
          : msg('info', 'Added to the holder\u2019s existing account. They will see it the next time they open their wallet.'),
        h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec grow', onclick: () => go('#/staff/issue?holder=' + b.holder_id) }, icon('plus'), 'Issue another for this person'),
          h('a', { class: 'btn ghost grow', href: '#/staff/find/' + b.doc_id }, icon('search'), 'View this document'))));
  }
  stepType();
}

/* ------------------------------------------------------------------ find / revoke */
const REASONS = [['LOST', 'Lost'], ['STOLEN', 'Stolen'], ['SUSPENDED', 'Suspended'], ['DATA_ERROR', 'Printed with a mistake'], ['SUPERSEDED', 'Replaced by a newer one']];

export async function viewFind(root, id, { go } = {}) {
  if (!id) return viewFindStart(root, go);
  mount(root, h('a', { class: 'crumb', href: '#/staff/find' }, icon('back'), 'Find a document'), loading());
  const r = await api('/api/v1/issuer/licences/' + encodeURIComponent(id));
  const back = h('a', { class: 'crumb', href: '#/staff/find' }, icon('back'), 'Find a document');
  if (!r.ok) { mount(root, back, msg('err', r.status === 404 ? 'No document with that reference was found.' : friendly(r))); return; }
  const m = r.body; const out = h('div', { 'aria-live': 'polite' });
  const dl = h('dl', { class: 'dl' }, h('dt', {}, 'Type'), h('dd', {}, (DOC[m.doc_type] || {}).name || m.doc_type), h('dt', {}, 'Status'),
    h('dd', {}, m.status === 'ACTIVE' ? 'Active' : 'Revoked' + (m.revoke_reason ? ' (' + m.revoke_reason.toLowerCase().replace('_', ' ') + ')' : '')),
    h('dt', {}, 'Issued'), h('dd', {}, fmtDate(m.issued_at)), h('dt', {}, 'Expires'), h('dd', {}, fmtDate(m.expires_at)),
    h('dt', {}, 'Reference'), h('dd', { class: 'mono small' }, m.doc_id), h('dt', {}, 'Holder id'), h('dd', { class: 'mono small' }, m.holder_id));
  const reason = h('select', { id: 'rr', 'aria-label': 'Reason' }, REASONS.map(([v, t]) => h('option', { value: v }, t)));
  const revoke = async () => {
    if (!await confirmDialog({ title: 'Revoke this document?', body: 'Anyone who checks it from now on will see REVOKED. This cannot be undone.', confirm: 'Revoke it', danger: true })) return;
    const x = await post('/api/v1/issuer/licences/' + encodeURIComponent(id) + '/revoke', { reason: reason.value });
    if (!x.ok) { mount(out, msg('err', friendly(x, 'revoke documents'))); return; }
    toast('Document revoked', 'ok'); viewFind(root, id, { go });
  };
  const reissue = async () => {
    const x = await post('/api/v1/issuer/licences/' + encodeURIComponent(id) + '/activation-code', {});
    if (!x.ok) { mount(out, msg('err', friendly(x, 'make a new code'))); return; }
    mount(out, h('div', { class: 'stack' }, msg('ok', 'New code made. Older unused codes no longer work.'), h('div', { class: 'code' }, x.body.activation_code),
      h('button', { type: 'button', class: 'btn sec block', onclick: () => copyText(x.body.activation_code) }, icon('link'), 'Copy code')));
  };
  mount(root, back, h('div', { class: 'card pad stack' }, h('h1', {}, 'Document'), m.status === 'ACTIVE' ? h('span', { class: 'chip ok' }, icon('check'), 'Active') : h('span', { class: 'chip bad' }, icon('ban'), 'Revoked'), dl,
    h('div', { class: 'row' }, h('button', { type: 'button', class: 'btn sec grow', onclick: () => go('#/staff/issue?holder=' + m.holder_id) }, icon('plus'), 'Issue another for this person'),
      busyButton('New activation code', reissue, 'btn sec grow', 'key')), out),
    m.status === 'ACTIVE' ? h('div', { class: 'card pad stack' }, h('h2', {}, 'Revoke'), h('p', { class: 'muted' }, 'Use this if the document is lost, stolen or was issued by mistake.'),
      h('label', { for: 'rr' }, 'Reason'), reason, busyButton('Revoke this document', revoke, 'btn dangerline block', 'ban')) : null);
}

async function viewFindStart(root, go) {
  const idIn = h('input', { id: 'fid', type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'Reference (36 characters)', 'aria-label': 'Document reference' });
  const open = () => { const v = idIn.value.trim(); if (v) go('#/staff/find/' + encodeURIComponent(v)); };
  idIn.addEventListener('keydown', e => { if (e.key === 'Enter') open(); });
  const recent = h('div', {}, loading('Loading recent documents...'));
  mount(root, h('a', { class: 'crumb', href: '#/staff' }, icon('back'), 'Officer desk'), h('h1', {}, 'Find or revoke'),
    h('div', { class: 'card pad stack' }, h('h2', {}, 'Scan the document\u2019s QR code'), h('p', { class: 'muted' }, 'The quickest way: scan the QR code on the holder\u2019s document.'),
      h('button', { type: 'button', class: 'btn big block', onclick: async () => {
        const c = await scanWithCamera({ title: 'Scan the holder\u2019s QR code' }); if (!c) return;
        const id = docIdFromQr(c); if (id) go('#/staff/find/' + id); else toast('That QR code is not one of ours.', 'err'); } }, icon('scan'), 'Scan QR code'),
      h('label', { for: 'fid' }, 'Or type the reference'), h('div', { class: 'row' }, h('div', { class: 'grow' }, idIn), h('button', { type: 'button', class: 'btn', onclick: open }, 'Open'))),
    h('div', { class: 'card pad' }, h('h2', {}, 'Recently issued by you'), recent));
  const r = await api('/api/v1/issuer/documents?limit=25');
  if (!r.ok) { mount(recent, msg('err', friendly(r))); return; }
  if (!r.body.documents.length) { mount(recent, h('p', { class: 'muted' }, 'Nothing issued yet.')); return; }
  mount(recent, h('ul', { class: 'list' }, r.body.documents.map(d => h('li', {}, icon((DOC[d.doc_type] || { icon: 'file' }).icon),
    h('a', { class: 'grow', href: '#/staff/find/' + d.doc_id }, h('div', { class: 'ttl' }, (DOC[d.doc_type] || {}).name || d.doc_type), h('div', { class: 'small muted' }, 'Issued ' + fmtDate(d.issued_at) + ' \u00b7 ' + d.doc_id.slice(0, 8))),
    h('span', { class: 'chip ' + (d.status === 'ACTIVE' ? 'ok' : 'bad') }, d.status === 'ACTIVE' ? 'Active' : 'Revoked')))));
}
