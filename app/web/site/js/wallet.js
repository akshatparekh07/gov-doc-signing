// Holder wallet: the person's own documents as cards, each with a QR code anyone can scan to check it.
import { h, icon, mount, busyButton, loading, msg, toast, DOC, fmtDate, daysUntil, download, copyText } from './dom.js';
import { api, friendly, session } from './api.js';
import { renderResult } from './verify.js';
import { decodeImageFile } from './scan.js';
import { form } from './api.js';

const objUrl = blob => URL.createObjectURL(blob);

function expiryChip(d) {
  if (d.status !== 'ACTIVE') return h('span', { class: 'chip bad' }, icon('ban'), 'Revoked');
  const n = daysUntil(d.expires_at);
  if (n != null && n < 0) return h('span', { class: 'chip warn' }, icon('clock'), 'Expired');
  if (n != null && n <= 60) return h('span', { class: 'chip warn' }, icon('clock'), n + ' days left');
  return h('span', { class: 'chip' }, icon('check'), 'Active');
}

function cardFor(d, link) {
  const meta = DOC[d.doc_type] || { name: 'Document', icon: 'file' };
  const ph = h('div', { class: 'ph' });
  const tag = link ? 'a' : 'div';
  const c = h(tag, { class: 'dcard t-' + d.doc_type, href: link ? '#/wallet/' + d.doc_id : null, 'aria-label': meta.name + (d.holder_name ? ' for ' + d.holder_name : '') },
    h('div', { class: 'top' }, icon(meta.icon), meta.name),
    h('div', { class: 'who' }, ph, h('div', {}, h('div', { class: 'nm' }, d.holder_name || 'Document holder'), h('div', { class: 'num' }, d.document_number || ''))),
    h('div', { class: 'foot2' }, h('span', {}, 'Expires ' + fmtDate(d.expires_at)), expiryChip(d)));
  api('/api/v1/holder/documents/' + encodeURIComponent(d.doc_id) + '/photo').then(r => {
    if (r.ok) { const img = h('img', { src: objUrl(r.body), alt: '' }); ph.replaceWith(img); }
  });
  return c;
}

export async function viewWallet(root) {
  mount(root, h('h1', {}, 'My documents'), h('div', { class: 'wallet' }, h('div', { class: 'skel' }), h('div', { class: 'skel' })));
  const r = await api('/api/v1/holder/documents');
  if (!r.ok) { mount(root, h('h1', {}, 'My documents'), msg('err', friendly(r, 'see your documents'))); return; }
  const docs = r.body.documents;
  if (!docs.length) {
    mount(root, h('h1', {}, 'My documents'), h('div', { class: 'card empty' }, icon('wallet'), h('h2', {}, 'No documents yet'),
      h('p', {}, 'When the office issues you a document, it appears here.')));
    return;
  }
  mount(root, h('h1', {}, 'My documents'), h('p', { class: 'muted' }, 'Tap a card to show its QR code or download the signed PDF.'),
    h('div', { class: 'wallet' }, docs.map(d => cardFor(d, true))),
    h('div', { class: 'card pad' }, h('h3', {}, 'Need another document added?'),
      h('p', { class: 'muted' }, 'Ask the office. New documents are added to this same account, no new login needed.')));
}

export async function viewDocument(root, id) {
  mount(root, h('a', { class: 'crumb', href: '#/wallet' }, icon('back'), 'My documents'), loading());
  const lr = await api('/api/v1/holder/documents');
  const d = lr.ok && lr.body.documents.find(x => x.doc_id === id);
  if (!d) { mount(root, h('a', { class: 'crumb', href: '#/wallet' }, icon('back'), 'My documents'), msg('err', lr.ok ? 'We could not find that document.' : friendly(lr))); return; }
  const meta = DOC[d.doc_type] || { name: 'Document' };
  const qrImg = h('img', { alt: 'QR code. Anyone can scan it to check this ' + meta.name.toLowerCase() + '.', width: '340', height: '340' });
  const qrBox = h('div', { class: 'qrbox' }, h('div', { class: 'skel' }));
  const result = h('div', { 'aria-live': 'polite' });
  let qrBlob = null, linkText = null;
  const q = api('/api/v1/holder/documents/' + encodeURIComponent(id) + '/qr');
  q.then(async r => {
    if (!r.ok) { mount(qrBox, msg('err', friendly(r, 'make the QR code'))); return; }
    qrBlob = r.body; qrImg.src = objUrl(qrBlob); mount(qrBox, qrImg);
    try { const c = await decodeImageFile(qrBlob); linkText = c && c.data && /^https?:/i.test(c.data) ? c.data : null; } catch { /* sharing falls back to the picture */ }
  });
  const pdf = async () => { const r = await api('/api/v1/holder/documents/' + encodeURIComponent(id) + '/pdf'); if (!r.ok) { toast(friendly(r, 'download that'), 'err'); return null; } return r.body; };
  const act = (label, ic, fn, cls = 'btn sec') => busyButton(label, fn, cls, ic);
  const full = () => {
    if (!qrBlob) return;
    const ov = h('div', { class: 'qrfull', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'QR code, full screen' },
      h('img', { src: qrImg.src, alt: 'QR code' }), h('button', { type: 'button', class: 'btn', onclick: close }, icon('x'), 'Close'));
    const onKey = e => { if (e.key === 'Escape') close(); };
    function close() { ov.remove(); document.removeEventListener('keydown', onKey); }
    document.addEventListener('keydown', onKey); document.body.append(ov); ov.querySelector('button').focus();
  };
  const share = async () => {
    if (!qrBlob) return;
    try {
      const file = new File([qrBlob], 'document-qr.png', { type: 'image/png' });
      if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], title: meta.name + ' check', text: linkText || '' }); return; }
      if (navigator.share && linkText) { await navigator.share({ title: meta.name + ' check', url: linkText }); return; }
    } catch (e) { if (e && e.name === 'AbortError') return; }
    if (linkText) copyText(linkText); else toast('Sharing is not available here. Use Download QR image.', 'err');
  };
  const checkNow = async () => {
    const blob = await pdf(); if (!blob) return;
    mount(result, loading('Checking your document...'));
    const fd = new FormData(); fd.append('file', blob, 'document.pdf');
    const r = await form('/api/v1/verify/pdf', fd);
    mount(result, renderResult(r)); result.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };
  mount(root, h('a', { class: 'crumb', href: '#/wallet' }, icon('back'), 'My documents'),
    h('div', { class: 'cols side' },
      h('div', { class: 'stack' }, cardFor(d, false),
        h('div', { class: 'card pad' }, h('dl', { class: 'dl' }, h('dt', {}, 'Status'), h('dd', {}, d.status === 'ACTIVE' ? 'Active' : 'Revoked'),
          h('dt', {}, 'Issued'), h('dd', {}, fmtDate(d.issued_at)), h('dt', {}, 'Expires'), h('dd', {}, fmtDate(d.expires_at)),
          h('dt', {}, 'Reference'), h('dd', { class: 'mono small' }, d.doc_id.slice(0, 8))))),
      h('div', { class: 'stack' },
        h('div', { class: 'card pad stack' }, h('h2', {}, 'Show this QR code'),
          h('p', { class: 'muted' }, 'Anyone can scan it with a phone camera to check that your document is genuine. They see your name, photo and number, not your address.'),
          qrBox,
          h('div', { class: 'actions' },
            h('button', { type: 'button', class: 'btn full', onclick: full }, icon('scan'), 'Show full screen'),
            act('Share', 'share', share), act('Copy link', 'link', async () => { if (linkText) await copyText(linkText); else toast('Link not ready yet', 'err'); }),
            act('QR image', 'download', async () => { if (qrBlob) download(qrBlob, 'document-qr.png'); }),
            act('PDF', 'file', async () => { const b = await pdf(); if (b) { download(b, (meta.name.replace(/\W+/g, '-')) + '-' + id.slice(0, 8) + '.pdf'); toast('PDF downloaded', 'ok'); } }, 'btn sec'))),
        h('div', { class: 'card pad' }, h('h3', {}, 'Is my own copy still good?'),
          h('p', { class: 'muted' }, 'Run the same check a stranger would run on your PDF.'),
          busyButton('Check my document now', checkNow, 'btn block', 'shieldok')),
        result)));
}
export { session };
