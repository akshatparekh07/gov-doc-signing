// QR scanning in the browser (camera or picture). Nothing is uploaded until a QR is actually found.
import { h, icon, $, b64u } from './dom.js';

const jsQR = (...a) => window.jsQR(...a);

/* A QR can hold a verification link, signed text (eyJ...), or the compact binary credential. */
export function qrToVerifyBody(c) {
  const t = (c.data || '').trim();
  if (/^https?:\/\//i.test(t) || (t.startsWith('eyJ') && t.split('.').length === 3)) return { jws: t };
  return { qr_base64: b64u(Uint8Array.from(c.binaryData || [])) };
}
/* the document id inside one of OUR verification links: https://host/v/<doc_id>.<mac> */
export function docIdFromQr(c) {
  const m = /\/v\/([0-9a-f-]{36})\.[A-Za-z0-9_-]+/i.exec((c && c.data) || '');
  return m ? m[1] : null;
}

export async function decodeImageFile(file) {
  const bmp = await createImageBitmap(file);
  for (const sc of [1, 0.5, 2, 0.35, 1.5]) {
    const w = Math.round(bmp.width * sc), ht = Math.round(bmp.height * sc);
    if (w < 80 || ht < 80 || w * ht > 36e6) continue;
    const cv = document.createElement('canvas'); cv.width = w; cv.height = ht;
    const cx = cv.getContext('2d', { willReadFrequently: true });
    cx.fillStyle = '#fff'; cx.fillRect(0, 0, w, ht); cx.drawImage(bmp, 0, 0, w, ht);
    const im = cx.getImageData(0, 0, w, ht);
    const c = jsQR(im.data, w, ht, { inversionAttempts: 'attemptBoth' });
    if (c && (c.data || (c.binaryData && c.binaryData.length > 20))) return c;
  }
  return null;
}

/* Full-screen camera scanner. Resolves with the decoded QR, or null if the person cancels. */
export function scanWithCamera({ title = 'Point the camera at the QR code', allowPicture = true } = {}) {
  return new Promise(resolve => {
    const prev = document.activeElement;
    let stream = null, timer = null, busy = false, finished = false;
    const video = h('video', { playsinline: true, muted: true, autoplay: true, 'aria-label': 'Camera view' });
    const canvas = document.createElement('canvas');
    const status = h('p', { role: 'status' }, 'Starting the camera...');
    const file = h('input', { type: 'file', accept: 'image/*', class: 'vh', 'aria-label': 'Choose a picture of a QR code' });
    const finish = v => {
      if (finished) return; finished = true;
      clearInterval(timer); if (stream) stream.getTracks().forEach(t => t.stop());
      video.srcObject = null; ov.remove(); document.removeEventListener('keydown', onKey, true);
      if (prev && prev.focus) prev.focus(); resolve(v);
    };
    const onKey = e => { if (e.key === 'Escape') finish(null); };
    const bar = h('div', { class: 'bar' }, status,
      h('div', { class: 'row', 'aria-label': 'Scanner actions' },
        h('button', { type: 'button', class: 'btn grow', onclick: () => finish(null) }, icon('x'), 'Cancel'),
        allowPicture ? h('button', { type: 'button', class: 'btn grow', onclick: () => file.click() }, icon('upload'), 'Use a picture') : null, file));
    const ov = h('div', { class: 'scanner', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      video, h('div', { class: 'frame' }), h('div', { class: 'scanline' }), bar);
    document.addEventListener('keydown', onKey, true);
    document.body.append(ov);
    file.addEventListener('change', async () => {
      const f = file.files[0]; if (!f) return; status.textContent = 'Reading the picture...';
      try { const c = await decodeImageFile(f); if (c) return finish(c); } catch { /* fall through */ }
      status.textContent = 'No QR code found in that picture. Try a sharper, closer photo.';
    });
    status.textContent = title;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      status.textContent = window.isSecureContext
        ? 'This browser cannot use the camera. Use "Use a picture" instead.'
        : 'The camera needs a secure (HTTPS) connection. Use "Use a picture" instead.';
      return;
    }
    navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 } }, audio: false })
      .then(async s => {
        if (finished) { s.getTracks().forEach(t => t.stop()); return; }
        stream = s; video.srcObject = s; await video.play().catch(() => 0);
        const cx = canvas.getContext('2d', { willReadFrequently: true });
        timer = setInterval(() => {
          if (busy || !video.videoWidth) return; busy = true;
          try {
            const sc = Math.min(1, 1000 / video.videoWidth);
            canvas.width = Math.round(video.videoWidth * sc); canvas.height = Math.round(video.videoHeight * sc);
            cx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const im = cx.getImageData(0, 0, canvas.width, canvas.height);
            const c = jsQR(im.data, im.width, im.height, { inversionAttempts: 'dontInvert' });
            if (c && (c.data || (c.binaryData && c.binaryData.length > 20))) { if (navigator.vibrate) navigator.vibrate(60); finish(c); }
          } finally { busy = false; }
        }, 150);
      })
      .catch(e => {
        status.textContent = e && e.name === 'NotAllowedError'
          ? 'Camera access was blocked. Allow the camera for this site in your browser settings, or use "Use a picture".'
          : 'No camera could be started. Use "Use a picture" instead.';
      });
    setTimeout(() => { const b = $('button', bar); if (b) b.focus(); }, 0);
  });
}
