/* Service worker: makes the site installable and fast. It caches ONLY the static shell (HTML/CSS/JS/icons).
   API calls, verification pages and PDFs are never cached, so no personal data is ever stored by it. */
const VERSION = 'v1';
const SHELL = ['/', '/site/site.css', '/site/js/app.js', '/site/vendor/jsqr.js', '/site/vendor/qrcode.js',
  '/site/icons/icon-192.png', '/site/icons/favicon.svg', '/manifest.webmanifest'];
self.addEventListener('install', e => { e.waitUntil(caches.open(VERSION).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== VERSION).map(k => caches.delete(k))))
  .then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/v/')) return;        // never cached
  const shell = u.pathname === '/' || u.pathname.startsWith('/site/') || u.pathname === '/manifest.webmanifest';
  if (!shell) return;
  // network first (always the newest files), fall back to the cached copy when offline
  e.respondWith(fetch(e.request).then(r => { if (r.ok) { const c = r.clone(); caches.open(VERSION).then(x => x.put(e.request, c)); } return r; })
    .catch(() => caches.match(e.request).then(m => m || caches.match('/'))));
});
