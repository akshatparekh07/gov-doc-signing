// App shell: routing, navigation, sign-out on inactivity, offline notice.
import { h, icon, mount, $, toast, msg, loading } from './dom.js';
import { session, onSession, restore, logout, watchIdle, isStaff } from './api.js';
import { viewHome } from './verify.js';
import { viewSignIn, viewActivate, homeFor } from './auth.js';
import { viewWallet, viewDocument } from './wallet.js';
import { viewStaffHome, viewIssue, viewFind } from './staff.js';
import { viewPeople, viewAudit, viewKeys, viewAccount } from './admin.js';

const go = hash => { if (location.hash === hash) render(); else location.hash = hash; };

function parse() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [path, qs] = raw.split('?');
  return { parts: path.split('/').filter(Boolean).map(decodeURIComponent), q: new URLSearchParams(qs || '') };
}

/* ---------------- chrome ---------------- */
const LINKS = {
  none: [['#/', 'Check a document', 'scan']],
  holder: [['#/', 'Check a document', 'scan'], ['#/wallet', 'My documents', 'wallet']],
  officer: [['#/staff', 'Desk', 'home'], ['#/staff/issue', 'Issue', 'plus'], ['#/staff/find', 'Find', 'search'], ['#/', 'Check', 'scan']],
  admin: [['#/staff', 'Admin', 'home'], ['#/staff/people', 'People', 'users'], ['#/staff/audit', 'Audit', 'list'], ['#/staff/keys', 'Keys', 'key'], ['#/', 'Check', 'scan']],
};
function drawChrome() {
  const role = session.role || 'none'; const cur = location.hash || '#/'; const links = LINKS[role];
  const isCur = href => (href === '#/' ? /^#?\/?$/.test(cur) : href === '#/staff' ? /^#\/staff\/?$/.test(cur) : cur === href || cur.startsWith(href + '/') || cur.startsWith(href + '?'));
  const tabs = role === 'holder' ? [...links, ['#/account', 'Account', 'user']] : role !== 'none' ? [...links.slice(0, 4), ['#/account', 'Account', 'user']] : [];
  mount($('#top'),
    h('a', { class: 'brand', href: '#/' }, h('img', { src: '/site/icons/icon-192.png', alt: '', width: '32', height: '32' }), h('span', {}, 'Document Check', h('small', {}, 'Demo Government Authority'))),
    h('nav', { class: 'nav', 'aria-label': 'Site' }, links.map(([href, t]) => h('a', { href, 'aria-current': isCur(href) ? 'page' : null }, t))),
    h('div', { class: 'right row' }, session.role
      ? [h('a', { class: 'btn sec sm', href: '#/account' }, icon('user'), session.username || 'Account')]
      : [h('a', { class: 'btn sec sm', href: '#/signin' }, 'Sign in')]));
  const tb = $('#tabbar');
  tb.hidden = !tabs.length; document.body.classList.toggle('has-tabs', tabs.length > 0);
  mount(tb, tabs.map(([href, t, ic]) => h('a', { href, 'aria-current': isCur(href) ? 'page' : null }, icon(ic), t)));
}

/* ---------------- routing ---------------- */
let tick = 0;
function guard(root, roles, next) {
  if (!session.role) { go('#/signin?next=' + encodeURIComponent(location.hash.replace(/^#/, ''))); return false; }
  if (!roles.includes(session.role)) {
    mount(root, h('div', { class: 'card pad stack' }, h('h1', {}, 'Not available for your account'), msg('info', 'This page is for ' + roles.join(' or ') + ' accounts.'),
      h('a', { class: 'btn', href: homeFor(session.role) }, 'Go to my home')));
    return false;
  }
  return true;
}
async function render() {
  const my = ++tick; const root = h('div', {}); mount($('#view'), root);
  const { parts, q } = parse(); const [a, b, c] = parts; const title = t => { document.title = t + ' \u00b7 Document Check'; };
  drawChrome();
  const fresh = () => my === tick;
  if (!a) { title('Check a document'); viewHome(root); }
  else if (a === 'scan') { title('Scan'); viewHome(root, { autoScan: true }); }
  else if (a === 'signin') { title('Sign in'); if (session.role) return go(homeFor(session.role)); viewSignIn(root, { go, next: q.get('next') ? '#' + q.get('next') : null, notice: q.get('expired') ? 'You were signed out because you were away for a while. Please sign in again.' : null }); }
  else if (a === 'activate') { title('Activate'); if (session.role) return go(homeFor(session.role)); viewActivate(root, { go }); }
  else if (a === 'wallet') { if (!guard(root, ['holder'])) return; if (b) { title('Document'); await viewDocument(root, b); } else { title('My documents'); await viewWallet(root); } }
  else if (a === 'staff') {
    if (!guard(root, ['officer', 'admin'])) return;
    const officer = session.role === 'officer';
    if (!b) { title('Home'); viewStaffHome(root); }
    else if (b === 'issue' && officer) { title('Issue'); await viewIssue(root, { go, holderId: q.get('holder') || '' }); }
    else if (b === 'find' && officer) { title('Find'); await viewFind(root, c, { go }); }
    else if (b === 'people' && !officer) { title('People'); await viewPeople(root); }
    else if (b === 'audit' && !officer) { title('Audit'); await viewAudit(root); }
    else if (b === 'keys' && !officer) { title('Signing keys'); await viewKeys(root); }
    else mount(root, h('div', { class: 'card pad stack' }, h('h1', {}, 'Not available for your account'), h('a', { class: 'btn', href: '#/staff' }, 'Go back')));
  } else if (a === 'account') { if (!guard(root, ['holder', 'officer', 'admin'])) return; title('Account'); await viewAccount(root, { onLogout: signOut }); }
  else { title('Not found'); mount(root, h('div', { class: 'card pad stack center' }, h('h1', {}, 'Page not found'), h('a', { class: 'btn', href: '#/' }, 'Check a document'))); }
  if (fresh()) { const m = $('#main'); if (!location.hash.includes('noFocus')) m.focus({ preventScroll: true }); }
}

async function signOut() { await logout(); go('#/'); toast('Signed out', 'ok'); }

/* ---------------- start ---------------- */
watchIdle(() => toast('You will be signed out in 1 minute because you have been away.', ''), async () => { await logout(); go('#/signin?expired=1'); });
onSession(drawChrome);
addEventListener('hashchange', render);
const syncOnline = () => { $('#offline').hidden = navigator.onLine; };
addEventListener('online', syncOnline); addEventListener('offline', syncOnline); syncOnline();
if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) navigator.serviceWorker.register('/sw.js').catch(() => 0);

(async () => {
  let has = false; try { has = !!sessionStorage.getItem('dc.rt'); } catch { /* storage blocked */ }
  if (has) { mount($('#view'), loading('Opening your session...')); await restore(); }
  render();
})();
export { isStaff };
