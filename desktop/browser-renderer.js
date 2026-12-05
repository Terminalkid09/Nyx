'use strict';

// Nyx embedded browser.
//
// Kept framework-free on purpose: this window is chrome around a <webview>,
// and every extra script/style here is paid on each browser launch. The state
// machine below is intentionally small: navigate → loading → loaded | error.

const page = document.getElementById('page');
const urlInput = document.getElementById('url-input');
const address = document.getElementById('address');
const backBtn = document.getElementById('back-btn');
const forwardBtn = document.getElementById('forward-btn');
const refreshBtn = document.getElementById('refresh-btn');
const findBtn = document.getElementById('find-btn');
const devtoolsBtn = document.getElementById('devtools-btn');
const progress = document.getElementById('progress');
const statusText = document.getElementById('status-text');
const scheme = document.getElementById('scheme');
const favicon = document.getElementById('favicon');
const captureBadge = document.getElementById('capture-badge');
const proxyDot = document.getElementById('proxy-dot');
const proxyPortText = document.getElementById('proxy-port-text');
const zoomText = document.getElementById('zoom-text');

const errOverlay = document.getElementById('error-overlay');
const errTitle = document.getElementById('err-title');
const errHost = document.getElementById('err-host');
const errDesc = document.getElementById('err-desc');
const errCode = document.getElementById('err-code');
const errTips = document.getElementById('err-tips');
const btnRetry = document.getElementById('btn-retry');
const btnHttp = document.getElementById('btn-http');
const btnCopy = document.getElementById('btn-copy');

const findbar = document.getElementById('findbar');
const findInput = document.getElementById('find-input');
const findCount = document.getElementById('find-count');

const ERROR_MAP = {
  '-2': ['Connection refused', 'The target is not accepting connections. Check that the service is running and listening on the right port.'],
  '-3': ['Navigation aborted', 'The page load was cancelled.'],
  '-6': ['Connection timed out', 'The target did not answer in time. It may be down, firewalled, or unreachable from this network.'],
  '-7': ['Proxy connection failed', 'Nyx could not reach its own proxy listener. The backend may still be starting or the proxy port is blocked.'],
  '-21': ['Network changed', 'The active network interface changed while loading. Retry.'],
  '-105': ['Host not found', 'DNS could not resolve this hostname. Check the spelling, the target network, or DNS settings.'],
  '-106': ['No internet connection', 'This machine appears to be offline.'],
  '-109': ['Address unreachable', 'The host resolves but its address cannot be reached from here.'],
  '-118': ['Connection timed out', 'The target did not answer. It may be offline or protected by a firewall.'],
  '-200': ['TLS connection failed', 'A secure connection could not be established. The target may require a specific TLS version or a client certificate.'],
  '-201': ['Certificate not trusted', 'The target certificate is not trusted by Nyx. Install the Nyx CA for intercepted sites, or open the site directly.'],
  '-202': ['Certificate revoked', 'The target certificate has been revoked.'],
  '-207': ['Certificate name mismatch', 'The certificate does not match this hostname.'],
  '-300': ['Invalid address', 'The URL is not valid.'],
  '-310': ['Too many redirects', 'The target redirects in a loop. Check its configuration or try the final URL directly.'],
  '-324': ['Empty response', 'The server closed the connection without sending any data.'],
  '-501': ['Insecure response', 'The response was rejected for security reasons.'],
};

const PROXY_TIPS = [
  '<p><strong>Intercepted HTTPS:</strong> install the Nyx CA on this machine and on the target device (Deploy panel) so decrypted pages are trusted.</p>',
  '<p><strong>Plain HTTP:</strong> traffic is captured immediately — no certificate needed.</p>',
];

const state = {
  url: '',
  loading: false,
  failedUrl: '',
  zoom: 1,
  findOpen: false,
  lastFind: '',
};

// ── Proxy badge ──────────────────────────────────────────────────────────────
function applyProxyState(info) {
  if (!info) return;
  const capture = info.capture === true;
  const tls = info.tlsMitm !== false;
  const addr = `127.0.0.1:${info.proxyPort || 8080}`;
  proxyPortText.textContent = addr;

  if (capture) {
    captureBadge.textContent = tls ? 'PROXIED + TLS' : 'PROXIED · HTTP';
    captureBadge.classList.remove('off');
    captureBadge.title = tls
      ? `HTTP and HTTPS go through Nyx on ${addr} and are decrypted`
      : `Only HTTP goes through Nyx on ${addr}; HTTPS is tunnelled untouched`;
    proxyDot.style.background = '#a78bfa';
    proxyDot.style.boxShadow = '0 0 6px #a78bfa';
  } else {
    captureBadge.textContent = 'CAPTURE OFF';
    captureBadge.classList.add('off');
    captureBadge.title = 'Capture is off: this window browses directly, nothing reaches the Proxy Log';
    proxyDot.style.background = '#475569';
    proxyDot.style.boxShadow = 'none';
  }
}

function refreshProxyState() {
  if (window.nyxBrowser?.getProxyState) {
    window.nyxBrowser.getProxyState().then(applyProxyState).catch(() => {});
  }
}

window.nyxBrowser?.onProxyState?.(applyProxyState);

// ── Helpers ─────────────────────────────────────────────────────────────────
const HOST_LIKE = /^(?:\[[0-9a-f:]+\]|localhost|(?:\d{1,3}\.){3}\d{1,3}|[\w-]+(?:\.[\w-]+)+)(?::\d{1,5})?(?:[/?#].*)?$/i;
const LOCAL_LIKE = /^(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\])/i;

function setStatus(text) {
  statusText.textContent = text;
  statusText.title = text;
}

function setLoading(active) {
  state.loading = active;
  progress.classList.remove('pending', 'done');
  if (active) {
    // Force a frame so the transition starts from 0 on a new navigation.
    void progress.offsetWidth;
    progress.classList.add('pending');
  } else {
    progress.classList.add('done');
    window.setTimeout(() => progress.classList.remove('done'), 350);
  }
}

function setScheme(url) {
  scheme.className = '';
  if (!url || url === 'about:blank') {
    scheme.textContent = '—';
    scheme.title = 'No page loaded';
    return;
  }
  let parsed;
  try { parsed = new URL(url); } catch {
    scheme.textContent = '—';
    return;
  }
  if (parsed.protocol === 'https:') {
    scheme.textContent = 'HTTPS';
    scheme.classList.add('secure');
    scheme.title = 'Encrypted connection';
  } else if (parsed.protocol === 'http:') {
    scheme.textContent = 'HTTP';
    scheme.classList.add('insecure');
    scheme.title = 'Unencrypted connection — intercepted without a certificate';
  } else {
    scheme.textContent = parsed.protocol.replace(':', '').toUpperCase() || '—';
  }
}

function updateNavButtons() {
  try {
    backBtn.disabled = !page.canGoBack();
    forwardBtn.disabled = !page.canGoForward();
  } catch {
    backBtn.disabled = true;
    forwardBtn.disabled = true;
  }
}

function showError(code, description, failedUrl) {
  setLoading(false);
  const [title, desc] = ERROR_MAP[String(code)] || ['Page could not be loaded', description || 'An unknown navigation error occurred.'];
  const url = failedUrl || state.url || '';

  errTitle.textContent = title;
  errDesc.textContent = desc;
  errCode.textContent = `Error ${code}${description ? ` · ${description}` : ''}`;
  try {
    errHost.textContent = new URL(url).host;
  } catch {
    errHost.textContent = url;
  }

  const ssl = ['-200', '-201', '-202', '-207'].includes(String(code));
  const proxyError = ['-7', '-105', '-106'].includes(String(code));
  let tips = '';
  if (ssl || proxyError) tips += PROXY_TIPS.join('');
  if (ssl) tips += '<p><strong>Tip:</strong> certificate pinning in the app can also reject the Nyx CA — compare with a direct request.</p>';
  if (['-2', '-6', '-118', '-324'].includes(String(code))) {
    tips += '<p><strong>Tip:</strong> verify the target is running and reachable (<code>curl -vk</code>) before retrying.</p>';
  }
  errTips.innerHTML = tips;
  errOverlay.classList.add('visible');

  state.failedUrl = url;
  setScheme('');
  scheme.textContent = 'ERROR';
  scheme.classList.add('error');
  setStatus(`⚠ ${title}`);
}

function hideError() {
  errOverlay.classList.remove('visible');
}

function normalizeInput(raw) {
  let value = (raw || '').trim();
  if (!value) return '';
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    if (value.startsWith('about:')) return value;
    if (HOST_LIKE.test(value)) {
      value = `${LOCAL_LIKE.test(value) ? 'http' : 'https'}://${value}`;
    } else {
      value = `https://duckduckgo.com/?q=${encodeURIComponent(value)}`;
    }
  }
  return value;
}

function navigate(raw) {
  const target = normalizeInput(raw);
  if (!target) return;
  hideError();
  state.url = target;
  urlInput.value = target;
  setScheme(target);
  setStatus('Loading…');
  setLoading(true);
  try {
    page.loadURL(target);
  } catch (error) {
    showError(0, error.message, target);
  }
}

// ── Retry / fallback actions ─────────────────────────────────────────────────
btnRetry.addEventListener('click', () => {
  const url = state.failedUrl || urlInput.value;
  if (url) navigate(url);
});

btnHttp.addEventListener('click', () => {
  const url = state.failedUrl || urlInput.value;
  if (url) navigate(url.replace(/^https:\/\//i, 'http://'));
});

btnCopy.addEventListener('click', async () => {
  const url = state.failedUrl || urlInput.value;
  try {
    await navigator.clipboard.writeText(url);
    btnCopy.textContent = 'Copied';
    window.setTimeout(() => { btnCopy.textContent = 'Copy URL'; }, 1200);
  } catch {
    window.prompt('Copy URL:', url);
  }
});

// ── Address bar ──────────────────────────────────────────────────────────────
urlInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    event.preventDefault();
    navigate(urlInput.value);
    urlInput.blur();
  } else if (event.key === 'Escape') {
    urlInput.value = state.url;
    urlInput.blur();
  }
});
urlInput.addEventListener('focus', () => urlInput.select());

// ── Navigation buttons ───────────────────────────────────────────────────────
backBtn.addEventListener('click', () => { hideError(); setLoading(true); try { page.goBack(); } catch {} });
forwardBtn.addEventListener('click', () => { hideError(); setLoading(true); try { page.goForward(); } catch {} });
refreshBtn.addEventListener('click', () => { hideError(); setLoading(true); try { page.reload(); } catch {} });
devtoolsBtn.addEventListener('click', () => { try { page.openDevTools(); } catch {} });

// ── Find in page ─────────────────────────────────────────────────────────────
function setFindBar(open) {
  state.findOpen = open;
  findbar.classList.toggle('visible', open);
  findBtn.classList.toggle('active', open);
  if (open) {
    findInput.focus();
    findInput.select();
    if (findInput.value) runFind(true);
  } else {
    try { page.stopFindInPage('clearSelection'); } catch {}
    findCount.textContent = '0/0';
    urlInput.focus();
  }
}

function runFind(forward = true) {
  const text = findInput.value.trim();
  if (!text) {
    findCount.textContent = '0/0';
    try { page.stopFindInPage('clearSelection'); } catch {}
    return;
  }
  state.lastFind = text;
  try {
    page.findInPage(text, { forward, findNext: true, matchCase: false });
  } catch {}
}

findBtn.addEventListener('click', () => setFindBar(!state.findOpen));
document.getElementById('find-close').addEventListener('click', () => setFindBar(false));
document.getElementById('find-prev').addEventListener('click', () => runFind(false));
document.getElementById('find-next').addEventListener('click', () => runFind(true));
findInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    event.preventDefault();
    runFind(!event.shiftKey);
  } else if (event.key === 'Escape') {
    event.preventDefault();
    setFindBar(false);
  }
});
findInput.addEventListener('input', () => runFind(true));
page.addEventListener('found-in-page', (event) => {
  const { activeMatchOrdinal = 0, matches = 0 } = event.result || {};
  findCount.textContent = `${activeMatchOrdinal}/${matches}`;
});

// ── Zoom ─────────────────────────────────────────────────────────────────────
function applyZoom(delta) {
  state.zoom = Math.min(3, Math.max(0.25, Math.round((state.zoom + delta) * 100) / 100));
  try { page.setZoomFactor(state.zoom); } catch {}
  zoomText.textContent = `${Math.round(state.zoom * 100)}%`;
}

// ── Webview lifecycle ────────────────────────────────────────────────────────
page.addEventListener('did-start-loading', () => {
  hideError();
  state.loading = true;
  setLoading(true);
  setStatus('Loading…');
  updateNavButtons();
});

page.addEventListener('did-stop-loading', () => {
  setLoading(false);
  updateNavButtons();
  if (!errOverlay.classList.contains('visible')) {
    setStatus(state.url || 'Done');
  }
});

page.addEventListener('did-navigate', (event) => {
  state.url = event.url;
  urlInput.value = event.url;
  hideError();
  setLoading(false);
  setScheme(event.url);
  setStatus(event.url);
  updateNavButtons();
});

page.addEventListener('did-navigate-in-page', (event) => {
  if (!event.isMainFrame) return;
  state.url = event.url;
  urlInput.value = event.url;
  setScheme(event.url);
  updateNavButtons();
});

page.addEventListener('dom-ready', () => {
  try { page.setZoomFactor(state.zoom); } catch {}
  updateNavButtons();
});

page.addEventListener('page-title-updated', (event) => {
  document.title = event.title ? `${event.title} — Nyx Browser` : 'Nyx Browser';
});

page.addEventListener('page-favicon-updated', (event) => {
  const icon = event.favicons?.[0];
  if (!icon) {
    favicon.style.display = 'none';
    return;
  }
  favicon.src = icon;
  favicon.style.display = 'block';
});

page.addEventListener('did-fail-provisional-load', (event) => {
  if (event.errorCode === -3) return;
  showError(event.errorCode, event.errorDescription, event.validatedURL);
});

page.addEventListener('did-fail-load', (event) => {
  // -3 = ERR_ABORTED: the user navigated away or a redirect replaced the
  // request. It is not a page failure and must not cover a working page.
  if (event.errorCode === -3) return;
  if (event.validatedURL === 'about:blank' || !event.isMainFrame) return;
  showError(event.errorCode, event.errorDescription, event.validatedURL);
});

page.addEventListener('render-process-gone', (event) => {
  showError(-2, `The page process stopped (${event.reason || 'unknown'}).`, state.url);
});

page.addEventListener('new-window', (event) => {
  event.preventDefault();
  if (event.url) navigate(event.url);
});

// ── Keyboard shortcuts ───────────────────────────────────────────────────────
document.addEventListener('keydown', (event) => {
  const mod = event.ctrlKey || event.metaKey;

  if (mod && event.key.toLowerCase() === 'l') {
    event.preventDefault();
    urlInput.focus();
    urlInput.select();
    return;
  }
  if (mod && event.key.toLowerCase() === 'f') {
    event.preventDefault();
    setFindBar(true);
    return;
  }
  if (event.key === 'F5' || (mod && event.key.toLowerCase() === 'r')) {
    event.preventDefault();
    hideError();
    setLoading(true);
    try { page.reload(); } catch {}
    return;
  }
  if (event.key === 'F12') {
    event.preventDefault();
    try { page.openDevTools(); } catch {}
    return;
  }
  if (mod && (event.key === '+' || event.key === '=')) {
    event.preventDefault();
    applyZoom(0.1);
    return;
  }
  if (mod && event.key === '-') {
    event.preventDefault();
    applyZoom(-0.1);
    return;
  }
  if (mod && event.key === '0') {
    event.preventDefault();
    state.zoom = 1;
    try { page.setZoomFactor(1); } catch {}
    zoomText.textContent = '100%';
    return;
  }
  if (event.altKey && event.key === 'ArrowLeft') { event.preventDefault(); backBtn.click(); return; }
  if (event.altKey && event.key === 'ArrowRight') { event.preventDefault(); forwardBtn.click(); return; }
  if (event.key === 'Escape') {
    if (state.findOpen) {
      setFindBar(false);
      return;
    }
    try { page.stop(); } catch {}
    setLoading(false);
    setStatus('Stopped.');
  }
});

// ── Initial state ────────────────────────────────────────────────────────────
backBtn.disabled = true;
forwardBtn.disabled = true;
setScheme('');
setStatus('Ready — type a URL and press Enter');
refreshProxyState();
