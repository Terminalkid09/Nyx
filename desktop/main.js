const { app, BrowserWindow, dialog, ipcMain, session, screen } = require('electron');
const { autoUpdater } = require('electron-updater');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const http = require('http');
const net = require('net');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');

// Nyx renders tables, forms and charts; it does not need GPU compositing. On
// laptops, VMs and remote sessions the GPU process is a large part of the idle
// footprint and a common source of driver crashes. Software compositing keeps
// the UI deterministic and removes that process from the steady state.
app.disableHardwareAcceleration();

// E2E and demo launches get a private Electron profile. They must not share
// the installed app's userData, database or single-instance lock: a previous
// run that is still shutting down would otherwise make the next one quit
// before it opens a window.
if (process.env.NYX_E2E_USER_DATA) {
  app.setPath('userData', process.env.NYX_E2E_USER_DATA);
}

// Per-boot provenance secret for the integrated browser partition. The backend
// validates it, tags the record source=browser and strips the header before
// forwarding, so a page cannot spoof its own source.
const browserProxyToken = crypto.randomBytes(24).toString('hex');

// Shared with the backend for the terminal hand-off signature. The renderer
// never receives this key, so a compromised renderer cannot ask the main
// process to execute a script it wrote itself.
const handoffSecret = crypto.randomBytes(32).toString('hex');

// Ports are chosen before the backend starts, because a busy 8000/8080 is the
// normal case on a developer machine (dev servers, another tool) and the app
// must not refuse to open. The values are passed to the backend through the
// environment and used for every URL the shell builds.
let apiPort = 8000;
let proxyPort = 8080;

function canListen(port, host) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.once('error', () => resolve(false));
    server.listen(port, host, () => server.close(() => resolve(true)));
  });
}

// Windows lets a bind succeed on a port another process holds on a *different*
// address (0.0.0.0 vs 127.0.0.1) with SO_REUSEADDR, so probing one address is
// not enough: the backend binds the wildcard and would land on another port
// than the one every URL in the shell uses. Both must be free.
async function isPortFree(port) {
  return (await canListen(port, '0.0.0.0')) && (await canListen(port, '127.0.0.1'));
}

async function findFreePort(start, attempts = 50) {
  for (let port = start; port <= start + attempts && port <= 65535; port += 1) {
    if (await isPortFree(port)) return port;
  }
  return start;
}

async function choosePorts() {
  const wantedApi = parseInt(process.env.NYX_API_PORT || '8000', 10);
  const wantedProxy = parseInt(process.env.NYX_PROXY_PORT || '8080', 10);
  apiPort = await findFreePort(Number.isFinite(wantedApi) ? wantedApi : 8000);
  proxyPort = await findFreePort(Number.isFinite(wantedProxy) ? wantedProxy : 8080);
  if (apiPort !== wantedApi) console.log(`[nyx] API port ${wantedApi} busy -> ${apiPort}`);
  if (proxyPort !== wantedProxy) console.log(`[nyx] proxy port ${wantedProxy} busy -> ${proxyPort}`);
}

// Per-instance runtime files. A fixed temp path let two Electron profiles
// (benchmark chunks, soak and E2E) overwrite each other's PID and log, which
// made the first soak death impossible to diagnose: the log on disk belonged
// to a different backend that had started later.
const INSTANCE_DIR = path.join(app.getPath('userData'), 'runtime');
const PID_FILE = path.join(INSTANCE_DIR, 'nyx-backend.pid');
const BACKEND_LOG_FILE = process.env.NYX_BACKEND_LOG || path.join(INSTANCE_DIR, 'nyx-backend.log');
const CAPTURE_HELPER_BIN = '/opt/nyx/backend/nyx-backend';
const CAPTURE_DECLINED_FILE = path.join(app.getPath('userData'), 'capture-helper-declined.json');
const WINDOW_STATE_FILE = path.join(app.getPath('userData'), 'window-state.json');

autoUpdater.autoDownload = false;
autoUpdater.autoInstallOnAppQuit = true;

let backendProcess = null;
let mainWindow = null;
let loadingWindow = null;
// Last proxy/capture state read when the browsing window opened; the renderer
// pulls it through the browser-preload bridge.
let browserProxyState = { capture: false, tlsMitm: true };

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err);
});
process.on('unhandledRejection', (reason) => {
  console.error('Unhandled rejection:', reason);
});

// ── Single instance ────────────────────────────────────────────────────────
// Multiple Nyx windows spawn multiple backends that fight over ports
// 8000/8080/8082/8085: the second backend fails to bind its proxy, and the
// WinDivert API gets split across processes, which blackholes MITM targets.
// Enforce exactly one running instance; further launches focus the window.
const gotSingleInstanceLock = app.requestSingleInstanceLock()
if (!gotSingleInstanceLock) {
  app.quit()
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore()
      mainWindow.focus()
    }
  })
}

function getBackendDir() {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'backend');
  }
  return path.join(__dirname, '..', 'backend');
}

function getFrontendDir() {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'frontend');
  }
  return path.join(__dirname, '..', 'frontend', 'dist');
}

function fileSha256(file) {
  try {
    return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  } catch {
    return null;
  }
}

function captureHelperSupported() {
  // The .deb already ships a root-owned backend with capabilities; only the
  // read-only AppImage needs a one-time install outside the squashfs.
  return process.platform === 'linux' && app.isPackaged && !!process.env.APPIMAGE;
}

function captureHelperStatus() {
  const source = path.join(process.resourcesPath, 'backend', 'nyx-backend');
  const sourceHash = fileSha256(source);
  const installedHash = fileSha256(CAPTURE_HELPER_BIN);
  let declinedVersion = null;
  try {
    declinedVersion = JSON.parse(fs.readFileSync(CAPTURE_DECLINED_FILE, 'utf8')).version || null;
  } catch {}
  return {
    supported: captureHelperSupported(),
    state: !captureHelperSupported() ? 'not-needed'
      : !installedHash ? 'missing'
      : sourceHash && installedHash === sourceHash ? 'ready' : 'stale',
    installedPath: CAPTURE_HELPER_BIN,
    declinedVersion,
    version: app.getVersion(),
  };
}

function rememberCaptureDecline() {
  try {
    fs.mkdirSync(path.dirname(CAPTURE_DECLINED_FILE), { recursive: true });
    fs.writeFileSync(CAPTURE_DECLINED_FILE, JSON.stringify({ version: app.getVersion() }));
  } catch {}
}

function installCaptureHelper() {
  const source = path.join(process.resourcesPath, 'backend', 'nyx-backend');
  const helper = path.join(process.resourcesPath, 'linux-capture-helper.sh');
  if (!fs.existsSync(source) || !fs.existsSync(helper)) {
    return { ok: false, error: 'The packaged capture helper is missing from this build.' };
  }
  const result = require('child_process').spawnSync('pkexec', ['/bin/bash', helper], {
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 120_000,
  });
  if (result.error) return { ok: false, error: result.error.message };
  if (result.status !== 0) {
    return { ok: false, error: (result.stderr || '').toString().trim() || `pkexec exited with ${result.status}` };
  }
  return { ok: true, status: captureHelperStatus() };
}

async function ensureLinuxCaptureHelper(interactive = false) {
  if (!captureHelperSupported()) return captureHelperStatus();
  const status = captureHelperStatus();
  if (status.state === 'ready') return status;

  const declined = status.declinedVersion === status.version;
  if (!interactive && declined) return status;

  const isStale = status.state === 'stale';
  const answer = await dialog.showMessageBox({
    type: 'question',
    buttons: ['Install capture helper', 'Not now'],
    defaultId: 0,
    cancelId: 1,
    title: 'Linux capture',
    message: isStale ? 'Update the Linux capture helper?' : 'Enable transparent capture in the AppImage?',
    detail: 'Nyx can capture regular HTTP/S traffic without elevation. Transparent MITM, LAN capture and raw sockets need CAP_NET_RAW and CAP_NET_ADMIN.\n\nInstall a root-owned copy of the backend in /opt/nyx once. The app itself keeps running as your user.',
  });
  if (answer.response !== 0) {
    rememberCaptureDecline();
    return captureHelperStatus();
  }

  const installed = installCaptureHelper();
  if (!installed.ok) {
    dialog.showErrorBox('Linux capture helper', installed.error || 'The helper could not be installed.');
    return captureHelperStatus();
  }
  return installed.status;
}

function getBackendExec() {
  const dir = getBackendDir();
  if (app.isPackaged) {
    const ext = process.platform === 'win32' ? '.exe' : '';
    const bundled = path.join(dir, 'nyx-backend' + ext);
    if (captureHelperSupported() && captureHelperStatus().state === 'ready') {
      return CAPTURE_HELPER_BIN;
    }
    return bundled;
  }
  return 'python';
}

function getBackendArgs() {
  if (app.isPackaged) {
    return [];
  }
  return ['-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', String(apiPort)];
}

function killProcessTree(pid) {
  if (process.platform === 'win32') {
    try {
      require('child_process').execSync(`taskkill /PID ${pid} /T /F`, { stdio: 'ignore', timeout: 3000, windowsHide: true });
    } catch {}
  } else {
    try {
      process.kill(-pid, 'SIGKILL');
    } catch {
      try { process.kill(pid, 'SIGKILL'); } catch {}
    }
  }
}

function killOrphanBackends() {
  // Kill only the PIDs that a previous Nyx session wrote to disk. We no
  // longer kill *any* process holding ports 8000/8080/8082 — that destroyed
  // unrelated dev servers / services the user might be running on those ports.
  [PID_FILE].forEach((f) => {
    try {
      const oldPid = parseInt(fs.readFileSync(f, 'utf8').trim(), 10);
      if (!isNaN(oldPid)) {
        killProcessTree(oldPid);
        try { fs.unlinkSync(f); } catch {}
      }
    } catch {}
  });
  // Packaged builds: also kill any stray Nyx backend processes left over from
  // previous multi-instance sessions (the PID-file race let several backends
  // start at once). nyx-backend.exe is exclusively Nyx's own bundled binary —
  // never a user process — so killing it by image name is safe. In dev mode
  // the backend runs as `python`, which we must NOT touch.
  if (app.isPackaged && process.platform === 'win32') {
    try {
      require('child_process').execSync(
        'taskkill /IM nyx-backend.exe /F /T 2>nul',
        { stdio: 'ignore', timeout: 5000, windowsHide: true }
      );
    } catch {}
  }
}

let backendLogStream = null;

function startBackend() {
  const backendDir = getBackendDir();
  const execPath = getBackendExec();
  const execArgs = getBackendArgs();
  const frontendDist = getFrontendDir();
  const logPath = BACKEND_LOG_FILE;
  const nyxHome = path.join(app.getPath('userData'), 'data');
  try { fs.mkdirSync(nyxHome, { recursive: true }); } catch {}
  try { fs.mkdirSync(path.dirname(logPath), { recursive: true }); } catch {}

  const env = {
    ...process.env,
    DATABASE_URL: process.env.DATABASE_URL || `sqlite+aiosqlite:///${path.join(nyxHome, 'nyx.db').replace(/\\/g, '/')}`,
    SECRET_KEY: process.env.SECRET_KEY || require('crypto').randomBytes(32).toString('hex'),
    NYX_HOME: nyxHome,
    API_PORT: String(apiPort),
    PROXY_PORT: String(proxyPort),
    // active_oast and the auto-exploit engine call the API through this URL;
    // leaving it at the 8000 default would break them as soon as the shell
    // picks another port.
    COLLABORATOR_URL: `http://127.0.0.1:${apiPort}`,
    BROWSER_PROXY_TOKEN: browserProxyToken,
    HANDOFF_SECRET: handoffSecret,
    // Keep a Python traceback in nyx-backend.log when a native extension
    // crashes the backend; the release soak and benchmark found one such
    // process death, and without this flag the log simply stops.
    PYTHONFAULTHANDLER: '1',
  };
  if (app.isPackaged && fs.existsSync(frontendDist)) {
    env.NYX_FRONTEND_DIST = frontendDist;
  }
  // SEC-03b: any local process can reach 127.0.0.1:8000. In a packaged build
  // the backend also demands the per-boot token that only this shell (which
  // can read NYX_HOME) knows about. Dev mode stays open so `npm run dev` in a
  // plain browser keeps working without the preload bridge.
  if (app.isPackaged) {
    env.API_REQUIRE_SESSION_TOKEN = '1';
  }

  backendProcess = spawn(execPath, execArgs, {
    cwd: backendDir,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });

  try { backendLogStream = fs.createWriteStream(logPath, { flags: 'w' }); } catch {}
  const log = (d) => {
    process.stdout.write(`[backend] ${d}`);
    if (backendLogStream) backendLogStream.write(`${d}`);
  };
  const logErr = (d) => {
    process.stderr.write(`[backend] ${d}`);
    if (backendLogStream) backendLogStream.write(`${d}`);
  };
  // Capture the child: stopBackend() clears backendProcess before the exit
  // event arrives, and reading `backendProcess.killed` then threw a TypeError
  // inside the exit handler on every clean quit.
  const child = backendProcess;
  let lastStderr = '';
  child.stdout.on('data', log);
  child.stderr.on('data', (d) => { lastStderr = d.toString(); logErr(d); });
  child.on('error', (err) => {
    console.error('Backend spawn error:', err);
  });
  child.on('exit', (code, signal) => {
    console.log(`Backend exited code=${code} signal=${signal}`);
    if (backendLogStream) { try { backendLogStream.end(); } catch {} backendLogStream = null; }
    if (code !== 0 && code !== null && !child.killed) {
      const detail = lastStderr.trim().slice(-200);
      // showErrorBox is synchronous and returns undefined: chaining .then()
      // on it threw inside the exit handler, so the dialog appeared but the
      // app never quit and the window sat on a dead backend.
      dialog.showErrorBox(
        'Backend Error',
        `Nyx backend stopped unexpectedly (code ${code}).\n\nLog: ${logPath}\n\nLast error:\n${detail || '(no stderr output)'}`
      );
      app.quit();
    }
  });
  child.on('close', () => {
    if (backendProcess === child) backendProcess = null;
  });

  try { fs.writeFileSync(PID_FILE, String(child.pid), 'utf8'); } catch {}
}

function stopBackend() {
  if (!backendProcess) {
    try { fs.unlinkSync(PID_FILE); } catch {}
    return;
  }
  const child = backendProcess;
  const pid = child.pid;
  child.killed = true;

  // 1) Graceful first: ask the backend to flush its network state (IP
  //    forwarding, WinDivert, firewall rules, system proxy) and exit. A bare
  //    taskkill /F would skip FastAPI's teardown and leave the OS dirty.
  //    Token-enforcing builds reject a bare loopback call, so send the boot
  //    token the shell already owns; otherwise every quit waited for the
  //    timeout and force-killed the backend.
  try {
    const tokenPath = path.join(app.getPath('userData'), 'data', 'session.token');
    const token = fs.existsSync(tokenPath) ? fs.readFileSync(tokenPath, 'utf8').trim() : '';
    const args = ['-s', '-m', '2', '-X', 'POST'];
    if (token) args.push('-H', `X-Nyx-Token: ${token}`);
    args.push(`http://127.0.0.1:${apiPort}/api/shutdown`);
    require('child_process').execFileSync('curl', args, {
      stdio: 'ignore', timeout: 2500, windowsHide: true,
    });
  } catch {}
  // 2) Give it up to ~4s to exit on its own.
  const waitCmd = process.platform === 'win32' ? 'timeout /t 1 /nobreak >nul' : 'sleep 1';
  for (let i = 0; i < 4; i++) {
    let exited = false;
    try { process.kill(pid, 0); } catch { exited = true; }
    if (exited) break;
    try { require('child_process').execSync(waitCmd, { stdio: 'ignore', timeout: 1500, windowsHide: true }); } catch {}
  }
  // 3) Fallback: force-kill (also covers backends that never got the request).
  killProcessTree(pid);
  if (backendProcess === child) backendProcess = null;
  try { fs.unlinkSync(PID_FILE); } catch {}
}

function pollHealth(retries = 90) {
  return new Promise((resolve, reject) => {
    const attempt = (n) => {
      if (n <= 0) return reject(new Error('Backend did not start in time'));
      const req = http.get(`http://127.0.0.1:${apiPort}/health`, (res) => {
        if (res.statusCode === 200) return resolve();
        setTimeout(() => attempt(n - 1), 1000);
      });
      req.on('error', () => setTimeout(() => attempt(n - 1), 1000));
      req.setTimeout(2000, () => { req.destroy(); setTimeout(() => attempt(n - 1), 1000); });
    };
    attempt(retries);
  });
}

// Remember the main window position/size between launches so the app does
// not force its own geometry every startup.
function loadWindowState() {
  try {
    const saved = JSON.parse(fs.readFileSync(WINDOW_STATE_FILE, 'utf8'));
    if (!saved || typeof saved.width !== 'number' || typeof saved.height !== 'number') return {};
    const visible = screen.getAllDisplays().some((d) => {
      const a = d.workArea;
      const x = saved.x ?? a.x;
      const y = saved.y ?? a.y;
      const intersects =
        x < a.x + a.width && x + saved.width > a.x &&
        y < a.y + a.height && y + saved.height > a.y;
      return intersects || (saved.x === undefined && saved.y === undefined);
    });
    if (!visible) return {};
    return { width: saved.width, height: saved.height, x: saved.x, y: saved.y };
  } catch {
    return {};
  }
}

function saveWindowState(win) {
  const bounds = win.getBounds();
  const data = { width: bounds.width, height: bounds.height, x: bounds.x, y: bounds.y };
  try {
    fs.writeFileSync(WINDOW_STATE_FILE, JSON.stringify(data), 'utf8');
  } catch {}
}

function trackWindowState(win) {
  if (!win) return;
  let timer = null;
  const persist = () => {
    if (win.isDestroyed()) return;
    saveWindowState(win);
  };
  const debounced = () => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(persist, 400);
  };
  win.on('resize', debounced);
  win.on('move', debounced);
  win.on('close', () => {
    if (timer) clearTimeout(timer);
    persist();
  });
}

function showLoading() {
  loadingWindow = new BrowserWindow({
    width: 420, height: 320, frame: true, transparent: false,
    alwaysOnTop: false, resizable: true, backgroundColor: '#030712',
    title: 'Starting Nyx...',
    center: true,
  });
  loadingWindow.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(
    `<!DOCTYPE html><html><body style="background:#030712;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;color:#f59e0b;font-family:monospace;font-size:18px;flex-direction:column;gap:16px;cursor:default;-webkit-app-region:drag">
    <div style="font-size:36px;font-weight:bold;letter-spacing:4px;-webkit-app-region:no-drag">NYX</div>
    <div style="font-size:13px;color:#9ca3af" id="status">Starting backend...</div>
    <div style="width:160px;height:2px;background:#1f2937;border-radius:2px;overflow:hidden">
      <div style="width:30%;height:100%;background:#f59e0b;border-radius:2px;animation:load 1.5s ease-in-out infinite"></div>
    </div>
    <div style="font-size:11px;color:#6b7280;margin-top:8px" id="substatus">v${app.getVersion()}</div>
    <style>@keyframes load { 50% { width:80%; } }</style></body></html>`
  )}`);
  loadingWindow.on('closed', () => { loadingWindow = null; });
}

function createMainWindow() {
  const state = loadWindowState();
  mainWindow = new BrowserWindow({
    width: state.width || 1280,
    height: state.height || 800,
    x: state.x,
    y: state.y,
    title: 'Nyx \u2014 Security Testing Suite',
    autoHideMenuBar: true,
    backgroundColor: '#030712',
    icon: path.join(__dirname, 'icon.png'),
    show: false,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      // The Workbench browser panel embeds the same hardened partition as the
      // standalone browser window. The <webview> has no preload and no Node.
      webviewTag: true,
      preload: path.join(__dirname, 'preload.js'),
    },
  });

  mainWindow.webContents.on('will-attach-webview', (event, webPreferences, params) => {
    delete webPreferences.preload;
    webPreferences.nodeIntegration = false;
    webPreferences.contextIsolation = true;
    webPreferences.sandbox = true;
    if (!/^https?:\/\//i.test(params.src || '') && params.src !== 'about:blank') {
      event.preventDefault();
    }
  });
  mainWindow.webContents.on('did-attach-webview', (_event, guest) => {
    hardenWebview(guest);
  });

  trackWindowState(mainWindow);

  console.log(`[nyx] main window loading http://127.0.0.1:${apiPort}`);
  mainWindow.loadURL(`http://127.0.0.1:${apiPort}`);

  // A failed load used to leave the window on a black page with no hint. Show
  // the real reason (backend moved port, backend died, proxy error) instead.
  mainWindow.webContents.on('did-fail-load', (_e, code, desc, url) => {
    if (code === -3) return; // ERR_ABORTED: a normal navigation cancel
    console.error('[nyx] main window failed to load:', code, desc, url);
    if (loadingWindow) { loadingWindow.close(); loadingWindow = null; }
    dialog.showErrorBox(
      'Nyx UI failed to load',
      `Could not load ${url}\n\n${desc} (${code})\n\n` +
      `The backend may have failed to start or moved to another port.\n` +
      `Log: ${BACKEND_LOG_FILE}`
    );
  });

  mainWindow.once('ready-to-show', () => {
    if (loadingWindow) { loadingWindow.close(); loadingWindow = null; }
    mainWindow.show();
  });

  mainWindow.webContents.on('crashed', () => {
    dialog.showErrorBox('Renderer Crashed', 'Nyx UI has crashed. The application will restart.').then(() => {
      app.relaunch();
      app.exit(0);
    });
  });

  mainWindow.on('closed', () => { mainWindow = null; });

  autoUpdater.on('update-available', (info) => {
    dialog.showMessageBox(mainWindow, {
      type: 'info', title: 'Update Available',
      message: `Nyx ${info.version} is available. Download now?`,
      buttons: ['Download', 'Later'],
    }).then((r) => { if (r.response === 0) autoUpdater.downloadUpdate(); });
  });

  autoUpdater.on('update-downloaded', () => {
    dialog.showMessageBox(mainWindow, {
      type: 'info', title: 'Update Ready',
      message: 'Update downloaded. Nyx will restart to apply it.',
      buttons: ['Restart Now', 'Later'],
    }).then((r) => { if (r.response === 0) autoUpdater.quitAndInstall(); });
  });

  mainWindow.webContents.on('did-finish-load', () => {
    setTimeout(() => autoUpdater.checkForUpdates().catch(() => {}), 3000);
  });
}

// Only accept TLS certificates cryptographically verified against the local
// Nyx/mitmproxy CA. Anything else falls through to Chromium's default
// verification, so the browser does NOT globally trust arbitrary certs.
// (Previously this matched the issuer *name*, which any attacker can forge
// by naming their own CA "mitmproxy"/"nyx".)
function isNyxMitmCert(req) {
  try {
    const { X509Certificate } = require('crypto');
    const caPath = path.join(os.homedir(), '.mitmproxy', 'mitmproxy-ca-cert.pem');
    const caPem = fs.readFileSync(caPath, 'utf8');
    const ca = new X509Certificate(caPem);
    const leaf = new X509Certificate(req.certificate.data);
    return leaf.issuer === ca.subject && leaf.verify(ca.publicKey);
  } catch {
    return false;
  }
}

const BROWSER_PARTITION = 'persist:nyx-browser';

let browserRequestHookInstalled = false;

function configureBrowserSession(ses) {
  if (!browserRequestHookInstalled) {
    browserRequestHookInstalled = true;
    // webRequest applies to every request in this partition, including
    // subresources and fetch/XHR. The proxy validates and removes the header.
    ses.webRequest.onBeforeSendHeaders(
      { urls: ['http://*/*', 'https://*/*'] },
      (details, callback) => {
        // Only mark requests that will actually traverse the Nyx proxy. When
        // capture is paused the session is switched to direct://, and when TLS
        // MITM is off HTTPS goes direct too; in both cases a proxy-only secret
        // would otherwise be sent to the target. Always remove a page-supplied
        // header so a page cannot smuggle its own provenance marker.
        const state = browserProxyState || {};
        const proxied = !!state.capture &&
          (!details.url.startsWith('https:') || state.tlsMitm !== false);
        if (proxied) {
          details.requestHeaders['X-Nyx-Browser-Token'] = browserProxyToken;
        } else {
          delete details.requestHeaders['X-Nyx-Browser-Token'];
        }
        callback({ requestHeaders: details.requestHeaders });
      },
    );
  }
  ses.setCertificateVerifyProc((req, callback) => {
    if (isNyxMitmCert(req)) {
      callback(0);
    } else {
      callback(-3); // fall back to default verification
    }
  });

  // A browsing window pointed at untrusted sites must not hand out device
  // permissions. Electron's default is to grant them, which let any page
  // opened here use the camera/mic/geolocation. Fullscreen is the only
  // permission a test target plausibly needs.
  ses.setPermissionRequestHandler((_wc, permission, callback) => {
    callback(permission === 'fullscreen');
  });
  ses.setPermissionCheckHandler((_wc, permission) => permission === 'fullscreen');
}

function applyBrowserProxy(ses, state) {
  if (!state || !state.capture) {
    return ses.setProxy({ proxyRules: 'direct://' }).catch((err) => {
      console.error('Failed to set direct proxy:', err);
    });
  }
  // When TLS MITM is active (CA trusted) route both http+https through the
  // proxy so HTTPS is decrypted. When the CA is NOT in the trust store we
  // must NOT force TLS MITM: route only http through the proxy and let https
  // go direct — otherwise every HTTPS page throws a cert alert.
  const rules = state.tlsMitm !== false
    ? `http=127.0.0.1:${proxyPort};https=127.0.0.1:${proxyPort}`
    : `http=127.0.0.1:${proxyPort}`;
  // Chromium implicitly bypasses loopback. A workbench browser is mainly used
  // against local dev servers, so subtract that implicit bypass: without it
  // the page loads directly and the Proxy history stays empty. The backend
  // logger still refuses to record a request aimed at the proxy listener
  // itself, which is the only real loop risk.
  return ses.setProxy({ proxyRules: rules, proxyBypassRules: '<-loopback>' }).catch((err) => {
    console.error('Failed to set proxy:', err);
  });
}

function readSessionToken() {
  try {
    return fs.readFileSync(
      path.join(app.getPath('userData'), 'data', 'session.token'),
      'utf8'
    ).trim();
  } catch {
    return '';
  }
}

// Per-window API tokens. The boot token stays in the main process; each
// renderer receives a child token that can use the API but cannot mint or
// revoke another token, and the child dies when its window closes.
const windowSessionTokens = new Map();
const windowTokenRequests = new Map();

function backendJson(method, urlPath, body, token) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : JSON.stringify(body);
    const req = http.request(
      `http://127.0.0.1:${apiPort}${urlPath}`,
      {
        method,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...(token ? { 'X-Nyx-Token': token } : {}),
        },
        timeout: 5000,
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => { data += chunk; });
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`${method} ${urlPath} returned ${res.statusCode}: ${data.slice(0, 160)}`));
            return;
          }
          try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('Bad JSON')); }
        });
      },
    );
    req.on('error', reject);
    req.setTimeout(5000, () => { req.destroy(); reject(new Error('Timeout')); });
    if (payload) req.write(payload);
    req.end();
  });
}

async function mintWindowToken(webContents) {
  const root = readSessionToken();
  if (!root) return null;
  const result = await backendJson('POST', '/api/session-tokens', {}, root);
  const expiresAt = Date.parse(result.expires_at);
  const entry = {
    token: result.token,
    expiresAt: Number.isFinite(expiresAt) ? expiresAt : Date.now() + 12 * 60 * 60 * 1000,
  };
  windowSessionTokens.set(webContents.id, entry);
  webContents.once('destroyed', () => {
    const current = windowSessionTokens.get(webContents.id);
    windowSessionTokens.delete(webContents.id);
    windowTokenRequests.delete(webContents.id);
    if (!current?.token) return;
    const rootNow = readSessionToken();
    if (!rootNow) return;
    backendJson('POST', '/api/session-tokens/revoke', { token: current.token }, rootNow)
      .catch((error) => console.error('[session-token] revoke failed:', error.message));
  });
  return entry;
}

async function readProxyState() {
  let capture = false;
  let tlsMitm = true;
  try {
    const token = readSessionToken();
    const headers = token ? { 'X-Nyx-Token': token } : {};
    const resp = await new Promise((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${apiPort}/api/proxy/capture`, { timeout: 3000, headers }, (res) => {
        let data = '';
        res.on('data', (chunk) => data += chunk);
        res.on('end', () => {
          if (res.statusCode !== 200) {
            reject(new Error(`Proxy status request failed (${res.statusCode}): ${data.slice(0, 160)}`));
            return;
          }
          try { resolve(JSON.parse(data)); } catch { reject(new Error('Bad JSON')); }
        });
      });
      req.on('error', reject);
      req.setTimeout(3000, () => { req.destroy(); reject(new Error('Timeout')); });
    });
    capture = resp.capture_active === true;
    tlsMitm = resp.tls_mitm !== false;
  } catch (err) {
    console.error('Failed to check proxy capture status:', err);
  }
  return { capture, tlsMitm, proxyPort };
}

function hardenWebview(webContents) {
  webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  webContents.on('will-navigate', (event, url) => {
    if (!/^https?:\/\//i.test(url) && url !== 'about:blank') event.preventDefault();
  });
}

async function launchBrowser() {
  const ses = session.fromPartition(BROWSER_PARTITION);
  configureBrowserSession(ses);
  // Opening the browser is an explicit request to capture its traffic. Make
  // sure the backend logging flag is on even if the operator paused it in the
  // Proxy tab earlier, then point the partition at the NYX listener.
  const proxyState = await ensureProxyCapture();

  const browserWin = new BrowserWindow({
    width: 1280, height: 800,
    title: 'Nyx Browser',
    autoHideMenuBar: true,
    backgroundColor: '#030712',
    icon: path.join(__dirname, 'icon.png'),
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webviewTag: true,
      preload: path.join(__dirname, 'browser-preload.js'),
    },
  });

  // The window itself is local chrome: it never navigates anywhere else.
  browserWin.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  browserWin.webContents.on('will-navigate', (event) => {
    // loadFile() is the only legitimate navigation of the chrome page.
    event.preventDefault();
  });

  // Harden the embedded page: no node, no preload, and only http(s) under it.
  browserWin.webContents.on('will-attach-webview', (event, webPreferences, params) => {
    delete webPreferences.preload;
    webPreferences.nodeIntegration = false;
    webPreferences.contextIsolation = true;
    webPreferences.sandbox = true;
    if (!/^https?:\/\//i.test(params.src || '')) {
      event.preventDefault();
    }
  });

  browserWin.webContents.on('did-attach-webview', (_event, guest) => {
    // Target pages must not open windows or leave http(s). A window.open()
    // popup used to inherit this partition and render attacker content
    // outside every guard above.
    guest.setWindowOpenHandler(() => ({ action: 'deny' }));
    guest.on('will-navigate', (event, url) => {
      if (!/^https?:\/\//i.test(url)) event.preventDefault();
    });
  });

  const browserPage = path.join(__dirname, 'browser.html');
  browserWin.loadFile(browserPage);
  browserWin.webContents.on('did-finish-load', () => {
    browserWin.webContents.send('browser-proxy-state', browserProxyState);
  });
}

function setCaptureOnBackend(active) {
  const postData = JSON.stringify({ active });
  const token = readSessionToken();
  return new Promise((resolve, reject) => {
    const req = http.request(`http://127.0.0.1:${apiPort}/api/proxy/capture`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(postData),
        ...(token ? { 'X-Nyx-Token': token } : {}),
      },
      timeout: 3000,
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => {
        if (res.statusCode !== 200) {
          reject(new Error(`Proxy capture request failed (${res.statusCode}): ${data.slice(0, 160)}`));
          return;
        }
        try { resolve(JSON.parse(data)); } catch { resolve({ capture_active: !!active }); }
      });
    });
    req.on('error', reject);
    req.setTimeout(3000, () => { req.destroy(); reject(new Error('Proxy capture request timed out')); });
    req.write(postData);
    req.end();
  });
}

async function publishBrowserProxyState(next) {
  browserProxyState = { ...browserProxyState, ...next, proxyPort };
  await applyBrowserProxy(session.fromPartition(BROWSER_PARTITION), browserProxyState);
  for (const win of BrowserWindow.getAllWindows()) {
    if (!win.isDestroyed()) win.webContents.send('browser-proxy-state', browserProxyState);
  }
  return browserProxyState;
}

async function toggleProxyCapture(active) {
  const result = await setCaptureOnBackend(!!active);
  return publishBrowserProxyState({ capture: result?.capture_active !== false && !!active });
}

async function ensureProxyCapture(force = true) {
  const current = await readProxyState();
  // Opening the browser is an explicit request to capture. Navigating inside
  // an already-open browser must NOT silently undo the operator's "Pause
  // capture": callers pass force=false for navigation.
  if (force && !current.capture) {
    const result = await setCaptureOnBackend(true);
    current.capture = result?.capture_active !== false;
  }
  browserProxyState = { ...current, proxyPort };
  await applyBrowserProxy(session.fromPartition(BROWSER_PARTITION), browserProxyState);
  return browserProxyState;
}

function downloadCA() {
  http.get(`http://127.0.0.1:${apiPort}/api/ca-certificate`, (res) => {
    if (res.statusCode !== 200) return;
    const filePath = path.join(app.getPath('downloads'), 'mitmproxy-ca-cert.pem');
    const file = fs.createWriteStream(filePath);
    res.pipe(file);
  });
}

app.whenReady().then(async () => {
  console.log('[nyx] startup: app ready');
  killOrphanBackends();
  await choosePorts();
  console.log(`[nyx] startup: ports api=${apiPort} proxy=${proxyPort}`);
  showLoading();
  await ensureLinuxCaptureHelper(false);
  startBackend();

  try {
    await pollHealth();
    console.log('[nyx] startup: backend healthy');
  } catch {
    if (loadingWindow) { loadingWindow.close(); loadingWindow = null; }
    dialog.showErrorBox(
      'Nyx Startup Failed',
      'Could not start Nyx backend.\n\n' +
      (app.isPackaged
        ? 'Try reinstalling the application or running as administrator.\nIf the problem persists, check the logs.'
        : 'Check your Python installation and dependencies.\nRun: cd backend && python -m uvicorn main:app')
    );
    app.quit();
    return;
  }

  // Configure the browser partition before the Workbench <webview> or the
  // standalone browser window can attach to it.
  console.log('[nyx] startup: configuring browser session');
  const browserSession = session.fromPartition(BROWSER_PARTITION);
  configureBrowserSession(browserSession);
  browserProxyState = await readProxyState();
  console.log('[nyx] startup: proxy state', browserProxyState);
  await applyBrowserProxy(browserSession, browserProxyState);
  console.log('[nyx] startup: browser proxy applied');

  // The shell UI is served from loopback and must never inherit a corporate
  // or stale system proxy. The browser partition above keeps its own proxy.
  await session.defaultSession.setProxy({ proxyRules: 'direct://' }).catch((error) => {
    console.error('Failed to force the shell UI direct:', error);
  });
  console.log('[nyx] startup: shell UI direct');

  createMainWindow();
  console.log('[nyx] startup: main window created');

ipcMain.on('launch-browser', launchBrowser);
ipcMain.on('download-ca', downloadCA);
// Open the operator's own *system* terminal on a generated hand-off script.
// Nyx does not embed a terminal. The renderer only sends the validated script
// produced by the backend; the main process re-checks the dialect and filename,
// writes the file under userData and starts PowerShell/Terminal/the Linux
// emulator. The script is an interactive console: it sends only lines the
// operator types, never a target command on its own.
function openTerminalHandoff(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid terminal hand-off payload');
  }
  const shell = String(payload.shell || '');
  if (!['powershell', 'bash', 'zsh'].includes(shell)) {
    throw new Error(`Unsupported hand-off shell: ${shell}`);
  }
  const filename = path.basename(String(payload.filename || ''));
  if (!/^nyx-handoff-[A-Za-z0-9._-]+\.(ps1|sh)$/.test(filename)) {
    throw new Error('Invalid hand-off filename');
  }
  const content = String(payload.content || '');
  if (!content || content.length > 200_000) {
    throw new Error('Invalid hand-off script size');
  }
  const signature = String(payload.signature || '');
  if (!/^[a-f0-9]{64}$/i.test(signature)) {
    throw new Error('Missing or malformed hand-off signature');
  }
  const expected = crypto
    .createHmac('sha256', handoffSecret)
    .update(`${filename}\n${content}`)
    .digest();
  const given = Buffer.from(signature, 'hex');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw new Error('Hand-off signature does not match the backend script');
  }

  const dir = path.join(app.getPath('userData'), 'handoffs');
  fs.mkdirSync(dir, { recursive: true });
  const scriptPath = path.join(dir, filename);
  fs.writeFileSync(scriptPath, content, { encoding: 'utf8', mode: 0o700 });
  try { fs.chmodSync(scriptPath, 0o700); } catch {}

  if (process.platform === 'win32') {
    const child = spawn(
      'powershell.exe',
      ['-NoExit', '-ExecutionPolicy', 'Bypass', '-File', scriptPath],
      { cwd: dir, detached: true, stdio: 'ignore', windowsHide: false },
    );
    child.unref();
    return { opened: true, shell: 'powershell', script: scriptPath };
  }

  if (process.platform === 'darwin') {
    const child = spawn('open', ['-a', 'Terminal', scriptPath], { detached: true, stdio: 'ignore' });
    child.unref();
    return { opened: true, shell, script: scriptPath };
  }

  const candidates = [
    ['x-terminal-emulator', ['-e', 'bash', scriptPath]],
    ['gnome-terminal', ['--', 'bash', scriptPath]],
    ['konsole', ['-e', 'bash', scriptPath]],
    ['xterm', ['-e', 'bash', scriptPath]],
  ];
  const available = candidates.find(([command]) => {
    try {
      execFileSync('sh', ['-c', `command -v ${command}`], { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  });
  if (!available) throw new Error('No terminal emulator found (tried x-terminal-emulator, gnome-terminal, konsole, xterm)');
  const [command, args] = available;
  const child = spawn(command, args, { cwd: dir, detached: true, stdio: 'ignore' });
  child.unref();
  return { opened: true, shell, script: scriptPath };
}

ipcMain.handle('open-terminal-handoff', (_event, payload) => openTerminalHandoff(payload));
ipcMain.handle('linux-capture-status', () => captureHelperStatus());
ipcMain.handle('install-linux-capture', async () => ensureLinuxCaptureHelper(true));
ipcMain.handle('set-proxy-capture', (_event, active) => toggleProxyCapture(active));
ipcMain.handle('ensure-proxy-capture', (_event, force = true) => ensureProxyCapture(force !== false));

// The backend persists its API key to nyx.secret under NYX_HOME on first
// boot. Expose it to the renderer so API calls can carry X-API-Key (needed
// as soon as the API is ever bound beyond localhost).
ipcMain.handle('browser-proxy-state', () => browserProxyState);

ipcMain.handle('get-api-key', () => {
  try {
    const secretPath = path.join(app.getPath('userData'), 'data', 'nyx.secret');
    if (fs.existsSync(secretPath)) {
      const data = JSON.parse(fs.readFileSync(secretPath, 'utf8'));
      if (typeof data.api_key === 'string' && data.api_key.length >= 16) {
        return data.api_key;
      }
    }
  } catch {}
  return null;
});

// SEC-03b: the backend regenerates the root token on every boot, so read it
// from disk instead of caching it here. Each window gets a child token; a
// stale/expired child is re-minted before the renderer can see a 403 loop.
ipcMain.handle('get-session-token', async (event) => {
  const webContents = event.sender;
  if (!webContents || webContents.isDestroyed()) return null;
  const existing = windowSessionTokens.get(webContents.id);
  if (existing && existing.expiresAt - Date.now() > 60_000) {
    return existing.token;
  }

  if (!windowTokenRequests.has(webContents.id)) {
    const request = mintWindowToken(webContents)
      .then((entry) => entry?.token ?? null)
      .catch((error) => {
        console.error('[session-token] mint failed:', error.message);
        return null;
      })
      .finally(() => windowTokenRequests.delete(webContents.id));
    windowTokenRequests.set(webContents.id, request);
  }
  const token = await windowTokenRequests.get(webContents.id);
  if (token) return token;
  // Source-mode development without the token gate still needs a usable UI.
  if (!app.isPackaged) {
    try {
      const tokenPath = path.join(app.getPath('userData'), 'data', 'session.token');
      if (fs.existsSync(tokenPath)) {
        const root = fs.readFileSync(tokenPath, 'utf8').trim();
        if (root.length >= 16) return root;
      }
    } catch {}
  }
  return null;
});

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createMainWindow();
  });
});

app.on('before-quit', () => {
  stopBackend();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
