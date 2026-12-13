const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('nyxDesktop', {
  launchBrowser: () => ipcRenderer.send('launch-browser'),
  downloadCA: () => ipcRenderer.send('download-ca'),
  // Returns the state after the backend accepted the toggle, so the caller can
  // keep its badge truthful instead of assuming the request succeeded.
  setProxyCapture: (active) => ipcRenderer.invoke('set-proxy-capture', active),
  ensureProxyCapture: (force = true) => ipcRenderer.invoke('ensure-proxy-capture', force),
  getProxyState: () => ipcRenderer.invoke('browser-proxy-state'),
  onProxyState: (callback) => {
    const listener = (_event, state) => callback(state);
    ipcRenderer.on('browser-proxy-state', listener);
    return () => ipcRenderer.removeListener('browser-proxy-state', listener);
  },
  getLinuxCaptureStatus: () => ipcRenderer.invoke('linux-capture-status'),
  installLinuxCapture: () => ipcRenderer.invoke('install-linux-capture'),
  getApiKey: () => ipcRenderer.invoke('get-api-key'),
  getSessionToken: () => ipcRenderer.invoke('get-session-token'),
  openTerminalHandoff: (payload) => ipcRenderer.invoke('open-terminal-handoff', payload),
});
