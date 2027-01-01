'use strict';

const { app, BrowserWindow, protocol, session, shell } = require('electron');
const { readFile } = require('node:fs/promises');
const path = require('node:path');

const home = 'guard://app/index.html';
const mime = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png' };
protocol.registerSchemesAsPrivileged([{ scheme: 'guard', privileges: { standard: true, secure: true, supportFetchAPI: true } }]);

async function serve(request) {
  const url = new URL(request.url);
  const name = url.pathname.slice(1);
  const type = mime[path.extname(name)];
  if (url.host !== 'app' || request.method !== 'GET' || !/^[a-z0-9.-]+$/.test(name) || !type) {
    return new Response(null, { status: 403 });
  }
  try {
    const data = await readFile(path.join(__dirname, 'web', name));
    return new Response(data, { headers: { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff' } });
  } catch {
    return new Response(null, { status: 404 });
  }
}

function openWindow() {
  const window = new BrowserWindow({
    title: 'Skill Guard', width: 1160, height: 840, minWidth: 380, minHeight: 520,
    icon: path.join(__dirname, 'web', 'icon.png'), backgroundColor: '#ffffff',
    autoHideMenuBar: true, show: false,
    webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true },
  });
  window.webContents.on('will-navigate', (event, url) => {
    if (url !== home) event.preventDefault();
  });
  window.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\/github\.com\/(?:nogongpal-pixel\/Skill-Guard|(?:openai|anthropics)\/skills\/tree\/[a-f0-9]{40}\/skills\/[a-z0-9._/-]+)$/i.test(url)) {
      shell.openExternal(url).catch(() => {});
    }
    return { action: 'deny' };
  });
  window.once('ready-to-show', () => window.show());
  window.loadURL(home);
}

app.whenReady().then(() => {
  protocol.handle('guard', serve);
  const profile = session.defaultSession;
  profile.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  profile.setPermissionCheckHandler(() => false);
  profile.webRequest.onBeforeRequest((details, done) => {
    const url = new URL(details.url);
    const allowed = ['guard://app', 'https://api.github.com', 'https://raw.githubusercontent.com'];
    done({ cancel: !allowed.includes(url.protocol + '//' + url.host) && !['data:', 'blob:'].includes(url.protocol) });
  });
  profile.on('will-download', (event, item) => {
    if (!item.getURL().startsWith('blob:guard://app/') || !/^skill-guard(-example)?\.json$/.test(item.getFilename())) {
      event.preventDefault();
    }
  });
  openWindow();
});
app.on('window-all-closed', () => app.quit());
