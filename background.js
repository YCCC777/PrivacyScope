importScripts('fflate.min.js');

// PrivacyScope — Background Service Worker
// Scans all installed extensions for privacy risks.
// AI extensions get deeper 7-dimension scoring + local alternative recommendations.
// Non-AI extensions get general permission-based scoring.

const AI_KEYWORDS = [
  'ai', 'gpt', 'copilot', 'chatgpt', 'openai', 'llm', 'gemini', 'claude',
  'bard', 'assistant', 'chat', 'summarize', 'rewrite', 'grammarly', 'jasper',
  'writesonic', 'compose', 'autocomplete', 'suggest', 'translate', 'deepl',
  'grammar', 'spell', 'writing', 'language model', 'neural', 'generate',
  'perplexity', 'phind', 'you.com'
];

// Known extensions with documented data-exfiltration incidents
const KNOWN_MALICIOUS = {
  'ofpnmcalabcbjgholdjcjblkibolbppb': {
    name: 'Monica AI',
    reason: 'requests all-sites access and cookies; security reports indicate page content is sent to remote servers'
  },
  'eanggfilgoajaocelnaflolkadkeghjp': {
    name: 'HARPA AI',
    reason: 'security reports indicate page content is transmitted to remote servers with no local-only option'
  },
  'lpcaedmchfhocbbapmcbpinfpgnhiddi': {
    name: 'Urban VPN',
    reason: 'security reports (2024) indicate AI chat sessions are collected on certain versions'
  }
};

const LOCAL_ALTERNATIVES = {
  writing: [
    { name: 'Ollama (local)', url: 'https://ollama.ai', desc: 'Run LLMs locally — zero data sent to any server' },
    { name: 'LM Studio', url: 'https://lmstudio.ai', desc: 'Local LLM runner, privacy-first design' }
  ],
  assistant: [
    { name: 'ChatGPT web (direct)', url: 'https://chat.openai.com', desc: 'Use AI directly in browser without extension permissions' },
    { name: 'Ollama (local)', url: 'https://ollama.ai', desc: 'Run LLMs fully offline' }
  ],
  translation: [
    { name: 'LibreTranslate', url: 'https://libretranslate.com', desc: 'Open-source translation, self-hostable' },
    { name: 'Argos Translate', url: 'https://argosopentech.com', desc: 'Fully offline translation engine' }
  ],
  grammar: [
    { name: 'LanguageTool (self-hosted)', url: 'https://dev.languagetool.org/http-server.html', desc: 'Run grammar checker locally, no data leaves your machine' }
  ]
};

// ── CWS pre-install scanning ──────────────────────────────────────────────────

function buildExtFromManifest(manifest, id) {
  const mv = manifest.manifest_version || 2;
  let permissions     = [];
  let hostPermissions = [];

  if (mv >= 3) {
    permissions     = manifest.permissions       || [];
    hostPermissions = manifest.host_permissions  || [];
  } else {
    // MV2: permissions array mixes API perms and host perms
    for (const p of (manifest.permissions || [])) {
      if (p.includes('://') || p === '<all_urls>') hostPermissions.push(p);
      else permissions.push(p);
    }
  }

  return {
    id,
    name:        manifest.name        || id,
    description: manifest.description || '',
    version:     manifest.version     || '',
    permissions,
    hostPermissions,
    homepageUrl: manifest.homepage_url || '',
    enabled:     true,
    type:        'extension',
  };
}

async function resolveCrxUrl(extensionId) {
  // v=0.0.0.0 signals "not installed" so Google returns a codebase download URL
  // instead of status="noupdate". Some extensions restrict direct CRX download
  // (returning 204) — those will show ? badge and scan-error in popup.
  const xParam = `id%3D${extensionId}%26v%3D0.0.0.0%26uc`;

  const xmlResp = await fetch(
    `https://clients2.google.com/service/update2/crx` +
    `?response=xml&prodversion=128.0.0.0&acceptformat=crx3,crx2&x=${xParam}`
  );
  if (xmlResp.ok) {
    const xml = await xmlResp.text();
    const match = xml.match(/codebase="([^"]+)"/);
    if (match) return match[1];
  }

  // Fallback: direct redirect (works for extensions that allow it)
  return (
    `https://clients2.google.com/service/update2/crx` +
    `?response=redirect&prodversion=128.0.0.0&acceptformat=crx3,crx2&x=${xParam}`
  );
}

async function fetchAndAssess(extensionId) {
  const crxUrl  = await resolveCrxUrl(extensionId);
  const response = await fetch(crxUrl);
  if (!response.ok) throw new Error(`CRX fetch failed: ${response.status}`);

  const buffer = await response.arrayBuffer();
  if (buffer.byteLength < 16) {
    throw new Error(`CRX response too small (${buffer.byteLength} bytes)`);
  }
  const view   = new DataView(buffer);

  // CRX magic check: both CRX2 and CRX3 start with 'Cr24'
  const magic =
    String.fromCharCode(view.getUint8(0)) +
    String.fromCharCode(view.getUint8(1)) +
    String.fromCharCode(view.getUint8(2)) +
    String.fromCharCode(view.getUint8(3));
  if (magic !== 'Cr24') throw new Error('Not a valid CRX file');

  const version = view.getUint32(4, true);
  let zipOffset;
  if (version === 3) {
    // CRX3: magic(4) + version(4) + headerSize(4) + header(N) + ZIP
    const headerSize = view.getUint32(8, true);
    zipOffset = 12 + headerSize;
  } else if (version === 2) {
    // CRX2: magic(4) + version(4) + pubkeyLen(4) + sigLen(4) + pubkey(N) + sig(M) + ZIP
    const pubkeyLen = view.getUint32(8, true);
    const sigLen    = view.getUint32(12, true);
    zipOffset = 16 + pubkeyLen + sigLen;
  } else {
    throw new Error(`Unsupported CRX version: ${version}`);
  }

  // Use .slice() (not subarray) so fflate receives a standalone Uint8Array
  const zipData = new Uint8Array(buffer).slice(zipOffset);

  const files       = fflate.unzipSync(zipData);
  const manifestRaw = files['manifest.json'];
  if (!manifestRaw) throw new Error('manifest.json not found in CRX');

  const manifest = JSON.parse(new TextDecoder().decode(manifestRaw));
  const ext      = buildExtFromManifest(manifest, extensionId);
  const result   = assess(ext);

  return result || { riskLevel: 'low', flags: [], score: 0 };
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function isAiExtension(ext) {
  if (KNOWN_MALICIOUS[ext.id]) return true;
  const text = ((ext.name || '') + ' ' + (ext.description || '')).toLowerCase();
  return AI_KEYWORDS.some(kw =>
    // Short keywords (≤3 chars) use word-boundary matching to avoid false
    // positives like "fair" → "ai" or "Airbnb" → "ai"
    kw.length <= 3 ? new RegExp(`\\b${kw}\\b`).test(text) : text.includes(kw)
  );
}

function getAltCategory(ext) {
  const text = ((ext.name || '') + ' ' + (ext.description || '')).toLowerCase();
  if (text.includes('grammar') || text.includes('spell') || text.includes('writing')) return 'grammar';
  if (text.includes('translat')) return 'translation';
  if (text.includes('assistant') || text.includes('chat') || text.includes('gpt')) return 'assistant';
  return 'writing';
}

// ── Scoring ───────────────────────────────────────────────────────────────────

function scoreAI(ext) {
  const perms = ext.permissions || [];
  const hostPerms = ext.hostPermissions || [];
  let score = 0;
  const flags = [];

  const hasBroadHost = hostPerms.includes('<all_urls>') ||
    hostPerms.some(p => p === '*://*/*' || p === 'http://*/*' || p === 'https://*/*');

  if (hasBroadHost) {
    score += 35;
    flags.push({ level: 'critical', text: 'Can read every page you visit — including banking, email, and medical sites' });
  } else if (hostPerms.length > 5) {
    score += 20;
    flags.push({ level: 'high', text: `Works on ${hostPerms.length} websites — page content may be sent to the AI company's servers` });
  } else if (hostPerms.length > 0) {
    score += 10;
    flags.push({ level: 'low', text: `Only works on ${hostPerms.length} specific website${hostPerms.length > 1 ? 's' : ''}` });
  }

  if (perms.includes('cookies')) {
    score += 25;
    const cookieText = hasBroadHost
      ? 'Can steal your login sessions from any website — including Telegram, Google, and banking apps'
      : 'Can access your login sessions — if misused, could impersonate you on websites';
    flags.push({ level: 'critical', text: cookieText });
  }
  if (perms.includes('history')) {
    score += 20;
    flags.push({ level: 'high', text: 'Can see every website you have ever visited' });
  }
  if (perms.includes('clipboardRead')) {
    score += 15;
    flags.push({ level: 'high', text: 'Can read anything you copy — including passwords and credit card numbers' });
  }
  if (perms.includes('tabs')) {
    score += 10;
    flags.push({ level: 'medium', text: 'Can see the titles and addresses of all your open tabs' });
  }
  if (perms.includes('webRequest') && hasBroadHost) {
    score += 20;
    flags.push({ level: 'critical', text: 'Can intercept your web traffic — including form submissions and login credentials' });
  }
  if (perms.includes('storage') && hasBroadHost) {
    score += 10;
    flags.push({ level: 'medium', text: 'Can build a persistent profile of your browsing habits over time' });
  }
  if (hasBroadHost && !ext.homepageUrl) {
    score += 5;
    flags.push({ level: 'low', text: 'No privacy policy link — you cannot verify how your data is handled' });
  }
  if (KNOWN_MALICIOUS[ext.id]) {
    score += 40;
    flags.unshift({ level: 'critical', text: `⚠️ Security researchers have reported: ${KNOWN_MALICIOUS[ext.id].reason}` });
  }

  return { score, flags, alternatives: LOCAL_ALTERNATIVES[getAltCategory(ext)] || LOCAL_ALTERNATIVES.writing };
}

function scoreGeneral(ext) {
  const perms = ext.permissions || [];
  const hostPerms = ext.hostPermissions || [];
  const allPerms = [...perms, ...hostPerms];
  let score = 0;
  const flags = [];

  const CRITICAL_PERMS = ['debugger', 'nativeMessaging', 'proxy', 'privacy'];
  const MEDIUM_PERMS = ['webRequest', 'webRequestBlocking', 'webNavigation', 'cookies',
    'history', 'browsingData', 'sessions', 'downloads', 'clipboardRead', 'clipboardWrite'];
  const LOW_PERMS = ['tabs', 'activeTab', 'scripting', 'contentSettings',
    'declarativeNetRequest', 'declarativeNetRequestWithHostAccess'];

  const specificHostPerms = [];
  const PERM_LABELS = {
    debugger:        'Has debugging access — can monitor and control your browser',
    nativeMessaging: 'Can communicate with programs installed on your computer',
    proxy:           'Can reroute all your internet traffic through another server',
    privacy:         'Can change your browser\'s privacy and security settings',
    cookies:         'Can read your login cookies — stored sessions for websites you\'re logged into',
    history:         'Can see every website you have ever visited',
    browsingData:    'Can delete your history, cookies, and saved passwords',
    sessions:        'Can see and restore your open tabs and windows',
    downloads:       'Can see and manage your downloaded files',
    clipboardRead:   'Can read anything you copy — including passwords',
    clipboardWrite:  'Can write to your clipboard without you knowing',
    webRequest:      'Can monitor your network activity',
    webNavigation:   'Can track every page you navigate to',
  };

  for (const p of allPerms) {
    if (CRITICAL_PERMS.includes(p)) {
      score += 30;
      flags.push({ level: 'critical', text: PERM_LABELS[p] || `Dangerous permission: ${p}` });
    } else if (p === '<all_urls>' || p === '*://*/*' || p === 'http://*/*' || p === 'https://*/*') {
      score += 20;
      flags.push({ level: 'high', text: 'Can read and interact with every website you visit' });
    } else if (p.includes('://') && (p.startsWith('*') || p.startsWith('http'))) {
      specificHostPerms.push(p);
    } else if (MEDIUM_PERMS.includes(p)) {
      score += 10;
      flags.push({ level: 'medium', text: PERM_LABELS[p] || `Sensitive permission: ${p}` });
    } else if (LOW_PERMS.includes(p)) score += 5;
    else score += 1;
  }
  if (specificHostPerms.length > 0) {
    score += Math.min(specificHostPerms.length * 3, 15);
    if (specificHostPerms.length <= 3) {
      flags.push({ level: 'low', text: `Only works on ${specificHostPerms.length} specific website${specificHostPerms.length > 1 ? 's' : ''}` });
    } else {
      const level = specificHostPerms.length >= 8 ? 'medium' : 'low';
      flags.push({ level, text: `Works on ${specificHostPerms.length} specific websites` });
    }
  }

  const hasBroadHost = hostPerms.includes('<all_urls>') ||
    hostPerms.some(p => p === '*://*/*' || p === 'http://*/*' || p === 'https://*/*');

  if (hasBroadHost && (perms.includes('webRequest') || perms.includes('webRequestBlocking'))) {
    score += 15;
    flags.push({ level: 'critical', text: 'Can intercept ALL web traffic' });
  }
  if (hasBroadHost && perms.includes('cookies')) {
    score += 15;
    flags.push({ level: 'critical', text: 'Can read cookies from all sites' });
  }
  if (KNOWN_MALICIOUS[ext.id]) {
    score += 50;
    flags.unshift({ level: 'critical', text: `⚠️ Security researchers have reported: ${KNOWN_MALICIOUS[ext.id].reason}` });
  }

  return { score, flags, alternatives: null };
}

// ── Assessment ────────────────────────────────────────────────────────────────

function assess(ext) {
  if (ext.id === chrome.runtime.id) return null;
  if (ext.type === 'hosted_app' || ext.type === 'packaged_app') return null;

  const isAI = isAiExtension(ext);
  const { score, flags, alternatives } = isAI ? scoreAI(ext) : scoreGeneral(ext);
  const allPerms = [...(ext.permissions || []), ...(ext.hostPermissions || [])];

  let riskLevel;
  if (score >= 60) riskLevel = 'critical';
  else if (score >= 35) riskLevel = 'high';
  else if (score >= 15) riskLevel = 'medium';
  else riskLevel = 'low';

  return {
    id: ext.id,
    name: ext.name,
    version: ext.version,
    enabled: ext.enabled,
    isAI,
    isKnownMalicious: !!KNOWN_MALICIOUS[ext.id],
    permissions: allPerms,
    score,
    riskLevel,
    flags,
    alternatives
  };
}

// ── Scan ──────────────────────────────────────────────────────────────────────

async function scan() {
  const stored = await new Promise(resolve =>
    chrome.storage.local.get('psPermSnapshot', d => resolve(d.psPermSnapshot || {}))
  );

  return new Promise(resolve => {
    chrome.management.getAll(extensions => {
      const newSnapshot = {};
      const results = extensions.map(ext => {
        const result = assess(ext);
        if (!result) return null;

        const allPerms = [...(ext.permissions || []), ...(ext.hostPermissions || [])];
        newSnapshot[ext.id] = allPerms;

        const prev = stored[ext.id];
        if (prev && prev.length > 0) {
          const gained = allPerms.filter(p => !prev.includes(p));
          if (gained.length > 0) {
            result.permChanged = true;
            result.newPerms = gained;
          }
        }
        return result;
      }).filter(Boolean).sort((a, b) => b.score - a.score);

      const summary = {
        total: results.length,
        critical: results.filter(r => r.riskLevel === 'critical').length,
        high: results.filter(r => r.riskLevel === 'high').length,
        medium: results.filter(r => r.riskLevel === 'medium').length,
        low: results.filter(r => r.riskLevel === 'low').length,
        knownMalicious: results.filter(r => r.isKnownMalicious).length,
        aiCount: results.filter(r => r.isAI).length,
        permChanges: results.filter(r => r.permChanged).length,
        scannedAt: new Date().toISOString()
      };

      chrome.storage.local.set({ psResults: results, psSummary: summary, psPermSnapshot: newSnapshot },
        () => resolve({ results, summary }));
    });
  });
}

function updateBadge(summary) {
  const risky = (summary.critical || 0) + (summary.high || 0);
  if (summary.knownMalicious > 0) {
    chrome.action.setBadgeText({ text: '!' });
    chrome.action.setBadgeBackgroundColor({ color: '#EF4444' });
  } else if (risky > 0) {
    chrome.action.setBadgeText({ text: String(risky) });
    chrome.action.setBadgeBackgroundColor({ color: summary.critical > 0 ? '#EF4444' : '#F97316' });
  } else {
    chrome.action.setBadgeText({ text: '✓' });
    chrome.action.setBadgeBackgroundColor({ color: '#22C55E' });
  }
}

// ── Listeners ─────────────────────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(async (details) => {
  const { summary } = await scan();
  updateBadge(summary);
  if (details.reason === 'install') {
    chrome.tabs.create({ url: chrome.runtime.getURL('about.html') });
  }
});

chrome.management.onInstalled.addListener(async () => { const { summary } = await scan(); updateBadge(summary); });
chrome.management.onEnabled.addListener(async () => { const { summary } = await scan(); updateBadge(summary); });
chrome.management.onDisabled.addListener(async () => { const { summary } = await scan(); updateBadge(summary); });
chrome.management.onUninstalled.addListener(async () => { const { summary } = await scan(); updateBadge(summary); });

// ── CWS badge: detect navigation to CWS detail pages ─────────────────────────

const BADGE_CONFIG = {
  critical: { text: '!!', color: '#EF4444' },
  high:     { text: '!',  color: '#F97316' },
  medium:   { text: '~',  color: '#EAB308' },
  low:      { text: '✓',  color: '#22C55E' },
};

async function handleCwsNavigation(details) {
  if (details.frameId !== 0) return;
  const extId = details.url.match(/([a-p]{32})(?:[/?#]|$)/)?.[1];
  if (!extId) return;

  const tabId = details.tabId;
  chrome.action.setBadgeText({ text: '…', tabId });
  chrome.action.setBadgeBackgroundColor({ color: '#888888', tabId });
  await chrome.storage.session.set({ [`cws_tab_${tabId}`]: { loading: true } });

  try {
    const result = await fetchAndAssess(extId);
    const cfg = BADGE_CONFIG[result.riskLevel] || BADGE_CONFIG.low;
    chrome.action.setBadgeText({ text: cfg.text, tabId });
    chrome.action.setBadgeBackgroundColor({ color: cfg.color, tabId });
    await chrome.storage.session.set({ [`cws_tab_${tabId}`]: result });
  } catch (err) {
    console.error('[PrivacyScope] CWS badge failed:', err);
    chrome.action.setBadgeText({ text: '?', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#888888', tabId });
    await chrome.storage.session.set({ [`cws_tab_${tabId}`]: { scanError: true } });
  }
}

const CWS_URL_FILTER = { url: [{ hostEquals: 'chromewebstore.google.com', pathPrefix: '/detail/' }] };
chrome.webNavigation.onCompleted.addListener(handleCwsNavigation, CWS_URL_FILTER);
chrome.webNavigation.onHistoryStateUpdated.addListener(handleCwsNavigation, CWS_URL_FILTER);

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove(`cws_tab_${tabId}`);
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.action === 'scanById') {
    if (!/^[a-p]{32}$/.test(msg.id)) {
      sendResponse({ error: true });
      return true;
    }
    fetchAndAssess(msg.id)
      .then(result => sendResponse(result))
      .catch(err => { console.error('[PrivacyScope] scanById failed:', err); sendResponse({ error: true }); });
    return true;
  }
  if (msg.action === 'scan') {
    scan().then(({ results, summary }) => { updateBadge(summary); sendResponse({ results, summary }); });
    return true;
  }
  if (msg.action === 'getResults') {
    chrome.storage.local.get(['psResults', 'psSummary'], data => {
      sendResponse({ results: data.psResults || [], summary: data.psSummary || null });
    });
    return true;
  }
});
