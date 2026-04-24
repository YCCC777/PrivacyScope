// PrivacyScope — Popup Controller

const RF_ICONS   = { critical: '🚨', high: '⚠️', medium: '⚡', low: 'ℹ️' };
const RISK_LABELS = {
  critical: 'Action needed',
  high:     'Review recommended',
  medium:   'Worth knowing',
  low:      'Looks safe'
};
const ACTION_GUIDANCE = {
  critical: 'High-risk permission combination detected. Verify the developer\'s identity and check the Privacy practices tab on the Chrome Web Store listing.',
  high:     'Research this extension — check the Permissions and Privacy practices tabs on its Chrome Web Store listing, and search for "[name] privacy" online.',
  medium:   'No immediate action needed. Verify that these permissions make sense for what the extension claims to do.',
  low:      'No action needed — this extension has minimal access.'
};
const AI_TOOLTIP = 'AI-powered extension — may send page content to external servers';

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showCwsBanner(result) {
  const el = document.getElementById('cws-banner');
  if (!el) return;

  if (result.loading) {
    el.className = 'loading';
    el.innerHTML = `<span class="cws-title">🔍 Scanning extension…</span>`;
    el.style.display = '';
    return;
  }

  if (result.scanError) {
    el.className = 'scan-error';
    el.innerHTML = `
      <span class="cws-title">⚠️ Could not scan this extension</span>
      <div class="cws-flags">The extension package could not be downloaded. Check manually on the Chrome Web Store.</div>
    `;
    el.style.display = '';
    return;
  }

  const HEADERS = {
    critical: '🚨 High risk — review carefully',
    high:     '⚠️ Review before installing',
    medium:   '⚡ Minor risks detected',
    low:      '✅ Low risk',
  };
  const level = result.riskLevel || 'low';
  const top2 = (result.flags || []).slice(0, 2).map(f => escHtml(f.text)).join('<br>');
  const showChecklist = (level === 'critical' || level === 'high');
  el.className = level;
  el.innerHTML = `
    <span class="cws-title">${HEADERS[level] || HEADERS.low}</span>
    <div class="cws-flags">${top2 || 'No high-risk permissions found.'}</div>
    ${showChecklist ? `<div class="cws-guidance">Check the <strong>Permissions</strong> and <strong>Privacy practices</strong> tabs on this page. <a class="cws-inv-link" href="#">Full investigation checklist ↗</a></div>` : ''}
  `;
  el.style.display = '';
}

let _allResults = [];
let _currentFilter = 'all';
let _trustedIds = new Set();

// ── Trust management ──────────────────────────────────────────────────────────

function loadTrusted() {
  return new Promise(resolve => {
    chrome.storage.local.get('psTrusted', data => {
      _trustedIds = new Set(data.psTrusted || []);
      resolve();
    });
  });
}

function setTrust(id, trusted) {
  if (trusted) _trustedIds.add(id); else _trustedIds.delete(id);
  chrome.storage.local.set({ psTrusted: [..._trustedIds] });
}

// ── Card rendering ────────────────────────────────────────────────────────────

function scorePercent(score) { return Math.min(100, Math.round(score)); }

function renderCard(ext) {
  const trusted = _trustedIds.has(ext.id);
  const card = document.createElement('div');
  card.className = `ext-card${trusted ? ' trusted' : ''}`;
  card.dataset.extId = ext.id;

  const aiTag    = ext.isAI ? `<span class="ext-ai-tag" title="${AI_TOOLTIP}">AI</span>` : '';
  const permBadge = ext.permChanged
    ? `<span class="perm-changed-badge" title="This extension gained new permissions since your last scan: ${(ext.newPerms || []).join(', ')}">⚠️ New permissions</span>`
    : '';
  const disabledNote = ext.enabled ? '' : `<span class="ext-disabled"> (disabled)</span>`;
  const pct = scorePercent(ext.score);

  const trustBtnHtml = trusted
    ? `<button class="btn-trust remove" data-id="${ext.id}">Remove trust</button>`
    : `<button class="btn-trust add"    data-id="${ext.id}">Mark as trusted</button>`;

  const cwsUrl = `https://chromewebstore.google.com/detail/${ext.id}`;

  const flagsHtml = (ext.flags || []).map(f => `
    <div class="risk-factor ${f.level}">
      <span class="rf-icon">${RF_ICONS[f.level] || 'ℹ️'}</span>
      <span>${f.text}</span>
    </div>`).join('');

  const altsHtml = (ext.alternatives || []).map(a =>
    `<div class="alt-item">
      <div class="alt-name">${a.name}</div>
      <div class="alt-desc">${a.desc}</div>
    </div>`).join('');

  const permChipsHtml = (ext.permissions || []).map(p => {
    const cls = ['<all_urls>','*://*/*','http://*/*','https://*/*'].includes(p) ? 'chip-critical'
              : ['cookies','history','debugger','nativeMessaging','proxy','clipboardRead','webRequest'].includes(p) ? 'chip-high'
              : ['tabs','browsingData','sessions','downloads','clipboardWrite'].includes(p) ? 'chip-medium'
              : 'chip-low';
    return `<span class="perm-chip ${cls}">${escHtml(p)}</span>`;
  }).join('');

  const trustedBodyHtml = trusted
    ? `<div class="trusted-notice">✅ You've marked this extension as trusted. Risk indicators are hidden.</div>`
    : `
      <div class="score-wrap" style="margin-bottom:8px;">
        <div class="score-bar"><div class="score-fill ${ext.riskLevel}" style="width:${pct}%"></div></div>
        <span class="score-num">${ext.score}</span>
      </div>
      <div class="action-guidance ${ext.riskLevel}">
        ${ACTION_GUIDANCE[ext.riskLevel] || ''}
      </div>
      ${flagsHtml ? `<div class="section-label">What this extension can access</div>${flagsHtml}` : ''}
      ${altsHtml  ? `<div class="section-label">Privacy-respecting alternatives</div>${altsHtml}` : ''}
      ${permChipsHtml ? `<div class="section-label perm-label">Declared permissions <span class="perm-label-hint">— verify on Chrome Web Store ↗</span></div><div class="perm-chips">${permChipsHtml}</div>` : ''}
      ${(ext.riskLevel === 'critical' || ext.riskLevel === 'high') ? `<a class="investigate-link" href="#">How to investigate this extension ↗</a>` : ''}
    `;

  const riskSection = trusted
    ? `<span class="risk-badge trusted-badge">Trusted by you</span>`
    : `<span class="risk-badge ${ext.riskLevel}">${RISK_LABELS[ext.riskLevel]}</span>`;

  card.innerHTML = `
    <div class="ext-header">
      <div class="risk-dot ${trusted ? 'trusted' : ext.riskLevel}"></div>
      <div class="ext-name-wrap">
        <span class="ext-name">${ext.name}${disabledNote}</span>
        ${permBadge}
      </div>
      ${aiTag}
      ${riskSection}
      <span class="expand-icon">▼</span>
    </div>
    <div class="ext-body">
      ${trustedBodyHtml}
      <div class="card-footer">
        <a class="cws-link" href="${cwsUrl}" target="_blank" rel="noopener">View on Chrome Web Store ↗</a>
        ${trustBtnHtml}
      </div>
    </div>`;

  card.querySelector('.ext-header').addEventListener('click', () => {
    const body = card.querySelector('.ext-body');
    const icon = card.querySelector('.expand-icon');
    body.classList.toggle('open');
    icon.textContent = body.classList.contains('open') ? '▲' : '▼';
  });

  card.querySelector('.btn-trust').addEventListener('click', (e) => {
    e.stopPropagation();
    const id = e.target.dataset.id;
    const nowTrusted = !_trustedIds.has(id);
    setTrust(id, nowTrusted);
    renderList();
  });

  card.querySelector('.cws-link').addEventListener('click', (e) => {
    e.stopPropagation();
    chrome.tabs.create({ url: e.target.href });
    e.preventDefault();
  });

  const invLink = card.querySelector('.investigate-link');
  if (invLink) {
    invLink.addEventListener('click', (e) => {
      e.stopPropagation();
      e.preventDefault();
      chrome.tabs.create({ url: chrome.runtime.getURL('about.html') + '#investigate' });
    });
  }

  return card;
}

// ── List rendering ────────────────────────────────────────────────────────────

function applyFilter(results, filter) {
  if (filter === 'ai')       return results.filter(r => r.isAI);
  if (filter === 'critical') return results.filter(r => r.riskLevel === 'critical');
  if (filter === 'high')     return results.filter(r => r.riskLevel === 'critical' || r.riskLevel === 'high');
  return results;
}

function renderList() {
  const extList = document.getElementById('ext-list');
  const filtered = applyFilter(_allResults, _currentFilter);

  // Trusted extensions go to the bottom
  const untrusted = filtered.filter(r => !_trustedIds.has(r.id));
  const trusted   = filtered.filter(r =>  _trustedIds.has(r.id));
  const ordered   = [...untrusted, ...trusted];

  extList.innerHTML = '';
  if (ordered.length === 0) {
    extList.innerHTML = `<div class="empty-state" style="display:block">No extensions match this filter.</div>`;
  } else {
    ordered.forEach(ext => extList.appendChild(renderCard(ext)));
  }
  extList.classList.remove('hidden');
}

function renderResults(results, summary) {
  document.getElementById('loading').classList.add('hidden');

  if (!results || results.length === 0) {
    document.getElementById('empty-state').classList.remove('hidden');
    return;
  }

  document.querySelector('#s-critical .s-num').textContent = summary.critical || 0;
  document.querySelector('#s-high .s-num').textContent     = summary.high     || 0;
  document.querySelector('#s-medium .s-num').textContent   = summary.medium   || 0;
  document.querySelector('#s-safe .s-num').textContent     = summary.low      || 0;
  document.getElementById('summary-bar').classList.remove('hidden');

  if (summary.knownMalicious > 0) {
    document.getElementById('malicious-banner').classList.remove('hidden');
  }

  if (summary.permChanges > 0) {
    const b = document.getElementById('perm-change-banner');
    b.textContent = `⚠️ ${summary.permChanges} extension${summary.permChanges > 1 ? 's have' : ' has'} gained new permissions since your last scan.`;
    b.classList.remove('hidden');
  }

  if (summary.scannedAt) {
    const d = new Date(summary.scannedAt);
    document.getElementById('scan-time').textContent =
      `Scanned ${d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} · ${summary.total} ext`;
  }

  _allResults = results;
  renderList();
}

// ── Scan ──────────────────────────────────────────────────────────────────────

function triggerScan() {
  document.getElementById('loading').classList.remove('hidden');
  document.getElementById('ext-list').classList.add('hidden');
  document.getElementById('empty-state').classList.add('hidden');
  document.getElementById('summary-bar').classList.add('hidden');
  document.getElementById('malicious-banner').classList.add('hidden');
  document.getElementById('perm-change-banner').classList.add('hidden');

  chrome.runtime.sendMessage({ action: 'scan' }, (data) => {
    if (chrome.runtime.lastError || !data) {
      document.getElementById('loading').innerHTML =
        `<span style="color:#fc8181">Scan failed — try reloading the extension.</span>`;
      return;
    }
    renderResults(data.results, data.summary);
  });
}

function loadResults() {
  chrome.runtime.sendMessage({ action: 'getResults' }, (data) => {
    if (chrome.runtime.lastError || !data || !data.summary) {
      triggerScan();
      return;
    }
    renderResults(data.results, data.summary);
  });
}

// ── Init ──────────────────────────────────────────────────────────────────────

document.getElementById('btn-rescan').addEventListener('click', triggerScan);

document.querySelectorAll('.filter-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    _currentFilter = btn.dataset.filter;
    renderList();
  });
});

document.getElementById('about-link').addEventListener('click', (e) => {
  e.preventDefault();
  chrome.tabs.create({ url: chrome.runtime.getURL('about.html') });
});

document.getElementById('support-link').addEventListener('click', (e) => {
  e.preventDefault();
  chrome.tabs.create({ url: chrome.runtime.getURL('about.html') + '#support' });
});

document.addEventListener('DOMContentLoaded', async () => {
  // Show CWS pre-install banner if on a CWS detail page
  const [cwsTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (cwsTab?.id) {
    const cwsKey = `cws_tab_${cwsTab.id}`;
    const cwsStored = await chrome.storage.session.get(cwsKey);
    if (cwsStored[cwsKey]) {
      showCwsBanner(cwsStored[cwsKey]);
      const invLink = document.querySelector('#cws-banner .cws-inv-link');
      if (invLink) {
        invLink.addEventListener('click', (e) => {
          e.preventDefault();
          chrome.tabs.create({ url: chrome.runtime.getURL('about.html') + '#investigate' });
        });
      }
    }
  }

  await loadTrusted();

  const SHORT = `Shows what extensions <strong>could</strong> access — not what they're doing.`;
  const FULL  = `This shows what extensions <strong>could</strong> access — not what they're actually doing. A high score means you should investigate, not panic.`;
  let disclaimerExpanded = false;

  document.getElementById('disclaimer-toggle').addEventListener('click', () => {
    disclaimerExpanded = !disclaimerExpanded;
    document.getElementById('disclaimer-body').innerHTML   = disclaimerExpanded ? FULL : SHORT;
    document.getElementById('disclaimer-toggle').textContent = disclaimerExpanded ? 'Show less ▴' : 'Learn more ▸';
  });

  loadResults();
});
