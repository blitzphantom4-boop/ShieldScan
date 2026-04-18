/**
 * ╔══════════════════════════════════════════════════════════════╗
 * ║  ShieldScan — App Controller (UI Layer)                     ║
 * ║  Responsibilities:                                          ║
 * ║    - Navigation & view switching                            ║
 * ║    - Input handling & paste detection                       ║
 * ║    - Scan flow orchestration                                ║
 * ║    - Result rendering                                       ║
 * ║    - History management (localStorage)                      ║
 * ║    - AI advisor integration                                 ║
 * ║    - Background canvas animation                            ║
 * ║    - Education content                                      ║
 * ║                                                             ║
 * ║  This file ONLY handles UI concerns.                        ║
 * ║  All analysis logic lives in analyzer.js (ShieldAnalyzer)  ║
 * ╚══════════════════════════════════════════════════════════════╝
 */

// ══════════════════════════════════════════════════════════════
// CONFIG
// ══════════════════════════════════════════════════════════════

const CONFIG = {
  AI_MODEL:     'claude-sonnet-4-20250514',
  AI_MAX_TOKENS: 1000,
  HISTORY_KEY:   'shieldscan_history',
  REPUTATION_KEY:'shieldscan_reputation',
  PRO_TOKEN_KEY: 'shieldscan_pro_token',
  MAX_HISTORY:   50,
  // Point to your backend. In production: change to your server URL.
  BACKEND_URL:   'http://localhost:3001',
  STEP_DELAYS: {
    full:   [500, 650, 550, 400, 500, 300],
    fast:   [200, 300, 250, 150, 0,   150],
    domain: [0,   500, 400, 300, 350, 200],
    ssl:    [600, 0,   0,   0,   0,   150],
  },
  STEP_IDS: ['ssl', 'brand', 'typo', 'keywords', 'structure', 'rules'],
};

// ══════════════════════════════════════════════════════════════
// PRO MANAGER
// Handles PRO token storage, feature gating, and upgrade UI.
// All API calls go through here — never raw fetch in UI code.
// ══════════════════════════════════════════════════════════════

const ProManager = {
  // ── Token storage ──────────────────────────────────────────
  getToken() {
    try { return localStorage.getItem(CONFIG.PRO_TOKEN_KEY) || null; }
    catch { return null; }
  },
  saveToken(token) {
    try { localStorage.setItem(CONFIG.PRO_TOKEN_KEY, token); }
    catch { /* storage unavailable */ }
  },
  clearToken() {
    try { localStorage.removeItem(CONFIG.PRO_TOKEN_KEY); }
    catch { /* storage unavailable */ }
  },

  // ── Status ─────────────────────────────────────────────────
  _status: null, // cached from last /api/user call

  async fetchStatus() {
    try {
      const res = await fetch(`${CONFIG.BACKEND_URL}/api/user`, {
        headers: this._authHeaders(),
      });
      if (!res.ok) throw new Error('Server error');
      this._status = await res.json();
      return this._status;
    } catch {
      // Backend not running — treat as free
      this._status = { isPro: false, plan: 'free', limits: { aiAnalysis: false, fullHistory: false, simulation: false } };
      return this._status;
    }
  },

  get isPro() {
    return this._status?.isPro || false;
  },

  get plan() {
    return this._status?.plan || 'free';
  },

  // ── Feature gates ──────────────────────────────────────────
  can(feature) {
    if (!this._status) return false;
    return this._status.limits?.[feature] ?? false;
  },

  // ── Auth headers for API calls ─────────────────────────────
  _authHeaders() {
    const token = this.getToken();
    const h = { 'Content-Type': 'application/json' };
    if (token) h['X-Pro-Token'] = token;
    return h;
  },

  // ── Analyze via backend ────────────────────────────────────
  async analyzeViaBackend(url, checks) {
    const res = await fetch(`${CONFIG.BACKEND_URL}/api/analyze`, {
      method:  'POST',
      headers: this._authHeaders(),
      body:    JSON.stringify({ url, checks: [...checks] }),
    });
    if (!res.ok) throw new Error(`Backend error ${res.status}`);
    return res.json();
  },

  // ── Activate PRO (test mode) ───────────────────────────────
  async activatePro(plan = 'trial') {
    const res = await fetch(`${CONFIG.BACKEND_URL}/api/subscribe`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ plan }),
    });
    if (!res.ok) throw new Error('Subscription failed');
    const data = await res.json();
    if (data.token) {
      this.saveToken(data.token);
      await this.fetchStatus(); // refresh status
    }
    return data;
  },
};

// ══════════════════════════════════════════════════════════════
// STATE
// ══════════════════════════════════════════════════════════════

const State = {
  currentMode:    'full',
  activeChecks:   new Set(['ssl','typo','keywords','tld','entropy','shortener','subdomains']),
  lastResult:     null,
  scanHistory:    [],
  reputation:     {},
  sessionStats:   { total: 0, danger: 0, safe: 0 },
  currentFilter:  'all',
};

// ══════════════════════════════════════════════════════════════
// DOM REFERENCES — centralized so renaming is easy
// ══════════════════════════════════════════════════════════════

const DOM = {
  // Nav
  navTabs:      () => document.querySelectorAll('.nav-tab'),
  statTotal:    () => document.getElementById('statTotal'),
  statDanger:   () => document.getElementById('statDanger'),

  // Scanner
  urlInput:     () => document.getElementById('urlInput'),
  btnScan:      () => document.getElementById('btnScan'),
  btnPaste:     () => document.getElementById('btnPaste'),
  modePills:    () => document.querySelectorAll('.mode-pill'),

  // Progress
  scanProgress: () => document.getElementById('scanProgress'),
  progressUrl:  () => document.getElementById('progressUrl'),
  progressSteps:() => document.getElementById('progressSteps'),
  radarPing:    () => document.getElementById('radarPing'),

  // Results
  results:      () => document.getElementById('results'),
  verdictHero:  () => document.getElementById('verdictHero'),
  verdictIconWrap: () => document.getElementById('verdictIconWrap'),
  verdictIcon:  () => document.getElementById('verdictIcon'),
  verdictLevel: () => document.getElementById('verdictLevel'),
  verdictTitle: () => document.getElementById('verdictTitle'),
  verdictReason:() => document.getElementById('verdictReason'),
  verdictUrl:   () => document.getElementById('verdictUrl'),
  compareBox:   () => document.getElementById('compareBox'),
  compareReal:  () => document.getElementById('compareReal'),
  compareFake:  () => document.getElementById('compareFake'),
  compareMethod:() => document.getElementById('compareMethod'),
  compareExplanation: () => document.getElementById('compareExplanation'),
  signalsList:  () => document.getElementById('signalsList'),
  analysisGrid: () => document.getElementById('analysisGrid'),
  aiBody:       () => document.getElementById('aiBody'),
  reputationPanel: () => document.getElementById('reputationPanel'),

  // History
  historyList:  () => document.getElementById('historyList'),
  filterPills:  () => document.querySelectorAll('.filter-pill'),

  // Education
  eduGrid:      () => document.getElementById('eduGrid'),

  // Modal
  protectionModal: () => document.getElementById('protectionModal'),
  protectionMessage: () => document.getElementById('protectionMessage'),
  protectionUrl: () => document.getElementById('protectionUrl'),

  // Toast
  toast:        () => document.getElementById('toast'),
  toastMsg:     () => document.getElementById('toastMsg'),
};

// ══════════════════════════════════════════════════════════════
// UTILITIES
// ══════════════════════════════════════════════════════════════

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function showToast(message, duration = 2800) {
  const toast  = DOM.toast();
  const msg    = DOM.toastMsg();
  msg.textContent = message;
  toast.classList.remove('hidden');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => toast.classList.add('hidden'), duration);
}

function timeAgo(ts) {
  const s = Math.floor((Date.now() - ts) / 1000);
  if (s < 60)  return `hace ${s}s`;
  if (s < 3600) return `hace ${Math.floor(s / 60)}m`;
  if (s < 86400) return `hace ${Math.floor(s / 3600)}h`;
  return `hace ${Math.floor(s / 86400)}d`;
}

function riskColors(riskLevel) {
  const map = {
    safe:    { color: 'var(--safe)',   bg: 'var(--safe-dim)',   border: 'var(--safe-border)' },
    warn:    { color: 'var(--warn)',   bg: 'var(--warn-dim)',   border: 'var(--warn-border)' },
    danger:  { color: 'var(--danger)', bg: 'var(--danger-dim)', border: 'var(--danger-border)' },
    phishing:{ color: 'var(--phishing)', bg: 'rgba(255,23,68,.08)', border: 'rgba(255,23,68,.5)' },
  };
  return map[riskLevel] || map.safe;
}

// ══════════════════════════════════════════════════════════════
// PERSISTENCE — localStorage wrappers
// ══════════════════════════════════════════════════════════════

const Storage = {
  loadHistory() {
    try { return JSON.parse(localStorage.getItem(CONFIG.HISTORY_KEY)) || []; }
    catch { return []; }
  },
  saveHistory(arr) {
    try { localStorage.setItem(CONFIG.HISTORY_KEY, JSON.stringify(arr.slice(0, CONFIG.MAX_HISTORY))); }
    catch { /* quota exceeded */ }
  },
  loadReputation() {
    try { return JSON.parse(localStorage.getItem(CONFIG.REPUTATION_KEY)) || {}; }
    catch { return {}; }
  },
  saveReputation(obj) {
    try { localStorage.setItem(CONFIG.REPUTATION_KEY, JSON.stringify(obj)); }
    catch { /* quota exceeded */ }
  },
};

// ══════════════════════════════════════════════════════════════
// NAVIGATION
// ══════════════════════════════════════════════════════════════

function initNavigation() {
  DOM.navTabs().forEach(tab => {
    tab.addEventListener('click', () => {
      DOM.navTabs().forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      const viewId = tab.dataset.view;
      document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
      document.getElementById('view-' + viewId)?.classList.add('active');
      if (viewId === 'history') renderHistory();
    });
  });
}

function initResultTabs() {
  document.getElementById('tabsBar')?.addEventListener('click', e => {
    const tab = e.target.closest('.result-tab');
    if (!tab) return;
    document.querySelectorAll('.result-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById('tab-' + tab.dataset.tab)?.classList.add('active');
  });
}

// ══════════════════════════════════════════════════════════════
// MODE & CHECKS
// ══════════════════════════════════════════════════════════════

const MODE_CHECK_PRESETS = {
  full:   ['ssl', 'typo', 'keywords', 'tld', 'entropy', 'shortener', 'subdomains'],
  fast:   ['ssl', 'typo', 'keywords', 'tld'],
  domain: ['typo', 'tld', 'subdomains', 'entropy'],
  ssl:    ['ssl'],
};

function initModeSelector() {
  DOM.modePills().forEach(pill => {
    pill.addEventListener('click', () => {
      DOM.modePills().forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      State.currentMode = pill.dataset.mode;
      State.activeChecks = new Set(MODE_CHECK_PRESETS[State.currentMode] || MODE_CHECK_PRESETS.full);
    });
  });
}

// ══════════════════════════════════════════════════════════════
// SCAN FLOW
// ══════════════════════════════════════════════════════════════

async function startScan() {
  const url = DOM.urlInput().value.trim();
  if (!url) {
    DOM.urlInput().classList.add('shake');
    setTimeout(() => DOM.urlInput().classList.remove('shake'), 500);
    return;
  }

  const result = ShieldAnalyzer.analyze(url, State.activeChecks);
  if (!result) {
    showToast('❌ URL no válida. Incluye https:// o escribe un dominio válido.');
    DOM.urlInput().classList.add('shake');
    setTimeout(() => DOM.urlInput().classList.remove('shake'), 500);
    return;
  }

  // Lock UI
  DOM.btnScan().disabled = true;
  DOM.btnScan().classList.add('scanning');

  // Pre-compute result so animation can reference risk level
  State._pendingResult = result;

  // Show progress
  showScanProgress(url);
  await runScanSteps();
  hideScanProgress();

  // Render
  renderResults(result);

  // Unlock
  DOM.btnScan().disabled = false;
  DOM.btnScan().classList.remove('scanning');
}

function showScanProgress(url) {
  DOM.results().classList.add('hidden');
  DOM.scanProgress().classList.remove('hidden');
  DOM.progressUrl().textContent = url.length > 60 ? url.slice(0, 60) + '…' : url;
  // Reset steps
  document.querySelectorAll('.pstep').forEach(s => {
    s.classList.remove('active', 'done');
    const txt = s.dataset.origText || s.textContent;
    s.dataset.origText = txt;
    s.textContent = txt;
  });
}

function hideScanProgress() {
  DOM.scanProgress().classList.add('hidden');
}

async function runScanSteps() {
  const delays = CONFIG.STEP_DELAYS[State.currentMode] || CONFIG.STEP_DELAYS.full;
  const steps  = document.querySelectorAll('.pstep');
  const result = State._pendingResult; // peek at result to tune animation

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    let delay  = delays[i] ?? 350;
    if (delay === 0) continue;

    // Decelerate: last two steps take longer for dramatic effect
    if (i >= steps.length - 2) delay = Math.round(delay * 1.6);

    step.classList.add('active');
    const origText = step.dataset.origText;
    step.textContent = origText.replace(/^[\S]+\s/, '⟳ ');

    await sleep(delay);

    step.textContent = origText.replace(/^[\S]+\s/, '✓ ');
    step.classList.remove('active');
    step.classList.add('done');

    // Trigger radar ping on brand-check step
    if (i === 1) {
      const ping = DOM.radarPing();
      // Strong red ping on danger, normal on others
      const isDanger = result && result.riskLevel === 'danger';
      ping.dataset.danger = isDanger ? 'true' : 'false';
      ping.classList.remove('active');
      void ping.offsetWidth; // force reflow
      ping.classList.add('active');
    }
  }

  await sleep(150);
}

// ══════════════════════════════════════════════════════════════
// RENDER RESULTS
// ══════════════════════════════════════════════════════════════

function renderResults(result) {
  State.lastResult = result;

  // ── Global theme: apply risk class to body for full-page color change ──
  document.body.dataset.risk = result.riskLevel;

  // ── Verdict hero ──────────────────────────────────────────
  const hero = DOM.verdictHero();
  hero.className = `verdict-hero ${result.riskLevel}`;

  const iconMap = { safe: '✅', warn: '⚠️', danger: '🚨', phishing: '☠️' };
  DOM.verdictIcon().textContent = result.riskEmoji || iconMap[result.riskLevel];
  DOM.verdictIconWrap().style.color = riskColors(result.riskLevel).color;

  DOM.verdictLevel().className  = `verdict-level ${result.riskLevel}`;
  DOM.verdictLevel().textContent = result.riskLabel;

  // ── Human-friendly verdict message ───────────────────────
  DOM.verdictTitle().textContent  = getHumanTitle(result);
  DOM.verdictReason().textContent = getHumanReason(result);
  DOM.verdictUrl().textContent    = result.url;

  // ── Compare box ───────────────────────────────────────────
  if (result.typoInfo) {
    const ti = result.typoInfo;
    const realBase = ti.official.split('.')[0];
    DOM.compareBox().classList.remove('hidden');
    DOM.compareReal().textContent = ti.official;
    DOM.compareFake().innerHTML =
      ShieldAnalyzer.generateDiffHtml(realBase, ti.domFakeBase) +
      `<span class="char-match">${ti.domFake.slice(ti.domFakeBase.length)}</span>`;
    DOM.compareMethod().textContent = ti.methodLabel;
    DOM.compareExplanation().textContent =
      ShieldAnalyzer.explainTyposquatting(realBase, ti.domFakeBase);
  } else {
    DOM.compareBox().classList.add('hidden');
  }

  // ── Signals list ──────────────────────────────────────────
  renderSignals(result.flags);

  // ── Analysis cards ────────────────────────────────────────
  renderCards(result.flags, result);

  // ── Reputation ────────────────────────────────────────────
  updateReputation(result);
  renderReputation(result);

  // ── Simulation section ────────────────────────────────────
  renderSimulation(result);

  // ── Show results ──────────────────────────────────────────
  DOM.results().classList.remove('hidden');

  // Reset to first tab
  document.querySelectorAll('.result-tab').forEach((t, i) => t.classList.toggle('active', i === 0));
  document.querySelectorAll('.tab-content').forEach((c, i) => c.classList.toggle('active', i === 0));

  DOM.results().scrollIntoView({ behavior: 'smooth', block: 'start' });

  // ── Stats ─────────────────────────────────────────────────
  State.sessionStats.total++;
  if (result.riskLevel === 'danger') State.sessionStats.danger++;
  if (result.riskLevel === 'safe')   State.sessionStats.safe++;
  DOM.statTotal().textContent  = State.sessionStats.total;
  DOM.statDanger().textContent = State.sessionStats.danger;

  // ── History ───────────────────────────────────────────────
  addToHistory(result);

  // ── AI (async, non-blocking) ──────────────────────────────
  fetchAIAnalysis(result);
}

// ── SIGNALS LIST ─────────────────────────────────────────────

function renderSignals(flags) {
  const list = DOM.signalsList();
  list.innerHTML = '';

  if (!flags.length) {
    list.innerHTML = '<div class="empty-state"><div class="empty-icon">🛡️</div><div class="empty-text">Sin señales detectadas.</div></div>';
    return;
  }

  const badgeLabels = { critical: 'CRÍTICO', warning: 'ALERTA', good: 'OK', info: 'INFO' };

  flags.forEach(flag => {
    const div = document.createElement('div');
    div.className = `signal ${flag.severity}`;
    div.innerHTML = `
      <span class="signal-icon">${flag.icon}</span>
      <div class="signal-body">
        <strong>${flag.label}</strong>
        <span>${flag.detail}</span>
      </div>
      <span class="signal-badge">${badgeLabels[flag.severity] || 'INFO'}</span>
    `;
    list.appendChild(div);
  });
}

// ── ANALYSIS CARDS GRID ───────────────────────────────────────

function renderCards(flags, result) {
  const grid = DOM.analysisGrid();
  grid.innerHTML = '';

  flags.forEach(flag => {
    const card = document.createElement('div');
    card.className = `analysis-card ${flag.severity === 'critical' ? 'danger' : flag.severity === 'warning' ? 'warn' : 'safe'}`;

    const statusIcon = { critical: '❌', warning: '⚠️', good: '✅', info: 'ℹ️' }[flag.severity];
    const barColor   = { critical: 'var(--danger)', warning: 'var(--warn)', good: 'var(--safe)', info: 'var(--cyan)' }[flag.severity];
    const score      = flag.score ?? 50;

    card.innerHTML = `
      <div class="card-header">
        <div class="card-icon-label">
          <span class="card-icon">${flag.icon}</span>
          <span class="card-label">${flag.label}</span>
        </div>
        <span class="card-status-icon">${statusIcon}</span>
      </div>
      <div class="card-value ${flag.severity === 'critical' ? 'danger' : flag.severity === 'warning' ? 'warn' : 'safe'}">
        ${{ critical: 'Fallo crítico', warning: 'Advertencia', good: 'Verificado', info: 'Informativo' }[flag.severity]}
      </div>
      <div class="card-detail">${flag.detail}</div>
      <div class="card-bar-bg">
        <div class="card-bar-fill" style="background:${barColor}" data-score="${score}"></div>
      </div>
    `;
    grid.appendChild(card);
  });

  // Animate bars after render
  requestAnimationFrame(() => {
    document.querySelectorAll('.card-bar-fill').forEach(bar => {
      bar.style.width = bar.dataset.score + '%';
    });
  });
}

// ── REPUTATION SYSTEM ─────────────────────────────────────────

function updateReputation(result) {
  const key = result.domain;
  if (!State.reputation[key]) {
    State.reputation[key] = { domain: key, scans: 0, danger: 0, warn: 0, safe: 0, history: [] };
  }
  State.reputation[key].scans++;
  State.reputation[key][result.riskLevel]++;
  State.reputation[key].history.push({ risk: result.riskLevel, ts: result.timestamp });
  if (State.reputation[key].history.length > 20) State.reputation[key].history.shift();
  Storage.saveReputation(State.reputation);
}

function renderReputation(result) {
  const panel = DOM.reputationPanel();
  const rep   = State.reputation[result.domain];
  if (!rep) { panel.innerHTML = '<div class="empty-state"><div class="empty-text">Sin datos de reputación aún.</div></div>'; return; }

  const avgRisk = rep.danger / rep.scans;
  const repScore = Math.round((1 - avgRisk) * 100);
  const repLevel = repScore >= 75 ? 'safe' : repScore >= 45 ? 'warn' : 'danger';
  const colors   = riskColors(repLevel);

  panel.innerHTML = `
    <div class="rep-header">
      <div>
        <div class="rep-title">${result.domain}</div>
        <div class="rep-subtitle">Reputación acumulada en esta sesión</div>
      </div>
    </div>
    <div class="rep-score-wrap">
      <div class="rep-score-circle" style="border-color:${colors.color};color:${colors.color}">
        ${repScore}
      </div>
      <div class="rep-history-bar">
        <div class="rep-bar-label">Historial de riesgo (${rep.scans} análisis)</div>
        <div class="rep-bar-track">
          <div class="rep-bar-fill" style="width:${repScore}%;background:${colors.color}"></div>
        </div>
      </div>
    </div>
    <div class="rep-stat-row">
      <div class="rep-stat">
        <span class="rep-stat-n">${rep.scans}</span>
        <span class="rep-stat-l">Total análisis</span>
      </div>
      <div class="rep-stat">
        <span class="rep-stat-n" style="color:var(--danger)">${rep.danger}</span>
        <span class="rep-stat-l">Peligrosos</span>
      </div>
      <div class="rep-stat">
        <span class="rep-stat-n" style="color:var(--safe)">${rep.safe}</span>
        <span class="rep-stat-l">Seguros</span>
      </div>
    </div>
  `;
}

// ══════════════════════════════════════════════════════════════
// AI ADVISOR — routed through backend (API key stays server-side)
// Falls back to direct call if backend is not running.
// ══════════════════════════════════════════════════════════════

async function fetchAIAnalysis(result) {
  const el = DOM.aiBody();

  // PRO gate: show locked state for free users
  if (!ProManager.can('aiAnalysis')) {
    el.innerHTML = `
      <div class="pro-gate">
        <div class="pro-gate-icon">🤖</div>
        <div class="pro-gate-title">Diagnóstico IA — Solo PRO</div>
        <p class="pro-gate-text">Los usuarios PRO reciben un análisis en lenguaje natural explicando exactamente qué técnica usó el atacante y qué hacer.</p>
        <button class="btn-upgrade-inline" onclick="showUpgradeModal()">⚡ Activar PRO</button>
      </div>`;
    return;
  }

  el.innerHTML = '<span class="typing-cursor">Generando diagnóstico</span>';

  // Try backend first (AI key is server-side)
  try {
    const backendResult = await ProManager.analyzeViaBackend(result.url, State.activeChecks);
    if (backendResult.aiExplanation) {
      el.textContent = backendResult.aiExplanation;
      return;
    }
  } catch {
    // Backend not running — fall through to direct call
  }

  // Direct Claude call fallback (for when backend is offline)
  const critList    = result.criticalHits.length ? result.criticalHits.join('; ') : 'Ninguno crítico';
  const flagSummary = result.flags.map(f => `[${f.severity.toUpperCase()}] ${f.label}: ${f.detail}`).join('\n');
  const typoContext = result.typoInfo
    ? `\nTYPOSQUATTING DETECTADO: "${result.domain}" imita a "${result.typoInfo.official}" mediante ${result.typoInfo.methodLabel}.`
    : '';

  const prompt = `Eres un experto en ciberseguridad explicando resultados a un usuario no técnico. El sistema de REGLAS ya tomó la decisión — tu rol es SOLO EXPLICAR en lenguaje claro y humano.

URL analizada: ${result.url}
Dominio: ${result.domain}
Decisión del sistema: ${result.riskLabel}
Razón principal: ${result.mainReason}
Indicadores críticos: ${critList}
Señales detectadas:
${flagSummary}
${typoContext}

Escribe exactamente 4 oraciones en español, sin markdown, sin listas:
1. Qué encontró el sistema y por qué importa
2. La técnica específica usada (si aplica)
3. Qué DEBE HACER el usuario ahora mismo
4. Una recomendación general de prevención

Sé directo, empático y sin tecnicismos. No repitas el nivel de riesgo textualmente.`;

  try {
    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: CONFIG.AI_MODEL, max_tokens: CONFIG.AI_MAX_TOKENS, messages: [{ role: 'user', content: prompt }] }),
    });
    const data = await response.json();
    el.textContent = data.content?.[0]?.text || localAIFallback(result);
  } catch {
    el.textContent = localAIFallback(result);
  }
}

function localAIFallback(result) {
  const map = {
    danger: `El sistema detectó señales graves que indican un sitio de phishing. ${result.mainReason} No ingreses ningún dato personal, contraseña ni información financiera. Ante cualquier duda, accede al sitio oficial escribiendo la URL directamente en tu navegador, nunca desde un enlace recibido por mensaje.`,
    warn:   `Se encontraron señales de alerta que merecen precaución. ${result.mainReason} Verifica la fuente del enlace antes de ingresar cualquier dato personal. Una regla de oro: los sitios legítimos no te piden credenciales a través de links en correos o mensajes.`,
    safe:   `No se activaron reglas críticas en este análisis. ${result.mainReason} Aunque la herramienta no detectó amenazas, siempre verifica que el dominio sea el correcto antes de ingresar contraseñas o datos financieros. Ninguna herramienta garantiza seguridad absoluta.`,
  };
  return map[result.riskLevel] || map.safe;
}

// ══════════════════════════════════════════════════════════════
// HISTORY
// ══════════════════════════════════════════════════════════════

function addToHistory(result) {
  const entry = {
    url:       result.url,
    domain:    result.domain,
    riskLevel: result.riskLevel,
    riskLabel: result.riskLabel,
    reason:    result.mainReason,
    timestamp: result.timestamp,
  };

  State.scanHistory.unshift(entry);
  if (State.scanHistory.length > CONFIG.MAX_HISTORY) State.scanHistory.pop();
  Storage.saveHistory(State.scanHistory);
}

function renderHistory() {
  renderHistoryStats();
  const list   = DOM.historyList();
  const filter = State.currentFilter;

  const filtered = filter === 'all'
    ? State.scanHistory
    : State.scanHistory.filter(h => h.riskLevel === filter);

  if (!filtered.length) {
    list.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">🕒</div>
        <div class="empty-text">${filter === 'all' ? 'Aún no has analizado ninguna URL' : `Sin resultados "${filter}"`}</div>
      </div>`;
    return;
  }

  const colors = { safe: 'var(--safe)', warn: 'var(--warn)', danger: 'var(--danger)' };

  list.innerHTML = filtered.map((h, i) => `
    <div class="history-item" data-index="${i}">
      <div class="history-dot" style="background:${colors[h.riskLevel]}"></div>
      <div class="history-url">${h.url}</div>
      <span class="history-risk ${h.riskLevel}">${h.riskLabel || h.riskLevel.toUpperCase()}</span>
      <span class="history-time">${timeAgo(h.timestamp)}</span>
      <button class="history-rerun" data-url="${h.url}">↺ Re-analizar</button>
    </div>
  `).join('');

  // Re-analyze buttons
  list.querySelectorAll('.history-rerun').forEach(btn => {
    btn.addEventListener('click', e => {
      e.stopPropagation();
      goToScanner(btn.dataset.url);
    });
  });
}

function goToScanner(url) {
  // Switch to scanner view
  DOM.navTabs().forEach(t => t.classList.toggle('active', t.dataset.view === 'scanner'));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === 'view-scanner'));
  DOM.urlInput().value = url;
  DOM.urlInput().focus();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function initHistoryFilters() {
  DOM.filterPills().forEach(pill => {
    pill.addEventListener('click', () => {
      DOM.filterPills().forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      State.currentFilter = pill.dataset.filter;
      renderHistory();
    });
  });

  document.getElementById('btnClearHistory')?.addEventListener('click', () => {
    State.scanHistory = [];
    Storage.saveHistory([]);
    renderHistory();
    showToast('🗑️ Historial eliminado');
  });
}

// ══════════════════════════════════════════════════════════════
// PROTECTION MODE MODAL
// ══════════════════════════════════════════════════════════════

function showProtectionModal(result) {
  const modal = DOM.protectionModal();
  DOM.protectionMessage().textContent =
    `Las reglas de seguridad marcaron este sitio como "${result.riskLabel}". ${result.mainReason}`;
  DOM.protectionUrl().textContent = result.url;
  modal.classList.remove('hidden');
}

function initProtectionModal() {
  document.getElementById('btnProtection')?.addEventListener('click', () => {
    if (State.lastResult) showProtectionModal(State.lastResult);
  });

  document.getElementById('btnGoBack')?.addEventListener('click', () => {
    DOM.protectionModal().classList.add('hidden');
  });

  document.getElementById('btnStillGo')?.addEventListener('click', () => {
    DOM.protectionModal().classList.add('hidden');
    showToast('⚠️ Accediste a un sitio marcado como peligroso. Procede bajo tu responsabilidad.');
  });
}

// ══════════════════════════════════════════════════════════════
// RESULT ACTIONS
// ══════════════════════════════════════════════════════════════

function initResultActions() {
  document.getElementById('btnNewScan')?.addEventListener('click', () => {
    DOM.results().classList.add('hidden');
    document.body.dataset.risk = '';
    DOM.urlInput().value = '';
    DOM.urlInput().focus();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  document.getElementById('btnExplain')?.addEventListener('click', () => {
    // Switch to AI tab (index 3 now that simulation is tab 2)
    const tabs     = document.querySelectorAll('.result-tab');
    const contents = document.querySelectorAll('.tab-content');
    tabs.forEach((t, i)     => t.classList.toggle('active', i === 3));
    contents.forEach((c, i) => c.classList.toggle('active', i === 3));
    document.getElementById('tab-ai')?.scrollIntoView({ behavior: 'smooth' });
  });

  document.getElementById('btnCopyReport')?.addEventListener('click', copyReport);
  document.getElementById('btnExportJson')?.addEventListener('click', exportJson);
  document.getElementById('btnShare')?.addEventListener('click', shareResult);
}

function copyReport() {
  if (!State.lastResult) return;
  const r = State.lastResult;
  const lines = [
    '══════════════════════════════════',
    '  SHIELDSCAN — Reporte de Análisis',
    '══════════════════════════════════',
    `URL:     ${r.url}`,
    `Dominio: ${r.domain}`,
    `Riesgo:  ${r.riskLabel}`,
    `Razón:   ${r.mainReason}`,
    '',
    'SEÑALES DETECTADAS:',
    ...r.flags.map(f => `  [${f.severity.toUpperCase()}] ${f.icon} ${f.label}\n    → ${f.detail}`),
    '',
    `Análisis: ${new Date(r.timestamp).toLocaleString()}`,
    'Generado por ShieldScan v3.0',
  ];
  navigator.clipboard.writeText(lines.join('\n'))
    .then(() => showToast('📋 Reporte copiado al portapapeles'))
    .catch(() => showToast('❌ No se pudo copiar'));
}

function exportJson() {
  if (!State.lastResult) return;
  const blob = new Blob([JSON.stringify(State.lastResult, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `shieldscan-${State.lastResult.domain}-${Date.now()}.json`;
  a.click();
  showToast('⬇️ Archivo JSON descargado');
}

function shareResult() {
  if (!State.lastResult) return;
  const r = State.lastResult;
  const text = `ShieldScan analizó: ${r.url}\nResultado: ${r.riskLabel} — ${r.mainReason}`;
  if (navigator.share) {
    navigator.share({ title: 'ShieldScan — Resultado', text }).catch(() => {});
  } else {
    navigator.clipboard.writeText(text).then(() => showToast('🔗 Resultado copiado para compartir'));
  }
}

// ══════════════════════════════════════════════════════════════
// PASTE DETECTION
// ══════════════════════════════════════════════════════════════

function initPasteDetection() {
  // Paste button
  DOM.btnPaste()?.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text.trim()) {
        DOM.urlInput().value = text.trim();
        DOM.urlInput().focus();
        showToast('📋 URL pegada desde portapapeles');
      }
    } catch {
      showToast('⚠️ Permite el acceso al portapapeles para usar esta función');
    }
  });

  // Enter key
  DOM.urlInput()?.addEventListener('keydown', e => {
    if (e.key === 'Enter') startScan();
  });

  // Auto-scan and visual feedback on paste
  DOM.urlInput()?.addEventListener('paste', () => {
    setTimeout(() => {
      const val = DOM.urlInput().value.trim();
      if (!val.includes('.')) return;

      // Visual flash
      DOM.urlInput().style.borderColor = 'var(--cyan)';
      setTimeout(() => { DOM.urlInput().style.borderColor = ''; }, 700);

      // Auto-scan after short delay (lets user see what was pasted)
      showToast('🔗 URL detectada — analizando automáticamente…', 2000);
      setTimeout(() => startScan(), 900);
    }, 10);
  });
}

// ══════════════════════════════════════════════════════════════
// HUMAN-FRIENDLY MESSAGES
// Replaces raw technical verdicts with clear user-facing language
// ══════════════════════════════════════════════════════════════

function getHumanTitle(result) {
  if (result.riskLevel === 'danger') {
    if (result.typoInfo) return `Este sitio se hace pasar por ${result.typoInfo.brand}`;
    if (result.criticalHits.length >= 2) return 'Este enlace es una trampa de phishing';
    return 'Este enlace podría robarte información';
  }
  if (result.riskLevel === 'warn') {
    return 'Este enlace tiene señales sospechosas';
  }
  return 'Este enlace parece seguro';
}

function getHumanReason(result) {
  if (result.riskLevel === 'danger') {
    if (result.typoInfo) {
      const { brand, official, domFakeBase } = result.typoInfo;
      return `El dominio "${domFakeBase}" fue diseñado para parecer "${official}", pero no lo es. ` +
             `Si ingresas tu contraseña aquí, se la estarías dando a un atacante, no a ${brand}.`;
    }
    return `Se detectaron señales graves: ${result.mainReason} No ingreses datos personales.`;
  }
  if (result.riskLevel === 'warn') {
    return `Hay algunas señales de alerta. ${result.mainReason} Verifica bien antes de ingresar cualquier dato.`;
  }
  return `No encontramos amenazas conocidas. Aun así, siempre revisa que el dominio sea el correcto antes de ingresar contraseñas.`;
}

// ══════════════════════════════════════════════════════════════
// SIMULATION — "¿Qué podría pasar si entras?"
// Pure UI rendering. Scenarios are derived from analysis flags.
// ══════════════════════════════════════════════════════════════

/**
 * Derives realistic attack scenarios from the analysis result.
 * This is UI-layer logic: it maps flag IDs → human attack descriptions.
 * NO analysis logic here — only presentation.
 * @param {AnalysisResult} result
 * @returns {Array<{icon, title, description, severity}>}
 */
function deriveSimulationScenarios(result) {
  const scenarios = [];
  const flagIds = new Set(result.flags.map(f => f.id));
  const risk = result.riskLevel;

  if (risk === 'safe') return [];

  if (result.typoInfo) {
    scenarios.push({
      icon: '🪤',
      title: 'Página de inicio de sesión falsa',
      description: `Verías una página visualmente idéntica a ${result.typoInfo.official}. Si escribes tu contraseña, va directo al atacante.`,
      severity: 'critical',
    });
  }

  if (flagIds.has('keywords') || flagIds.has('typo')) {
    scenarios.push({
      icon: '🔑',
      title: 'Robo de credenciales',
      description: 'El formulario de login envía usuario y contraseña a un servidor controlado por el atacante, no al sitio real.',
      severity: 'critical',
    });
  }

  if (flagIds.has('tld') || flagIds.has('entropy')) {
    scenarios.push({
      icon: '↪️',
      title: 'Redirección silenciosa',
      description: 'El sitio podría redirigirte a otro dominio malicioso, instalando malware o recopilando cookies de sesión.',
      severity: 'warning',
    });
  }

  if (flagIds.has('shortener')) {
    scenarios.push({
      icon: '🎭',
      title: 'Destino oculto',
      description: 'El acortador de URL puede llevarte a cualquier sitio. No sabes adónde vas hasta que ya es tarde.',
      severity: 'warning',
    });
  }

  if (risk === 'danger' && scenarios.length < 2) {
    scenarios.push({
      icon: '💳',
      title: 'Robo de datos financieros',
      description: 'Sitios de phishing frecuentemente piden datos de tarjeta de crédito, cuentas bancarias o billeteras de criptomonedas.',
      severity: 'critical',
    });
  }

  if (scenarios.length > 0) {
    scenarios.push({
      icon: '🛡️',
      title: '¿Qué hacer?',
      description: 'Cierra esta pestaña. Si llegaste desde un correo o mensaje, márcalo como phishing. Si ya ingresaste datos, cambia tu contraseña inmediatamente en el sitio oficial.',
      severity: 'info',
    });
  }

  return scenarios;
}

function renderSimulation(result) {
  const panel = document.getElementById('simulationPanel');
  if (!panel) return;

  const scenarios = deriveSimulationScenarios(result);

  if (!scenarios.length) {
    panel.innerHTML = `
      <div class="sim-safe">
        <span class="sim-safe-icon">✅</span>
        <span>No se identificaron escenarios de riesgo conocidos para esta URL.</span>
      </div>`;
    return;
  }

  panel.innerHTML = scenarios.map(s => `
    <div class="sim-scenario ${s.severity}">
      <div class="sim-scenario-icon">${s.icon}</div>
      <div class="sim-scenario-body">
        <strong>${s.title}</strong>
        <span>${s.description}</span>
      </div>
    </div>
  `).join('');
}

// ══════════════════════════════════════════════════════════════
// HISTORY STATS — summary bar above history list
// ══════════════════════════════════════════════════════════════

function renderHistoryStats() {
  const statsBar = document.getElementById('historyStats');
  if (!statsBar) return;

  const total   = State.scanHistory.length;
  const danger  = State.scanHistory.filter(h => h.riskLevel === 'danger').length;
  const warn    = State.scanHistory.filter(h => h.riskLevel === 'warn').length;
  const safe    = State.scanHistory.filter(h => h.riskLevel === 'safe').length;
  const pctDanger = total ? Math.round((danger / total) * 100) : 0;

  if (!total) { statsBar.innerHTML = ''; return; }

  statsBar.innerHTML = `
    <div class="hstats-row">
      <div class="hstat-pill danger">${danger} peligrosos</div>
      <div class="hstat-pill warn">${warn} sospechosos</div>
      <div class="hstat-pill safe">${safe} seguros</div>
      <div class="hstat-pill neutral">${total} total</div>
    </div>
    <div class="hstats-bar-wrap">
      <div class="hstats-bar" title="${pctDanger}% peligrosos">
        <div class="hstats-bar-danger"  style="width:${pctDanger}%"></div>
        <div class="hstats-bar-warn"    style="width:${total ? Math.round(warn/total*100) : 0}%"></div>
        <div class="hstats-bar-safe"    style="width:${total ? Math.round(safe/total*100) : 0}%"></div>
      </div>
    </div>
  `;
}

// ══════════════════════════════════════════════════════════════
// EDUCATION CONTENT
// ══════════════════════════════════════════════════════════════

const EDU_CONTENT = [
  {
    icon: '🎭',
    title: '¿Qué es el phishing?',
    text: 'El phishing es una técnica de engaño donde los atacantes crean páginas falsas que imitan sitios legítimos (bancos, redes sociales) para robar tus credenciales o datos financieros.',
    tag: 'FUNDAMENTOS',
  },
  {
    icon: '🔤',
    title: 'Typosquatting',
    text: 'Los atacantes registran dominios similares a los reales cambiando letras: "paypa1.com" (1 en lugar de l), "g00gle.com" (ceros en lugar de o). Revisa siempre la URL carácter por carácter.',
    tag: 'TÉCNICA',
  },
  {
    icon: '🔒',
    title: 'HTTPS no significa seguro',
    text: 'Un candado verde solo significa que la conexión está cifrada, no que el sitio sea legítimo. Un sitio de phishing puede tener HTTPS y certificado válido. El dominio es lo que importa.',
    tag: 'MUY IMPORTANTE',
  },
  {
    icon: '📧',
    title: 'Phishing por correo',
    text: 'Los correos de phishing imitan a empresas reales con logos y formato idénticos. Siempre verifica el remitente real (no el nombre visible) y nunca hagas clic en enlaces urgentes.',
    tag: 'EMAIL',
  },
  {
    icon: '🏦',
    title: 'Suplantación bancaria',
    text: 'Los bancos NUNCA te piden contraseñas por correo, SMS o llamada. Si recibes un mensaje urgente de tu banco, ve directamente a su sitio escribiendo la URL tú mismo.',
    tag: 'FINANZAS',
  },
  {
    icon: '📱',
    title: 'Smishing (SMS phishing)',
    text: 'Ataques de phishing por SMS con enlaces cortos tipo bit.ly que ocultan el destino. Los acortadores son señal de alerta — siempre expande el enlace antes de abrirlo.',
    tag: 'MÓVIL',
  },
  {
    icon: '🌐',
    title: 'IDN Homograph Attack',
    text: 'Los atacantes usan caracteres de alfabetos no latinos visualmente idénticos a letras latinas (cirílico "а" vs latino "a"). El resultado parece "paypal.com" pero es un dominio diferente.',
    tag: 'AVANZADO',
  },
  {
    icon: '🛡️',
    title: '¿Cómo protegerte?',
    text: 'Usa un gestor de contraseñas (te avisa si el dominio no coincide), activa autenticación 2FA, verifica siempre la URL antes de ingresar datos, y desconfía de mensajes urgentes.',
    tag: 'PREVENCIÓN',
  },
  {
    icon: '🔑',
    title: 'Contraseñas comprometidas',
    text: 'Si sospechas que ingresaste datos en un sitio falso, cambia tu contraseña inmediatamente en el sitio legítimo, activa 2FA si no lo tienes, y revisa movimientos en tus cuentas bancarias.',
    tag: 'INCIDENTE',
  },
];

function renderEducation() {
  const grid = DOM.eduGrid();
  grid.innerHTML = EDU_CONTENT.map(item => `
    <div class="edu-card">
      <div class="edu-card-icon">${item.icon}</div>
      <div class="edu-card-title">${item.title}</div>
      <div class="edu-card-text">${item.text}</div>
      <span class="edu-card-tag">${item.tag}</span>
    </div>
  `).join('');
}

// ══════════════════════════════════════════════════════════════
// BACKGROUND CANVAS — Animated grid with nodes
// ══════════════════════════════════════════════════════════════

function initCanvas() {
  const canvas = document.getElementById('bgCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');

  let nodes = [];
  let animId;

  function resize() {
    canvas.width  = window.innerWidth;
    canvas.height = window.innerHeight;
    buildNodes();
  }

  function buildNodes() {
    const count = Math.min(50, Math.floor((canvas.width * canvas.height) / 28000));
    nodes = Array.from({ length: count }, () => ({
      x:  Math.random() * canvas.width,
      y:  Math.random() * canvas.height,
      vx: (Math.random() - 0.5) * 0.25,
      vy: (Math.random() - 0.5) * 0.25,
      r:  1 + Math.random() * 1.5,
    }));
  }

  function draw() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // Grid
    ctx.strokeStyle = 'rgba(0, 140, 200, 0.04)';
    ctx.lineWidth = 1;
    const gs = 52;
    for (let x = 0; x < canvas.width; x += gs) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, canvas.height); ctx.stroke();
    }
    for (let y = 0; y < canvas.height; y += gs) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(canvas.width, y); ctx.stroke();
    }

    // Connections
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[i].x - nodes[j].x;
        const dy = nodes[i].y - nodes[j].y;
        const d  = Math.sqrt(dx * dx + dy * dy);
        if (d < 160) {
          ctx.strokeStyle = `rgba(0, 160, 220, ${0.06 * (1 - d / 160)})`;
          ctx.lineWidth = 0.8;
          ctx.beginPath();
          ctx.moveTo(nodes[i].x, nodes[i].y);
          ctx.lineTo(nodes[j].x, nodes[j].y);
          ctx.stroke();
        }
      }
    }

    // Nodes
    nodes.forEach(n => {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(0, 180, 240, 0.35)';
      ctx.fill();

      // Move
      n.x += n.vx; n.y += n.vy;
      if (n.x < 0 || n.x > canvas.width)  n.vx *= -1;
      if (n.y < 0 || n.y > canvas.height) n.vy *= -1;
    });

    animId = requestAnimationFrame(draw);
  }

  window.addEventListener('resize', () => { cancelAnimationFrame(animId); resize(); draw(); });
  resize();
  draw();
}

// ══════════════════════════════════════════════════════════════
// PRO UI — Badge, gates, upgrade modal
// ══════════════════════════════════════════════════════════════

/** Render PRO badge in nav and update gated elements */
function renderProStatus() {
  const badge = document.getElementById('proBadge');
  if (!badge) return;

  if (ProManager.isPro) {
    badge.textContent  = '⚡ PRO';
    badge.className    = 'pro-badge active';
    badge.title        = `Plan: ${ProManager.plan}`;
  } else {
    badge.textContent  = 'Gratis';
    badge.className    = 'pro-badge free';
    badge.title        = 'Actualiza a PRO para desbloquear todo';
  }

  // Show/hide simulation tab based on PRO status
  const simTab = document.querySelector('[data-tab="simulation"]');
  if (simTab) {
    simTab.classList.toggle('gated', !ProManager.can('simulation'));
    simTab.title = ProManager.can('simulation') ? '' : '⚡ Función PRO';
  }
}

/** Show upgrade modal */
function showUpgradeModal() {
  const modal = document.getElementById('upgradeModal');
  if (modal) modal.classList.remove('hidden');
}

function hideUpgradeModal() {
  const modal = document.getElementById('upgradeModal');
  if (modal) modal.classList.add('hidden');
}

/** Handle PRO activation button */
async function handleActivatePro(plan = 'trial') {
  const btn = document.getElementById('btnActivatePro');
  if (btn) { btn.disabled = true; btn.textContent = 'Activando…'; }

  try {
    const data = await ProManager.activatePro(plan);
    hideUpgradeModal();
    renderProStatus();
    showToast(`✅ ¡PRO activado! Plan: ${data.plan}`, 4000);
    // Re-render AI tab now that user is PRO
    if (State.lastResult) fetchAIAnalysis(State.lastResult);
  } catch (err) {
    showToast('❌ No se pudo conectar al servidor. ¿Está corriendo el backend?', 4000);
    console.error('[PRO] Activation failed:', err.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '⚡ Activar PRO — Test Gratuito'; }
  }
}

/** Init PRO-related event listeners */
function initProUI() {
  document.getElementById('btnShowUpgrade')?.addEventListener('click', showUpgradeModal);
  document.getElementById('btnCloseUpgrade')?.addEventListener('click', hideUpgradeModal);
  document.getElementById('btnActivatePro')?.addEventListener('click', () => handleActivatePro('trial'));

  // Close on overlay click
  document.getElementById('upgradeModal')?.addEventListener('click', e => {
    if (e.target === e.currentTarget) hideUpgradeModal();
  });

  // Intercept gated tab clicks
  document.getElementById('tabsBar')?.addEventListener('click', e => {
    const tab = e.target.closest('.result-tab.gated');
    if (!tab) return;
    e.stopImmediatePropagation();
    showUpgradeModal();
  }, true); // capture phase
}

// ══════════════════════════════════════════════════════════════
// BOOT
// ══════════════════════════════════════════════════════════════

async function boot() {
  // Load persisted data
  State.scanHistory = Storage.loadHistory();
  State.reputation  = Storage.loadReputation();

  // Init PRO status (async — non-blocking)
  ProManager.fetchStatus().then(() => renderProStatus());

  // Init all modules
  initCanvas();
  initNavigation();
  initResultTabs();
  initModeSelector();
  initPasteDetection();
  initHistoryFilters();
  initProtectionModal();
  initResultActions();
  initProUI();
  renderEducation();

  // Scan button
  DOM.btnScan()?.addEventListener('click', startScan);
}

// Start when DOM is ready
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}
