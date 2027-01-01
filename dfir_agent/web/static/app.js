/* dfir-agent web console — vanilla JS single-page app (no external dependencies) */
'use strict';

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEV_LABEL = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' };
const TABS = [
  ['overview', 'Overview', '◈'],
  ['findings', 'Findings', '⚑'],
  ['timeline', 'Timeline', '⏱'],
  ['events', 'EVTX', '▤'],
  ['memory', 'Memory', '▦'],
  ['disk', 'Disk & Registry', '◉'],
  ['iocs', 'IOCs', '◎'],
  ['report', 'Report', '▥'],
  ['ask', 'Ask AI', '✦'],
];
const state = {
  health: null,
  cases: [],
  casesDir: '',
  currentCase: null,
  currentCaseId: null,
  currentTab: 'overview',
  tabs: null,
  tabsFor: null,
  route: null,
  token: 0,
  askHistory: {},
  newCase: null,
};

/* ------------------------------------------------------------------ utils */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtNum(n) { return Number(n || 0).toLocaleString('en-US'); }
function fmtTs(t) {
  if (!t) return '—';
  return String(t).replace('T', ' ').replace(/\.\d+Z$/, 'Z').replace(/Z$/, ' UTC');
}
function fmtShort(t) {
  if (!t) return '—';
  const s = String(t);
  if (s.length < 16) return s;
  return s.slice(0, 19).replace('T', ' ');
}
function stripMd(s) {
  return String(s || '').replace(/```[\s\S]*?```/g, ' ').replace(/[#*_`>|]/g, ' ').replace(/\[(.*?)\]\((.*?)\)/g, '$1').replace(/\s+/g, ' ').trim();
}
function badgeSev(sev) { const s = String(sev || 'info').toLowerCase(); return `<span class="badge badge-${esc(s)}">${esc(SEV_LABEL[s] || s)}</span>`; }
function badgeStatus(st) { return `<span class="badge badge-${esc(String(st || 'open'))}">${esc(st || 'open')}</span>`; }
function badgeConf(c) {
  const cls = c === 'high' ? 'badge-green' : c === 'medium' ? 'badge-yellow' : 'badge-neutral';
  return `<span class="badge ${cls}">${esc(c || '—')} confidence</span>`;
}
function badgeEvStatus(st) {
  const cls = st === 'completed' ? 'badge-green' : st === 'completed_with_warnings' ? 'badge-yellow' : (st === 'failed' ? 'badge-red' : 'badge-neutral');
  return `<span class="badge ${cls}">${esc(String(st || 'unknown').replace(/_/g, ' '))}</span>`;
}
function kindLabel(kind) {
  if (kind === 'evtx') return 'EVTX';
  if (kind === 'memory') return 'Memory';
  if (kind === 'disk') return 'Disk';
  return kind || '—';
}
function kindIcon(kind) { return kind === 'evtx' ? '▤' : kind === 'memory' ? '▦' : '◉'; }
function debounce(fn, ms = 300) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
function rel(path) { return encodeURIComponent(path); }
function toast(msg, type = 'info') {
  const root = document.getElementById('toast-root');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .25s'; setTimeout(() => el.remove(), 300); }, 3800);
}
async function api(path, opts = {}) {
  const { method = 'GET', body = null } = opts;
  const init = { method, headers: { Accept: 'application/json' } };
  if (body !== null) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  let res;
  try { res = await fetch(path, init); } catch (e) { throw new Error('Network error: ' + e.message); }
  const text = await res.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (e) { data = { raw: text }; } }
  if (!res.ok) throw new Error((data && data.error) || `Request failed (HTTP ${res.status})`);
  return data;
}
function errorState(title, msg, retryAction = '') {
  return `<div class="center-state"><div class="empty-state"><div class="empty-ico">!</div><h3>${esc(title)}</h3><p>${esc(msg || '')}</p>${retryAction}</div></div>`;
}
function emptyState(icon, title, text, actions = '') {
  return `<div class="empty-state"><div class="empty-ico">${icon}</div><h3>${esc(title)}</h3><p>${esc(text)}</p>${actions}</div>`;
}

/* ------------------------------------------------------------------ routing */
function parseRoute() {
  const raw = location.hash.replace(/^#\/?/, '');
  const parts = raw.split('/').filter(Boolean).map((p) => { try { return decodeURIComponent(p); } catch (e) { return p; } });
  if (!parts.length || parts[0] === 'cases') return { name: 'cases' };
  if (parts[0] === 'new') return { name: 'new' };
  if (parts[0] === 'case' && parts[1]) return { name: 'case', id: parts[1], tab: parts[2] || 'overview' };
  return { name: 'cases' };
}
function navigate(hash) {
  if (location.hash === hash) { route(); } else { location.hash = hash; }
}
function resetTabs() {
  state.tabs = {
    findings: { status: '', severity: '', q: '', expanded: new Set(), focus: null },
    timeline: { source: '', q: '', order: 'asc', limit: 100, offset: 0 },
    events: { q: '', event_id: '', channel: '', order: 'desc', limit: 50, offset: 0, channels: null },
    memory: { table: 'processes', q: '', suspicious: false, publicOnly: false, limit: 100, offset: 0 },
    disk: { tab: 'files', q: '', category: '', deleted: false, extracted: false, limit: 100, offset: 0, categories: null, regQ: '', regCategory: '', regCategories: null },
    iocs: { q: '', type: '', include_common: false, public_only: true, limit: 100, offset: 0, expanded: new Set() },
  };
}

async function init() {
  document.getElementById('new-case-btn').addEventListener('click', () => navigate('#/new'));
  document.getElementById('health-pill').addEventListener('click', showHealthModal);
  window.addEventListener('hashchange', () => { route(); });
  try {
    state.health = await api('/api/health');
  } catch (e) {
    state.health = null;
  }
  updateHealthUI();
  await route();
}

function updateHealthUI() {
  const h = state.health;
  const pill = document.getElementById('health-pill');
  const ver = document.getElementById('version-pill');
  if (!h) {
    pill.className = 'health-pill bad'; pill.textContent = 'Server unavailable'; ver.textContent = 'v—'; return;
  }
  ver.textContent = 'v' + h.version;
  pill.className = 'health-pill ' + (h.api_key_configured ? 'ok' : 'warn');
  pill.textContent = `${h.model} · ${h.api_key_configured ? 'AI ready' : 'no API key'}`;
  pill.title = h.api_key_configured ? `${h.model} · key configured` : `${h.model} · no API key`;
}

function showHealthModal() {
  const h = state.health;
  if (!h) { toast('Server is not reachable', 'error'); return; }
  const body = `
    <div class="kv-grid">
      <div class="kv"><span class="k">Version</span><span class="v mono">${esc(h.version)}</span></div>
      <div class="kv"><span class="k">Model</span><span class="v mono">${esc(h.model)}</span></div>
      <div class="kv"><span class="k">API key</span><span class="v">${h.api_key_configured ? `configured <span class="muted">(${esc(h.api_key_source || 'unknown source')})</span>` : 'not configured'}</span></div>
      <div class="kv"><span class="k">Endpoint</span><span class="v mono break">${esc(h.base_url)}</span></div>
      <div class="kv"><span class="k">Cases folder</span><span class="v mono break">${esc(h.cases_dir)}</span></div>
      <div class="kv"><span class="k">Home</span><span class="v mono break">${esc(h.home)}</span></div>
      <div class="kv"><span class="k">Python</span><span class="v mono">${esc(h.python)} / ${esc(h.platform)}</span></div>
    </div>`;
  openModal({ title: 'System status', bodyHtml: body });
}

async function route() {
  const r = parseRoute();
  state.route = r;
  const token = ++state.token;
  if (r.name === 'new') {
    renderSidebar(r);
    renderNewCase();
    return;
  }
  if (r.name === 'case') {
    state.currentTab = r.tab;
    if (state.tabsFor !== r.id) { resetTabs(); state.tabsFor = r.id; state.currentCase = null; state.currentCaseId = r.id; }
    renderSidebar(r);
    setMain(`<div class="center-state"><div class="spinner"></div><p>Loading case…</p></div>`);
    let summary;
    try { summary = await api(`/api/cases/${rel(r.id)}`); }
    catch (e) {
      if (token !== state.token) return;
      renderSidebar(r);
      setMain(errorState('Could not open case', e.message, `<button class="btn" onclick="location.hash='#/cases'">Back to cases</button>`));
      return;
    }
    if (token !== state.token) return;
    state.currentCase = summary;
    state.currentCaseId = r.id;
    renderCaseShell(summary, r.tab, token);
    return;
  }
  renderSidebar(r);
  await renderCases(token);
}

function setMain(html) { document.getElementById('main').innerHTML = html; }

function renderSidebar(r) {
  const side = document.getElementById('sidebar');
  const casesCount = state.cases.length || '';
  const cur = state.currentCase;
  let html = `<div><div class="nav-section-label">Workspace</div>
    <a class="nav-item ${r.name === 'cases' ? 'active' : ''}" href="#/cases"><span class="nav-ico">▤</span><span>Cases</span>${casesCount ? `<span class="nav-count">${casesCount}</span>` : ''}</a>
    <a class="nav-item ${r.name === 'new' ? 'active' : ''}" href="#/new"><span class="nav-ico">＋</span><span>New case</span></a></div>`;
  if (r.name === 'case' && cur) {
    const f = cur.findings_summary || {};
    const active = (f.total || 0) - (f.dismissed || 0);
    const counts = { findings: active, report: cur.reports && cur.reports['report.md'] ? '●' : '' };
    html += `<div class="sidebar-case"><div class="nav-section-label">Current case</div>
      <div class="sidebar-case-name" title="${esc(cur.name)}">${esc(cur.name)}</div>
      ${TABS.map(([id, label, icon]) => {
        const badge = id === 'findings' && active ? `<span class="nav-count">${active}</span>` : (id === 'report' && cur.has_ai_narrative ? `<span class="nav-count" title="AI narrative present">AI</span>` : '');
        return `<a class="nav-item ${r.tab === id ? 'active' : ''}" href="#/case/${rel(r.id)}/${id}"><span class="nav-ico">${icon}</span><span>${label}</span>${badge}</a>`;
      }).join('')}
    </div>`;
  }
  html += `<div class="sidebar-foot">Cases folder<br><code>${esc(state.health ? state.health.cases_dir : state.casesDir || '')}</code></div>`;
  side.innerHTML = html;
}

/* ------------------------------------------------------------------ dashboard / cases */
async function renderCases(token) {
  setMain(`<div class="center-state"><div class="spinner"></div><p>Loading cases…</p></div>`);
  let data;
  try { data = await api('/api/cases'); }
  catch (e) { if (token === state.token) setMain(errorState('Could not load cases', e.message, `<button class="btn" id="retry-cases">Retry</button>`)); bindRetry(); return; }
  if (token !== state.token) return;
  state.cases = data.cases || [];
  state.casesDir = data.cases_dir || '';
  renderSidebar(state.route);
  const cards = state.cases.map((c) => {
    const active = (c.findings_total || 0) - (c.findings_dismissed || 0);
    const sev = Object.entries(c.findings_by_severity || {}).sort((a, b) => SEV_ORDER[a[0]] - SEV_ORDER[b[0]])
      .map(([k, v]) => `<span class="badge badge-${esc(k)}">${esc(k)} ${v}</span>`).join('');
    const statusCls = c.status === 'analyzed' ? 'badge-green' : (c.status === 'llm_failed' ? 'badge-red' : 'badge-neutral');
    return `<a class="card case-card" href="#/case/${rel(c.id)}/overview">
      <div class="case-card-top"><h3>${esc(c.name)}</h3><span class="badge ${statusCls}">${esc(String(c.status || 'unknown').replace(/_/g, ' '))}</span></div>
      <div class="case-dir" title="${esc(c.case_dir)}">${esc(c.case_dir)}</div>
      <div class="case-card-meta"><span>${c.evidence_count} evidence</span><span>·</span><span>${fmtNum(c.evtx_records)} EVTX records</span>${c.report_exists ? '<span>·</span><span class="badge badge-green">report ready</span>' : ''}${c.error ? `<span class="badge badge-red">db issue</span>` : ''}</div>
      <div class="case-card-stats"><span>Active findings <b>${active}</b></span>${c.findings_dismissed ? `<span>Dismissed <b>${c.findings_dismissed}</b></span>` : ''}</div>
      ${active ? `<div class="sev-dots">${sev || '<span class="badge badge-neutral">no active findings</span>'}</div>` : ''}
      <div class="case-card-foot"><span class="muted" style="font-size:11.5px">Updated ${esc(fmtShort(c.updated_at))}</span><span style="color:var(--accent);font-weight:600;font-size:12.5px">Open case →</span></div>
    </a>`;
  }).join('');
  setMain(`
    <div class="page-head">
      <div><h1>Cases</h1></div>
      <div class="page-head-actions"><button class="btn" id="refresh-cases">↻ Refresh</button><button class="btn btn-primary" id="new-case-main">＋ New case</button></div>
    </div>
    ${state.cases.length ? `<div class="case-grid">${cards}</div>` : `<div class="card">${emptyState('◈', 'No cases yet', '', `<button class="btn btn-primary" id="empty-new-case">＋ New case</button>`)}</div>`}
    <div class="card card-pad" style="margin-top:18px">
      <div class="card-head" style="padding:0 0 10px;border-bottom:0"><h2>Open case folder</h2></div>
      <div class="open-case-box"><input type="text" id="open-case-path" placeholder="Case folder path (contains case.db)" autocomplete="off"><button class="btn" id="open-case-btn">Open case</button></div>
      <div class="muted" id="open-case-msg" style="font-size:12px;margin-top:8px"></div>
    </div>`);
  const bindNew = () => $$('#new-case-main, #empty-new-case').forEach((b) => b.addEventListener('click', () => navigate('#/new')));
  bindNew();
  $('#refresh-cases').addEventListener('click', () => route());
  $('#open-case-btn').addEventListener('click', async () => {
    const path = $('#open-case-path').value.trim();
    if (!path) { $('#open-case-msg').textContent = 'Enter a case folder path'; return; }
    const msg = $('#open-case-msg'); msg.textContent = 'Opening…';
    try {
      const res = await api('/api/cases/open', { method: 'POST', body: { path } });
      navigate(`#/case/${rel(res.case_id)}/overview`);
    } catch (e) { msg.textContent = e.message; toast(e.message, 'error'); }
  });
  $('#open-case-path').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('#open-case-btn').click(); });
  function bindRetry() { const b = $('#retry-cases'); if (b) b.addEventListener('click', () => route()); }
}

/* ------------------------------------------------------------------ new case */
function ensureNewCase() {
  if (!state.newCase) {
    state.newCase = {
      evidence: [],
      use_llm: !!(state.health && state.health.api_key_configured),
      vol_profile: 'standard',
      max_steps: 32,
      job_running: false,
    };
  }
  return state.newCase;
}
function newCasePathNormalize(raw) {
  let s = String(raw || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1).trim();
  if (!s) return '';
  const m = s.match(/^([A-Za-z]):[\\/](.*)$/);
  if (m) s = '/mnt/' + m[1].toLowerCase() + '/' + m[2].replace(/\\/g, '/');
  return s;
}
function baseName(p) { const parts = String(p).split(/[\\/]/).filter(Boolean); return parts.length ? parts[parts.length - 1] : p; }

function renderNewCase() {
  const d = state.newCase || (state.newCase = {
    evidence: [], use_llm: !!(state.health && state.health.api_key_configured), vol_profile: 'standard', max_steps: 32, job_running: false,
  });
  // A previous job's UI watcher stops when this view is left; never leave the form stuck disabled.
  d.job_running = false;
  const hasKey = !!(state.health && state.health.api_key_configured);
  setMain(`
    <div class="page-head">
      <div><div class="breadcrumb"><a href="#/cases">Cases</a><span>/</span><span>New case</span></div><h1>New case</h1></div>
      <div class="page-head-actions"><a class="btn btn-ghost" href="#/cases">Cancel</a></div>
    </div>
    <div class="newcase-grid">
      <div class="stack">
        <div class="card">
          <div class="card-head"><h2>Case</h2></div>
          <div class="card-body" style="display:flex;flex-direction:column;gap:14px">
            <div class="field"><label for="nc-name">Case name</label><input type="text" id="nc-name" placeholder="Case name" autocomplete="off"></div>
            <label class="checkbox-row"><input type="checkbox" id="nc-llm" ${d.use_llm && hasKey ? 'checked' : ''} ${hasKey ? '' : 'disabled'}> <span><b>Use AI analyst</b></span></label>
            <div class="hint-box" id="nc-llm-hint"></div>
            <div class="form-row">
              <div class="field"><label for="nc-vol">Volatility profile</label><select id="nc-vol"><option value="quick">quick</option><option value="standard">standard</option><option value="full">full</option></select></div>
              <div class="field"><label for="nc-steps">Max steps</label><input type="number" id="nc-steps" min="4" max="80" value="${esc(d.max_steps)}"></div>
            </div>
            <div id="nc-error" class="form-error hidden"></div>
            <div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-primary btn-lg" id="nc-start">▶ Start analysis</button><span class="muted" id="nc-start-hint" style="font-size:12px;align-self:center"></span></div>
          </div>
        </div>
        <div id="newcase-job" class="hidden"></div>
      </div>
      <div class="stack">
        <div class="card">
          <div class="card-head"><h2>Evidence</h2><span class="hint" id="nc-ev-count"></span></div>
          <div class="card-body" style="display:flex;flex-direction:column;gap:10px">
            <div style="display:flex;gap:8px;flex-wrap:wrap"><input type="text" id="nc-path" placeholder="/mnt/c/Evidence/file.raw or C:\\Evidence\\file.raw" style="flex:1;min-width:200px" autocomplete="off"><button class="btn" id="nc-add-path">＋ Add path</button><button class="btn btn-primary" id="nc-browse">▤ Browse files</button></div>
            <div id="nc-evidence-list" class="evidence-list"></div>
            <div class="hint-box">.raw defaults to Memory; set kind to Disk for raw disk images. Split E01: add the .E01 file.</div>
          </div>
        </div>
      </div>
    </div>`);
  $('#nc-name').value = d.name || '';
  $('#nc-vol').value = d.vol_profile || 'standard';
  $('#nc-name').addEventListener('input', (e) => { d.name = e.target.value; });
  const updateNcLlmHint = () => {
    const el = $('#nc-llm-hint'); if (!el) return;
    if (!hasKey) {
      el.className = 'hint-box warn';
      el.innerHTML = 'No API key configured. Deterministic mode only.';
    } else if ($('#nc-llm').checked) {
      el.className = 'hint-box';
      el.innerHTML = `Parsed evidence excerpts are sent to <code>${esc(state.health.base_url)}</code>.`;
    } else {
      el.className = 'hint-box warn';
      el.innerHTML = 'Local deterministic analysis only.';
    }
  };
  $('#nc-llm').addEventListener('change', (e) => { d.use_llm = e.target.checked; updateNcLlmHint(); });
  updateNcLlmHint();
  $('#nc-vol').addEventListener('change', (e) => { d.vol_profile = e.target.value; });
  $('#nc-steps').addEventListener('change', (e) => { d.max_steps = Number(e.target.value) || 32; });
  renderNewCaseEvidence();
  $('#nc-add-path').addEventListener('click', addPathFromInput);
  $('#nc-path').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addPathFromInput(); } });
  $('#nc-browse').addEventListener('click', () => {
    openPathBrowser(d.evidence, (selected) => {
      for (const f of selected) addEvidenceItem(f.path, f.kind || 'auto', f.name);
      renderNewCaseEvidence();
    });
  });
  $('#nc-start').addEventListener('click', startNewCaseJob);

  function addPathFromInput() {
    const raw = $('#nc-path').value;
    const p = newCasePathNormalize(raw);
    if (!p) return;
    addEvidenceItem(p, 'auto', baseName(p));
    $('#nc-path').value = '';
    renderNewCaseEvidence();
  }
  function addEvidenceItem(path, kind = 'auto', name = '') {
    const clean = newCasePathNormalize(path);
    if (!clean) return;
    if (d.evidence.some((e) => e.path === clean)) { toast('Already in the evidence list: ' + (name || baseName(clean)), 'info'); return; }
    d.evidence.push({ path: clean, kind: kind || 'auto', name: name || baseName(clean) });
  }
  window.__ncAddEvidence = addEvidenceItem;
}
function renderNewCaseEvidence() {
  const d = state.newCase;
  const list = $('#nc-evidence-list');
  if (!list) return;
  const cnt = $('#nc-ev-count');
  if (cnt) cnt.textContent = `${d.evidence.length} file${d.evidence.length === 1 ? '' : 's'}`;
  if (!d.evidence.length) {
    list.innerHTML = `<div class="hint-box" style="text-align:center;padding:22px 12px">No evidence selected.</div>`;
    return;
  }
  list.innerHTML = d.evidence.map((e, idx) => `
    <div class="evidence-item" data-idx="${idx}">
      <span class="ev-ico">${kindIcon(e.kind === 'disk' ? 'disk' : e.kind === 'memory' ? 'memory' : 'evtx')}</span>
      <div class="ev-main"><div class="ev-name">${esc(e.name || baseName(e.path))}</div><div class="ev-path" title="${esc(e.path)}">${esc(e.path)}</div></div>
      <select data-kind-idx="${idx}" title="Evidence kind">
        <option value="auto" ${e.kind === 'auto' ? 'selected' : ''}>Auto</option>
        <option value="evtx" ${e.kind === 'evtx' ? 'selected' : ''}>EVTX</option>
        <option value="memory" ${e.kind === 'memory' ? 'selected' : ''}>Memory</option>
        <option value="disk" ${e.kind === 'disk' ? 'selected' : ''}>Disk</option>
      </select>
      <button class="btn btn-ghost btn-icon" data-remove-idx="${idx}" title="Remove">✕</button>
    </div>`).join('');
  $$('#nc-evidence-list [data-kind-idx]').forEach((sel) => sel.addEventListener('change', (ev) => {
    const i = Number(ev.target.dataset.kindIdx); d.evidence[i].kind = ev.target.value;
  }));
  $$('#nc-evidence-list [data-remove-idx]').forEach((btn) => btn.addEventListener('click', (ev) => {
    const i = Number(ev.currentTarget.dataset.removeIdx); d.evidence.splice(i, 1); renderNewCaseEvidence();
  }));
}

async function startNewCaseJob() {
  const d = state.newCase;
  if (!d || d.job_running) return;
  const errEl = $('#nc-error');
  errEl.classList.add('hidden');
  const startBtn = $('#nc-start');
  const showErr = (msg) => { errEl.textContent = msg; errEl.classList.remove('hidden'); toast(msg, 'error'); };
  if (!d.evidence.length) { showErr('Add at least one evidence file before starting.'); return; }
  const payload = {
    name: ($('#nc-name').value || '').trim() || (`Case ${new Date().toISOString().slice(0, 16).replace('T', ' ')}`),
    evidence: d.evidence.map((e) => ({ path: e.path, kind: e.kind })),
    use_llm: !!d.use_llm && !!(state.health && state.health.api_key_configured),
    vol_profile: $('#nc-vol').value,
    max_steps: Math.max(4, Math.min(80, Number($('#nc-steps').value) || 32)),
  };
  startBtn.disabled = true;
  d.job_running = true;
  $('#nc-start-hint').textContent = 'Submitting…';
  let res;
  try { res = await api('/api/cases', { method: 'POST', body: payload }); }
  catch (e) { d.job_running = false; startBtn.disabled = false; $('#nc-start-hint').textContent = ''; showErr(e.message); return; }
  d.job_running = true;
  const panel = mountJobPanel($('#newcase-job'), `Analyzing case — ${payload.name}`);
  $('#nc-start-hint').textContent = 'Analysis running… you can watch progress below.';
  panel.poll(res.job_id, {
    onDone: (job) => {
      d.job_running = false;
      startBtn.disabled = false;
      $('#nc-start-hint').textContent = 'Complete — opening case…';
      const cid = (job.result && job.result.case_id) || res.case_id;
      toast('Analysis finished — opening case', 'ok');
      setTimeout(() => { if (state.route && state.route.name === 'new') navigate(`#/case/${rel(cid)}/overview`); }, 700);
    },
    onError: (job) => {
      d.job_running = false;
      startBtn.disabled = false;
      $('#nc-start-hint').textContent = '';
      showErr((job && (job.error || 'Job failed')) || 'Job failed');
    },
  });
}

/* ------------------------------------------------------------------ job panel watcher */
function mountJobPanel(container, title) {
  container.classList.remove('hidden');
  container.className = 'job-panel';
  container.innerHTML = `<div class="job-head"><div class="job-title"><span class="spinner sm"></span><span class="jt-title">${esc(title)}</span></div><span class="job-status">starting…</span></div><div class="job-console"></div>`;
  const consoleEl = $('.job-console', container);
  const statusEl = $('.job-status', container);
  const titleEl = $('.jt-title', container);
  const spinner = $('.spinner', container);
  let stopped = false;
  function append(line, cls = '') {
    const div = document.createElement('div');
    if (cls) div.className = cls;
    div.textContent = line;
    consoleEl.appendChild(div);
    consoleEl.scrollTop = consoleEl.scrollHeight;
    while (consoleEl.children.length > 1600) consoleEl.removeChild(consoleEl.firstChild);
  }
  async function poll(jobId, { onDone, onError } = {}) {
    let since = 0;
    while (!stopped) {
      if (!document.body.contains(container)) { stopped = true; return; }
      let job;
      try { job = await api(`/api/jobs/${jobId}?since=${since}`); }
      catch (e) {
        statusEl.textContent = 'error';
        append('Failed to read job status: ' + e.message, 'log-err');
        container.classList.add('error');
        if (onError) onError({ error: e.message });
        return;
      }
      if (job.logs && job.logs.length) {
        for (const line of job.logs) append(line, /error|failed|not found|exception/i.test(line) ? 'log-err' : '');
        since = job.log_count;
      }
      statusEl.textContent = job.status === 'running' ? `running · ${job.elapsed_seconds ?? 0}s` : `${job.status} · ${job.elapsed_seconds ?? 0}s`;
      if (job.status === 'done') {
        stopped = true; container.classList.add('done');
        if (spinner) spinner.outerHTML = '<span style="color:var(--green);font-weight:700">✓</span>';
        if (titleEl) titleEl.textContent = title + ' — complete';
        if (onDone) onDone(job);
        return;
      }
      if (job.status === 'error') {
        stopped = true; container.classList.add('error');
        if (spinner) spinner.outerHTML = '<span style="color:var(--red);font-weight:700">✕</span>';
        statusEl.textContent = 'error';
        if (job.error) append('ERROR: ' + job.error, 'log-err');
        if (onError) onError(job);
        return;
      }
      await sleep(800);
    }
  }
  return { poll, append, container };
}

/* ------------------------------------------------------------------ case shell */
function renderCaseShell(s, tab, token) {
  if (!TABS.some(([id]) => id === tab)) tab = 'overview';
  state.currentTab = tab;
  renderSidebar(state.route);
  const f = s.findings_summary || {};
  const active = (f.total || 0) - (f.dismissed || 0);
  const tabsHtml = TABS.map(([id, label, icon]) => {
    let count = '';
    if (id === 'findings' && active) count = `<span class="tab-count">${active}</span>`;
    if (id === 'iocs' && s.counts && s.counts.iocs) count = `<span class="tab-count">${fmtNum(s.counts.iocs)}</span>`;
    if (id === 'report' && s.has_ai_narrative) count = `<span class="tab-count">AI</span>`;
    return `<a class="tab-btn ${tab === id ? 'active' : ''}" href="#/case/${rel(s.id)}/${id}"><span>${icon}</span><span>${label}</span>${count}</a>`;
  }).join('');
  const statusCls = s.status === 'analyzed' ? 'badge-green' : ((s.status || '').includes('failed') || s.status === 'llm_failed' ? 'badge-red' : 'badge-neutral');
  setMain(`
    <div class="case-header">
      <div style="min-width:0">
        <div class="breadcrumb"><a href="#/cases">Cases</a><span>/</span><span>${esc(s.name)}</span></div>
        <div class="case-title-line"><h1>${esc(s.name)}</h1><span class="badge ${statusCls}">${esc(String(s.status || 'unknown').replace(/_/g, ' '))}</span>${s.has_ai_narrative ? '<span class="badge badge-accent">AI narrative</span>' : ''}</div>
        <div class="muted mono" style="font-size:11px;margin-top:4px;overflow-wrap:anywhere">${esc(s.case_dir)}</div>
      </div>
      <div class="case-header-actions">
        <button class="btn" id="case-refresh" title="Reload case data">↻ Refresh</button>
        <button class="btn btn-primary" id="case-reanalyze">${s.has_ai_narrative ? '✦ Re-run analysis' : '✦ Run AI analysis'}</button>
      </div>
    </div>
    <nav class="tabs" aria-label="Case sections">${tabsHtml}</nav>
    <div id="tab-content" class="tab-pane"></div>`);
  $('#case-refresh').addEventListener('click', () => refreshCase());
  $('#case-reanalyze').addEventListener('click', () => openReanalyzeModal());
  const container = $('#tab-content');
  renderTab(tab, container, s, token);
}

async function refreshCase() {
  if (!state.currentCaseId) return;
  const token = ++state.token;
  let summary;
  try { summary = await api(`/api/cases/${rel(state.currentCaseId)}`); }
  catch (e) { toast(e.message, 'error'); return; }
  if (token !== state.token) return;
  state.currentCase = summary;
  renderCaseShell(summary, state.currentTab, token);
}

function renderTab(tab, container, s, token) {
  const alive = () => container.isConnected && token === state.token;
  switch (tab) {
    case 'overview': return renderOverviewTab(container, s, token, alive);
    case 'findings': return renderFindingsTab(container, s, token, alive);
    case 'timeline': return renderTimelineTab(container, s, token, alive);
    case 'events': return renderEventsTab(container, s, token, alive);
    case 'memory': return renderMemoryTab(container, s, token, alive);
    case 'disk': return renderDiskTab(container, s, token, alive);
    case 'iocs': return renderIocsTab(container, s, token, alive);
    case 'report': return renderReportTab(container, s, token, alive);
    case 'ask': return renderAskTab(container, s, token, alive);
    default: return renderOverviewTab(container, s, token, alive);
  }
}

/* ------------------------------------------------------------------ overview tab */
function renderOverviewTab(container, s, token, alive) {
  const c = s.counts || {};
  const f = s.findings_summary || { by_status: {}, active_by_severity: {}, dismissed: 0, total: 0 };
  const active = (f.total || 0) - (f.dismissed || 0);
  const sev = s.evidence || [];
  const top = s.top_findings || [];
  const ag = s.agent || {};
  const issues = s.parser_issues || [];
  const topIocs = s.top_iocs || [];
  const memSub = `${fmtNum(c.memory_connections)} conns · ${fmtNum(c.memory_malfind)} malfind · ${fmtNum(c.memory_services)} services`;
  const hasKey = !!(state.health && state.health.api_key_configured);
  const topHtml = top.length ? top.map((x) => `
    <div class="finding-mini" data-open-finding="${x.id}" data-go-tab="findings">
      <span class="sev-bar ${esc(x.severity)}"></span>
      <div style="min-width:0;flex:1"><div class="fm-title"><span class="fref" style="font-family:var(--mono);font-size:11px;color:var(--accent)">${esc(x.ref)}</span> ${esc(x.title)}</div>
      <div class="fm-meta">${badgeSev(x.severity)} ${badgeStatus(x.status)} <span>${esc(x.category || '—')}</span><span>· ${esc(x.source)}</span></div></div>
    </div>`).join('') : `<div class="empty-state" style="padding:28px"><div class="empty-ico">✓</div><h3>No active findings</h3></div>`;
  const evHtml = sev.map((ev) => `
    <div class="evidence-card">
      <div class="evidence-card-top"><span class="ev-ico" style="color:var(--accent)">${kindIcon(ev.kind)}</span><span class="ev-name">${esc(ev.file)}</span><span class="badge badge-neutral">${esc(kindLabel(ev.kind))}${ev.subtype ? ' / ' + esc(ev.subtype) : ''}</span>${badgeEvStatus(ev.status)}<span class="muted" style="margin-left:auto;font-size:11.5px">${esc(ev.size_human || '')}</span></div>
      <div class="ev-meta"><span>evidence:${ev.id}</span><span class="mono" title="${esc(ev.sha256)}">sha256 ${esc(String(ev.sha256 || '').slice(0, 24))}…</span>${ev.parser ? `<span>parser: ${esc(ev.parser)}</span>` : ''}</div>
      ${ev.error ? `<div class="ev-err">${esc(ev.error)}</div>` : ''}
      ${(ev.warnings || []).length ? `<div class="ev-warn">${esc(ev.warnings.slice(0, 4).join(' · '))}</div>` : ''}
    </div>`).join('') || `<div class="empty-state" style="padding:24px">No evidence registered.</div>`;
  const issueHtml = issues.length ? `<div class="card"><div class="card-head"><h2>Parser diagnostics</h2><span class="hint">${issues.length} non-OK tool run${issues.length === 1 ? '' : 's'}</span></div><div class="issue-list">${issues.map((i) => `<div class="issue-row"><span class="dot ${i.status === 'error' ? 'err' : ''}"></span><div><span class="badge ${i.status === 'error' ? 'badge-red' : i.status === 'warning' ? 'badge-yellow' : 'badge-neutral'}">${esc(i.status)}</span> <code>${esc(i.tool)}${i.plugin ? '/' + esc(i.plugin) : ''}</code> ${esc(i.detail)}</div></div>`).join('')}</div></div>` : '';
  const agentHtml = ag.llm_calls > 0 ? `
    <div class="agent-stats"><div class="agent-stat"><b>${fmtNum(ag.llm_calls)}</b><span>LLM steps</span></div><div class="agent-stat"><b>${fmtNum(ag.tool_calls)}</b><span>tool calls</span></div><div class="agent-stat"><b>${fmtNum(ag.total_tokens)}</b><span>tokens</span></div><div class="agent-stat"><b>$${(ag.cost || 0).toFixed(4)}</b><span>cost</span></div></div>
    <div class="muted" style="font-size:12px">Transcript: <code>logs/agent_transcript.json</code></div>`
    : `<div class="muted" style="font-size:12.5px">No AI analysis yet.</div>
       <div><button class="btn btn-primary btn-sm" id="ov-run-ai" ${hasKey ? '' : 'disabled'}>✦ ${s.has_ai_narrative ? 'Re-run analysis' : 'Run AI analysis'}</button></div>`;
  const iocHtml = topIocs.length ? topIocs.map((i) => `<div class="mini-row" style="align-items:center"><span class="chip">${esc(i.type)}</span><span class="mono break" style="flex:1;min-width:0;font-size:11.5px">${esc(i.value)}</span><span class="muted mono" style="font-size:11px">×${i.occurrences}</span></div>`).join('') : `<div class="empty-state" style="padding:24px">No public IOCs.</div>`;
  container.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi k-findings" data-go="findings"><div class="kpi-label">⚑ Active findings</div><div class="kpi-value">${active}</div><div class="kpi-sub">${f.by_status.open || 0} open · ${f.by_status.confirmed || 0} confirmed${f.dismissed ? ` · ${f.dismissed} dismissed` : ''}</div></div>
      <div class="kpi k-evtx" data-go="events"><div class="kpi-label">▤ EVTX records</div><div class="kpi-value">${fmtNum(c.evtx_records)}</div><div class="kpi-sub">${esc(s.evtx_time_range && s.evtx_time_range[0] ? fmtShort(s.evtx_time_range[0]).slice(0, 10) + ' → ' + fmtShort(s.evtx_time_range[1]).slice(0, 10) : 'no events')}</div></div>
      <div class="kpi k-mem" data-go="memory"><div class="kpi-label">▦ Memory</div><div class="kpi-value">${fmtNum(c.memory_processes)}</div><div class="kpi-sub">${esc(memSub)}</div></div>
      <div class="kpi k-disk" data-go="disk"><div class="kpi-label">◉ Disk files</div><div class="kpi-value">${fmtNum(c.disk_files)}</div><div class="kpi-sub">${fmtNum(s.disk_extracted || 0)} extracted</div></div>
      <div class="kpi k-ioc" data-go="iocs"><div class="kpi-label">◎ Indicators</div><div class="kpi-value">${fmtNum(c.iocs)}</div><div class="kpi-sub">${topIocs.length ? 'public IOCs' : ''}</div></div>
      <div class="kpi k-reg" data-go="disk-registry"><div class="kpi-label">▦ Registry values</div><div class="kpi-value">${fmtNum(c.registry_entries)}</div><div class="kpi-sub"></div></div>
    </div>
    <div class="overview-grid">
      <div class="stack">
        <div class="card"><div class="card-head"><h2>Priority findings</h2><a class="hint" href="#/case/${rel(s.id)}/findings">All findings →</a></div><div class="mini-list">${topHtml}</div></div>
        <div class="card"><div class="card-head"><h2>Evidence</h2></div><div>${evHtml}</div></div>
        ${issueHtml}
      </div>
      <div class="stack">
        <div class="card"><div class="card-head"><h2>AI analyst</h2><span class="hint">${esc(state.health ? state.health.model : '')}</span></div><div class="agent-box">${agentHtml}</div></div>
        <div class="card"><div class="card-head"><h2>Top indicators</h2><a class="hint" href="#/case/${rel(s.id)}/iocs">All IOCs →</a></div><div class="mini-list">${iocHtml}</div></div>
        <div class="card"><div class="card-head"><h2>Recent timeline</h2><a class="hint" href="#/case/${rel(s.id)}/timeline">Full timeline →</a></div><div class="mini-list" id="ov-timeline"><div class="center-state" style="padding:20px;min-height:80px"><div class="spinner sm"></div></div></div></div>
      </div>
    </div>`;
  $$('.kpi[data-go]', container).forEach((k) => k.addEventListener('click', () => {
    const go = k.dataset.go;
    if (go === 'disk-registry') { state.tabs.disk.tab = 'registry'; navigate(`#/case/${rel(s.id)}/disk`); }
    else navigate(`#/case/${rel(s.id)}/${go}`);
  }));
  $$('[data-open-finding]', container).forEach((el) => el.addEventListener('click', () => {
    state.tabs.findings.focus = Number(el.dataset.openFinding);
    state.tabs.findings.status = ''; state.tabs.findings.severity = ''; state.tabs.findings.q = '';
    navigate(`#/case/${rel(s.id)}/findings`);
  }));
  const runBtn = $('#ov-run-ai', container);
  if (runBtn) runBtn.addEventListener('click', () => openReanalyzeModal());
  (async () => {
    try {
      const tl = await api(`/api/cases/${rel(s.id)}/timeline?limit=8&order=desc`);
      if (!alive()) return;
      const el = $('#ov-timeline', container);
      if (!el) return;
      el.innerHTML = tl.events.length ? tl.events.map((ev) => `<div class="mini-row"><span class="mr-time">${esc(fmtShort(ev.ts))}</span><div class="mr-text"><span class="badge badge-neutral" style="margin-right:5px">${esc(ev.source)}</span>${esc(stripMd(ev.summary || '').slice(0, 170))}</div></div>`).join('') : `<div class="empty-state" style="padding:20px">No timeline entries.</div>`;
    } catch (e) {
      if (!alive()) return;
      const el = $('#ov-timeline', container); if (el) el.innerHTML = `<div class="empty-state" style="padding:20px">${esc(e.message)}</div>`;
    }
  })();
}


/* ------------------------------------------------------------------ findings tab */
function renderFindingsTab(container, s, token, alive) {
  const st = state.tabs.findings;
  const statuses = [['', 'All'], ['open', 'Open'], ['confirmed', 'Confirmed'], ['dismissed', 'Dismissed']];
  container.innerHTML = `
    <div class="toolbar">
      <div class="filter-chips" id="f-status-chips">${statuses.map(([v, l]) => `<button type="button" data-status="${v}" class="${st.status === v ? 'active' : ''}">${l}</button>`).join('')}</div>
      <select id="f-severity" class="input-sm"><option value="">All severities</option>${['critical', 'high', 'medium', 'low', 'info'].map((x) => `<option value="${x}" ${st.severity === x ? 'selected' : ''}>${x}</option>`).join('')}</select>
      <input type="search" id="f-search" placeholder="Search findings…" value="${esc(st.q)}" class="input-sm">
      <span class="spacer"></span><span class="count-label" id="f-count"></span>
    </div>
    <div id="findings-list"><div class="center-state"><div class="spinner"></div><p>Loading findings…</p></div></div>`;
  const load = async () => {
    const listEl = $('#findings-list', container);
    if (!alive()) return;
    listEl.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading findings…</p></div>`;
    const params = new URLSearchParams();
    if (st.status) params.set('status', st.status);
    if (st.severity) params.set('severity', st.severity);
    if (st.q) params.set('q', st.q);
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/findings?${params.toString()}`); }
    catch (e) { if (alive()) listEl.innerHTML = errorState('Could not load findings', e.message); return; }
    if (!alive()) return;
    const c = data.counts || {};
    const cc = $('#f-count', container); if (cc) cc.textContent = `${data.findings.length} shown · ${c.open || 0} open · ${c.confirmed || 0} confirmed · ${c.dismissed || 0} dismissed`;
    const btns = $$('#f-status-chips button', container);
    btns.forEach((b) => {
      const v = b.dataset.status;
      const label = v === '' ? `All (${c.all || 0})` : v === 'open' ? `Open (${c.open || 0})` : v === 'confirmed' ? `Confirmed (${c.confirmed || 0})` : `Dismissed (${c.dismissed || 0})`;
      b.textContent = label;
    });
    if (!data.findings.length) {
      listEl.innerHTML = emptyState('⚑', 'No findings', '');
      return;
    }
    listEl.innerHTML = data.findings.map((f) => findingCardHtml(f, st.expanded.has(f.id))).join('');
    if (st.focus) {
      const el = document.getElementById(`finding-${st.focus}`);
      if (el) { st.expanded.add(st.focus); el.classList.add('open'); const body = $('.finding-card-body', el); if (body) body.classList.remove('hidden'); setTimeout(() => el.scrollIntoView({ block: 'start', behavior: 'smooth' }), 60); }
      st.focus = null;
    }
  };
  $$('#f-status-chips button', container).forEach((b) => b.addEventListener('click', () => {
    st.status = b.dataset.status; st.offset = 0;
    $$('#f-status-chips button', container).forEach((x) => x.classList.toggle('active', x === b));
    load();
  }));
  $('#f-severity', container).addEventListener('change', (e) => { st.severity = e.target.value; load(); });
  const search = $('#f-search', container);
  search.addEventListener('input', debounce(() => { st.q = search.value.trim(); load(); }, 320));
  container.addEventListener('click', async (ev) => {
    const head = ev.target.closest('.finding-card-head');
    if (head) {
      const card = head.closest('.finding-card'); const id = Number(card.dataset.id); const body = $('.finding-card-body', card);
      const open = !st.expanded.has(id);
      if (open) { st.expanded.add(id); card.classList.add('open'); body.classList.remove('hidden'); } else { st.expanded.delete(id); card.classList.remove('open'); body.classList.add('hidden'); }
      return;
    }
    const act = ev.target.closest('[data-finding-action]');
    if (!act) return;
    const id = Number(act.dataset.id); const action = act.dataset.findingAction;
    ev.preventDefault();
    if (action === 'dismiss') { openDismissModal(id, () => refreshFindingsAfterChange(load, s.id)); return; }
    const statusMap = { confirm: 'confirmed', reopen: 'open' };
    const target = statusMap[action]; if (!target) return;
    act.disabled = true;
    try {
      const res = await api(`/api/cases/${rel(s.id)}/findings/${id}`, { method: 'PATCH', body: { status: target } });
      toast(res.message || `F-${id} updated`, 'ok');
      await refreshFindingsAfterChange(load, s.id);
    } catch (e) { act.disabled = false; toast(e.message, 'error'); }
  });
  load();
}

function findingCardHtml(f, expanded) {
  const refs = f.evidence_refs || [];
  const details = f.evidence_details || [];
  const detailsHtml = details.length ? `<table class="evidence-detail-table">${details.map((d) => `<tr><td><code>${esc(d.ref)}</code></td><td>${esc(d.text)}</td></tr>`).join('')}</table>` : '';
  return `<div class="finding-card st-${esc(f.status)} ${expanded ? 'open' : ''}" id="finding-${f.id}" data-id="${f.id}">
    <div class="finding-card-head">
      <span class="sev-bar ${esc(f.severity)}"></span>
      <div class="fc-main">
        <div class="finding-card-title"><span class="fref">${esc(f.ref)}</span><span>${esc(f.title)}</span></div>
        <div class="finding-card-meta">${badgeSev(f.severity)} ${badgeConf(f.confidence)} ${badgeStatus(f.status)} <span>${esc(f.category || '—')}</span><span>· ${esc(f.source || '—')}</span>${(f.mitre || []).map((m) => `<span class="chip mitre">${esc(m)}</span>`).join('')}<span>${refs.length} ref${refs.length === 1 ? '' : 's'}</span></div>
        <div class="finding-card-excerpt">${esc(stripMd(f.description).slice(0, 340))}</div>
      </div>
      <span class="muted" style="font-size:14px;margin-top:2px">▾</span>
    </div>
    <div class="finding-card-body ${expanded ? '' : 'hidden'}">
      <div class="fc-section"><div class="fc-section-label">Analysis</div><div class="md" style="padding:0;font-size:13px">${f.description_html || ''}</div></div>
      ${f.recommendation_html ? `<div class="fc-section"><div class="fc-section-label">Recommendation</div><div class="md" style="padding:0;font-size:13px">${f.recommendation_html}</div></div>` : ''}
      <div class="fc-section"><div class="fc-section-label">Evidence references (${refs.length})</div>${detailsHtml || `<div class="muted">${refs.map((r) => `<span class="chip">${esc(r)}</span>`).join(' ')}</div>`}</div>
      ${f.close_reason ? `<div class="close-reason"><b>Close reason:</b> ${esc(f.close_reason)}</div>` : ''}
      <div class="finding-actions">
        ${f.status !== 'confirmed' ? `<button class="btn btn-success btn-sm" data-finding-action="confirm" data-id="${f.id}">✓ Confirm</button>` : ''}
        ${f.status !== 'dismissed' ? `<button class="btn btn-danger btn-sm" data-finding-action="dismiss" data-id="${f.id}">✕ Dismiss…</button>` : ''}
        ${f.status !== 'open' ? `<button class="btn btn-sm" data-finding-action="reopen" data-id="${f.id}">↺ Reopen</button>` : ''}
        <span class="muted" style="font-size:11.5px;margin-left:auto">${esc(f.rule_id || (f.source === 'agent' ? 'AI-added finding' : ''))}</span>
      </div>
    </div>
  </div>`;
}

async function refreshFindingsAfterChange(loadFn, caseId) {
  await loadFn();
  try {
    const summary = await api(`/api/cases/${rel(caseId)}`);
    state.currentCase = summary;
    renderSidebar(state.route);
    const tabsNav = document.querySelector('.tabs');
    if (tabsNav) {
      const activeCount = (summary.findings_summary.total || 0) - (summary.findings_summary.dismissed || 0);
      const btn = tabsNav.querySelector('a[href$="/findings"] .tab-count');
      if (btn) btn.textContent = activeCount; else if (activeCount) { const a = tabsNav.querySelector('a[href$="/findings"]'); if (a) a.insertAdjacentHTML('beforeend', `<span class="tab-count">${activeCount}</span>`); }
    }
  } catch (e) { /* non-fatal */ }
}

function openDismissModal(fid, onDone) {
  const modal = openModal({
    title: `Dismiss finding F-${fid}`,
    bodyHtml: `<div class="field"><label for="dismiss-reason">Reason (required)</label><textarea id="dismiss-reason" placeholder="Reason for dismissal…"></textarea></div><div id="dismiss-err" class="form-error hidden" style="margin-top:10px"></div>`,
    footerHtml: `<button class="btn" id="dismiss-cancel">Cancel</button><button class="btn btn-danger" id="dismiss-submit">Dismiss</button>`,
  });
  const reason = $('#dismiss-reason', modal.overlay); const err = $('#dismiss-err', modal.overlay); const btn = $('#dismiss-submit', modal.overlay);
  reason.focus();
  $('#dismiss-cancel', modal.overlay).addEventListener('click', () => modal.close());
  btn.addEventListener('click', async () => {
    const text = reason.value.trim();
    if (text.length < 3) { err.textContent = 'Please provide a short reason (at least 3 characters).'; err.classList.remove('hidden'); return; }
    btn.disabled = true; err.classList.add('hidden');
    try {
      const caseId = state.currentCaseId;
      const res = await api(`/api/cases/${rel(caseId)}/findings/${fid}`, { method: 'PATCH', body: { status: 'dismissed', close_reason: text } });
      modal.close(); toast(res.message || `F-${fid} dismissed`, 'ok');
      if (onDone) await onDone();
    } catch (e) { btn.disabled = false; err.textContent = e.message; err.classList.remove('hidden'); }
  });
}

/* ------------------------------------------------------------------ timeline tab */
function renderTimelineTab(container, s, token, alive) {
  const st = state.tabs.timeline;
  const sources = ['', 'evtx', 'memory', 'disk', 'registry'];
  container.innerHTML = `
    <div class="toolbar">
      <input type="search" id="tl-q" placeholder="Search timeline…" value="${esc(st.q)}" class="input-sm">
      <select id="tl-source" class="input-sm">${sources.map((x) => `<option value="${x}" ${st.source === x ? 'selected' : ''}>${x === '' ? 'All sources' : x}</option>`).join('')}</select>
      <select id="tl-order" class="input-sm"><option value="asc" ${st.order === 'asc' ? 'selected' : ''}>Oldest first</option><option value="desc" ${st.order === 'desc' ? 'selected' : ''}>Newest first</option></select>
      <select id="tl-limit" class="input-sm">${[100, 250, 500].map((n) => `<option value="${n}" ${st.limit === n ? 'selected' : ''}>${n} / page</option>`).join('')}</select>
      <span class="spacer"></span><span class="count-label" id="tl-count"></span>
    </div>
    <div class="card"><div class="table-wrap" id="tl-body"><div class="center-state"><div class="spinner"></div></div></div><div class="pager" id="tl-pager"></div></div>`;
  let lastTotal = 0;
  async function load() {
    const body = $('#tl-body', container);
    body.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading timeline…</p></div>`;
    const params = new URLSearchParams({ limit: st.limit, offset: st.offset, order: st.order });
    if (st.source) params.set('source', st.source); if (st.q) params.set('q', st.q);
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/timeline?${params}`); } catch (e) { if (alive()) body.innerHTML = errorState('Could not load timeline', e.message); return; }
    if (!alive()) return;
    lastTotal = data.total;
    $('#tl-count', container).textContent = `${fmtNum(data.total)} timeline entries`;
    if (!data.events.length) { body.innerHTML = emptyState('⏱', 'No timeline entries', ''); $('#tl-pager', container).innerHTML = ''; return; }
    body.innerHTML = `<table class="data"><thead><tr><th>Time (UTC)</th><th>Source</th><th>Kind</th><th>Summary</th><th>Entity</th><th>Ref</th></tr></thead><tbody>${data.events.map((ev) => `<tr><td class="mono nowrap">${esc(fmtTs(ev.ts))}</td><td><span class="badge badge-neutral">${esc(ev.source)}</span></td><td class="muted">${esc(ev.kind || '')}</td><td class="summary-cell">${esc(ev.summary || '')}</td><td class="small muted break">${esc(ev.entity || '')}</td><td>${ev.ref ? `<span class="chip">${esc(ev.ref)}</span>` : ''}</td></tr>`).join('')}</tbody></table>`;
    renderPager($('#tl-pager', container), st, data.total, data.events.length, (newOffset) => { st.offset = newOffset; load(); });
  }
  $('#tl-q', container).addEventListener('input', debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; load(); }, 320));
  $('#tl-source', container).addEventListener('change', (e) => { st.source = e.target.value; st.offset = 0; load(); });
  $('#tl-order', container).addEventListener('change', (e) => { st.order = e.target.value; st.offset = 0; load(); });
  $('#tl-limit', container).addEventListener('change', (e) => { st.limit = Number(e.target.value); st.offset = 0; load(); });
  load();
}
function renderPager(el, st, total, count, go) {
  if (!el) return;
  const from = total ? st.offset + 1 : 0; const to = Math.min(st.offset + count, total);
  el.innerHTML = `<span>Showing ${fmtNum(from)}–${fmtNum(to)} of ${fmtNum(total)}</span><span style="display:flex;gap:6px"><button class="btn btn-sm" id="pg-prev" ${st.offset <= 0 ? 'disabled' : ''}>← Prev</button><button class="btn btn-sm" id="pg-next" ${st.offset + st.limit >= total ? 'disabled' : ''}>Next →</button></span>`;
  const prev = $('#pg-prev', el); const next = $('#pg-next', el);
  if (prev) prev.addEventListener('click', () => { if (st.offset > 0) go(Math.max(0, st.offset - st.limit)); });
  if (next) next.addEventListener('click', () => { if (st.offset + st.limit < total) go(st.offset + st.limit); });
}

/* ------------------------------------------------------------------ events tab */
function renderEventsTab(container, s, token, alive) {
  const st = state.tabs.events;
  container.innerHTML = `
    <div class="toolbar">
      <input type="search" id="ev-q" placeholder="Search events…" value="${esc(st.q)}" class="input-sm">
      <input type="number" id="ev-id" placeholder="Event ID" value="${esc(st.event_id)}" class="input-sm" style="width:150px;flex:0 0 150px" min="0">
      <select id="ev-channel" class="input-sm"><option value="">All channels</option>${(st.channels || []).map((c) => `<option value="${esc(c)}" ${st.channel === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select>
      <select id="ev-order" class="input-sm"><option value="desc" ${st.order === 'desc' ? 'selected' : ''}>Newest first</option><option value="asc" ${st.order === 'asc' ? 'selected' : ''}>Oldest first</option></select>
      <span class="spacer"></span><span class="count-label" id="ev-count"></span>
    </div>
    <div class="card"><div class="table-wrap" id="ev-body"><div class="center-state"><div class="spinner"></div></div></div><div class="pager" id="ev-pager"></div></div>`;
  async function load() {
    const body = $('#ev-body', container);
    body.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading events…</p></div>`;
    const params = new URLSearchParams({ limit: st.limit, offset: st.offset, order: st.order });
    if (st.q) params.set('q', st.q); if (st.event_id !== '') params.set('event_id', st.event_id); if (st.channel) params.set('channel', st.channel);
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/events?${params}`); } catch (e) { if (alive()) body.innerHTML = errorState('Could not load events', e.message); return; }
    if (!alive()) return;
    if (st.channels === null || !st.channels.length) {
      st.channels = data.channels || [];
      const sel = $('#ev-channel', container); const cur = st.channel;
      sel.innerHTML = `<option value="">All channels</option>` + st.channels.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
      sel.value = cur;
    }
    $('#ev-count', container).textContent = `${fmtNum(data.total)} events`;
    if (!data.events.length) { body.innerHTML = emptyState('▤', 'No events', ''); $('#ev-pager', container).innerHTML = ''; return; }
    body.innerHTML = `<table class="data"><thead><tr><th>Time (UTC)</th><th>Channel</th><th>ID</th><th>User</th><th>Computer</th><th>Summary</th></tr></thead><tbody>${data.events.map((ev) => `<tr class="clickable" data-ev-id="${ev.id}"><td class="mono nowrap">${esc(fmtTs(ev.timestamp))}</td><td class="small muted">${esc(ev.channel || '')}</td><td><span class="badge badge-neutral mono">${esc(ev.event_id ?? '—')}</span></td><td class="small">${esc(ev.user || '—')}</td><td class="small muted">${esc(ev.computer || '—')}</td><td class="summary-cell">${esc(ev.summary || '')}</td></tr>`).join('')}</tbody></table>`;
    $$('#ev-body tr[data-ev-id]', container).forEach((tr) => tr.addEventListener('click', () => openEventModal(Number(tr.dataset.evId))));
    renderPager($('#ev-pager', container), st, data.total, data.events.length, (o) => { st.offset = o; load(); });
  }
  $('#ev-q', container).addEventListener('input', debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; load(); }, 350));
  $('#ev-id', container).addEventListener('input', debounce((e) => { st.event_id = e.target.value.trim(); st.offset = 0; load(); }, 350));
  $('#ev-channel', container).addEventListener('change', (e) => { st.channel = e.target.value; st.offset = 0; load(); });
  $('#ev-order', container).addEventListener('change', (e) => { st.order = e.target.value; st.offset = 0; load(); });
  load();
}

async function openEventModal(id) {
  const modal = openModal({ title: `Event evtx:${id}`, bodyHtml: `<div class="center-state"><div class="spinner"></div><p>Loading event…</p></div>`, wide: 'xwide' });
  try {
    const ev = await api(`/api/cases/${rel(state.currentCaseId)}/events/${id}`);
    $('.modal-body', modal.overlay).innerHTML = `
      <div class="kv-grid" style="margin-bottom:12px">
        <div class="kv"><span class="k">Timestamp (UTC)</span><span class="v mono">${esc(fmtTs(ev.timestamp))}</span></div>
        <div class="kv"><span class="k">Event ID / Channel</span><span class="v"><span class="badge badge-neutral mono">${esc(ev.event_id ?? '—')}</span> ${esc(ev.channel || '—')}</span></div>
        <div class="kv"><span class="k">Computer</span><span class="v">${esc(ev.computer || '—')}</span></div>
        <div class="kv"><span class="k">User</span><span class="v">${esc(ev.user || '—')}</span></div>
        <div class="kv"><span class="k">Provider</span><span class="v break">${esc(ev.provider || '—')}</span></div>
        <div class="kv"><span class="k">Record ID / Source</span><span class="v mono">${esc(ev.record_id || '—')} · ${esc(ev.source_file || '—')}</span></div>
      </div>
      <div class="field"><label>Summary</label><div class="hint-box" style="border-style:solid">${esc(ev.summary || '')}</div></div>
      <div style="margin-top:12px"><div class="section-title" style="margin-bottom:6px">EventData (JSON)</div><pre class="code-block">${esc(ev.data_json || '{}')}</pre></div>
      <details style="margin-top:12px"><summary style="cursor:pointer;color:var(--accent);font-weight:600">Raw XML (${fmtNum((ev.raw_xml || '').length)} chars)</summary><pre class="code-block" style="margin-top:8px">${esc(ev.raw_xml || '')}</pre></details>`;
  } catch (e) {
    $('.modal-body', modal.overlay).innerHTML = errorState('Could not load event', e.message);
  }
}

/* ------------------------------------------------------------------ memory tab */
function renderMemoryTab(container, s, token, alive) {
  const st = state.tabs.memory;
  const tables = [['processes', 'Processes'], ['connections', 'Connections'], ['malfind', 'Malfind'], ['services', 'Services'], ['strings', 'String hits']];
  container.innerHTML = `
    <div class="subtabs" id="mem-tabs">${tables.map(([id, label]) => `<button class="subtab-btn ${st.table === id ? 'active' : ''}" data-table="${id}">${label}</button>`).join('')}</div>
    <div class="toolbar">
      <input type="search" id="mem-q" placeholder="Search ${esc(st.table)}…" value="${esc(st.q)}" class="input-sm">
      <label class="checkbox-row hidden" id="mem-susp-label"><input type="checkbox" id="mem-susp" ${st.suspicious ? 'checked' : ''}> Suspicious only</label>
      <label class="checkbox-row hidden" id="mem-pub-label"><input type="checkbox" id="mem-pub" ${st.publicOnly ? 'checked' : ''}> Public remote only</label>
      <span class="spacer"></span><span class="count-label" id="mem-count"></span>
    </div>
    <div class="card"><div class="table-wrap" id="mem-body"><div class="center-state"><div class="spinner"></div></div></div><div class="pager" id="mem-pager"></div></div>`;
  const suspLabel = $('#mem-susp-label', container); const pubLabel = $('#mem-pub-label', container);
  if (st.table === 'processes') suspLabel.classList.remove('hidden');
  if (st.table === 'connections') pubLabel.classList.remove('hidden');
  const placeholders = { processes: 'Search processes…', connections: 'Search connections…', malfind: 'Search malfind…', services: 'Search services…', strings: 'Search strings…' };
  const qEl = $('#mem-q', container); qEl.placeholder = placeholders[st.table] || 'Search…';
  async function load() {
    const body = $('#mem-body', container);
    body.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading memory data…</p></div>`;
    const params = new URLSearchParams({ table: st.table, limit: st.limit, offset: st.offset });
    if (st.q) params.set('q', st.q);
    if (st.table === 'processes' && st.suspicious) params.set('suspicious', '1');
    if (st.table === 'connections' && st.publicOnly) params.set('public_only', '1');
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/memory?${params}`); } catch (e) { if (alive()) body.innerHTML = errorState('Could not load memory data', e.message); return; }
    if (!alive()) return;
    $('#mem-count', container).textContent = `${fmtNum(data.total)} ${st.table}`;
    if (!data.items.length) {
      const hints = { processes: '', connections: '', malfind: '', services: '', strings: '' };
      body.innerHTML = emptyState('▦', 'No ' + st.table, ''); $('#mem-pager', container).innerHTML = ''; return;
    }
    let html = '';
    if (st.table === 'processes') {
      html = `<table class="data"><thead><tr><th>PID / PPID</th><th>Name</th><th>Command line / flags</th><th>Created (UTC)</th><th>Source</th></tr></thead><tbody>${data.items.map((p) => `<tr class="${p.suspicious ? 'susp-row' : ''}"><td class="mono nowrap">${esc(p.pid ?? '—')} <span class="faint">/ ${esc(p.ppid ?? '—')}</span></td><td><b>${esc(p.name || '?')}</b>${p.suspicious ? `<div style="margin-top:3px">${badgeStatus('suspicious')}</div>` : ''}</td><td class="break"><div class="mono" style="font-size:11.5px">${esc(p.cmdline || p.path || '—')}</div>${p.suspicious_reason ? `<div class="muted" style="font-size:11.5px;margin-top:4px">${esc(p.suspicious_reason)}</div>` : ''}</td><td class="mono nowrap small muted">${esc(fmtShort(p.create_time))}</td><td><span class="badge badge-neutral">${esc(p.source || '—')}</span> <span class="chip">${esc(p.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    } else if (st.table === 'connections') {
      html = `<table class="data"><thead><tr><th>Process / PID</th><th>Proto</th><th>Local</th><th>Remote</th><th>State</th><th>Created</th><th>Ref</th></tr></thead><tbody>${data.items.map((c) => `<tr class="${c.public ? 'susp-row' : ''}"><td><b>${esc(c.process || '—')}</b> <span class="mono muted">PID ${esc(c.pid ?? '—')}</span></td><td><span class="badge badge-neutral">${esc(c.proto || '—')}</span></td><td class="mono small">${esc(c.local)}</td><td class="mono small ${c.public ? 'public-conn' : ''}">${esc(c.remote)} ${c.public ? '<span class="badge badge-yellow">public</span>' : ''}</td><td class="small muted">${esc(c.state || '—')}</td><td class="mono small muted nowrap">${esc(fmtShort(c.created))}</td><td><span class="chip">${esc(c.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    } else if (st.table === 'malfind') {
      html = `<table class="data"><thead><tr><th>Process / PID</th><th>Protection</th><th>Range</th><th>Commit</th><th>Notes / preview</th><th>Ref</th></tr></thead><tbody>${data.items.map((m) => `<tr><td><b>${esc(m.process || '?')}</b> <span class="mono muted">PID ${esc(m.pid ?? '—')}</span></td><td><span class="badge ${/EXECUTE_READWRITE|WRITECOPY/i.test(m.protection || '') ? 'badge-red' : 'badge-yellow'}">${esc(m.protection || '—')}</span></td><td class="mono small">${esc(m.start_vpn || '')} – ${esc(m.end_vpn || '')}</td><td class="mono small">${esc(m.commit_charge || '—')}</td><td class="break small">${esc(m.notes || '')}${m.disassembly_preview ? `<div class="mono muted" style="font-size:11px;margin-top:3px">${esc(String(m.disassembly_preview).slice(0, 180))}</div>` : ''}</td><td><span class="chip">${esc(m.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    } else if (st.table === 'services') {
      html = `<table class="data"><thead><tr><th>Service</th><th>PID</th><th>State</th><th>Type</th><th>Binary</th><th>Ref</th></tr></thead><tbody>${data.items.map((v) => `<tr><td><b>${esc(v.name || '—')}</b><div class="muted small">${esc(v.display_name || '')}</div></td><td class="mono">${esc(v.pid ?? '—')}</td><td class="small">${esc(v.state || '—')}</td><td class="small muted">${esc(v.service_type || '—')}</td><td class="mono break small">${esc(v.binary || '—')}</td><td><span class="chip">${esc(v.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    } else {
      html = `<table class="data"><thead><tr><th>Pattern</th><th>Offset</th><th>String</th><th>Ref</th></tr></thead><tbody>${data.items.map((h) => `<tr><td><span class="badge badge-accent">${esc(h.pattern_id)}</span></td><td class="mono small nowrap">${esc(h.offset)}</td><td class="mono break" style="font-size:11.5px">${esc(h.text)}</td><td><span class="chip">${esc(h.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    }
    body.innerHTML = html;
    renderPager($('#mem-pager', container), st, data.total, data.items.length, (o) => { st.offset = o; load(); });
  }
  $$('#mem-tabs button', container).forEach((b) => b.addEventListener('click', () => {
    st.table = b.dataset.table; st.q = ''; st.offset = 0; st.suspicious = false; st.publicOnly = false;
    renderMemoryTab(container, s, token, alive);
  }));
  qEl.addEventListener('input', debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; load(); }, 320));
  $('#mem-susp', container).addEventListener('change', (e) => { st.suspicious = e.target.checked; st.offset = 0; load(); });
  $('#mem-pub', container).addEventListener('change', (e) => { st.publicOnly = e.target.checked; st.offset = 0; load(); });
  load();
}

/* ------------------------------------------------------------------ disk & registry tab */
function renderDiskTab(container, s, token, alive) {
  const st = state.tabs.disk;
  container.innerHTML = `
    <div class="subtabs" id="disk-tabs"><button class="subtab-btn ${st.tab === 'files' ? 'active' : ''}" data-dtab="files">Files</button><button class="subtab-btn ${st.tab === 'registry' ? 'active' : ''}" data-dtab="registry">Registry</button></div>
    <div class="toolbar" id="disk-files-toolbar">
      <input type="search" id="df-q" placeholder="Search files…" value="${esc(st.q)}" class="input-sm">
      <select id="df-cat" class="input-sm"><option value="">All categories</option>${(st.categories || []).map((c) => `<option value="${esc(c)}" ${st.category === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select>
      <label class="checkbox-row"><input type="checkbox" id="df-del" ${st.deleted ? 'checked' : ''}> Deleted only</label>
      <label class="checkbox-row"><input type="checkbox" id="df-ext" ${st.extracted ? 'checked' : ''}> Extracted only</label>
      <span class="spacer"></span><span class="count-label" id="disk-count"></span>
    </div>
    <div class="toolbar hidden" id="disk-reg-toolbar">
      <input type="search" id="dr-q" placeholder="Search registry…" value="${esc(st.regQ)}" class="input-sm">
      <select id="dr-cat" class="input-sm"><option value="">All categories</option>${(st.regCategories || []).map((c) => `<option value="${esc(c)}" ${st.regCategory === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select>
      <span class="spacer"></span><span class="count-label" id="reg-count"></span>
    </div>
    <div class="card"><div class="table-wrap" id="disk-body"><div class="center-state"><div class="spinner"></div></div></div><div class="pager" id="disk-pager"></div></div>`;
  const filesTb = $('#disk-files-toolbar', container); const regTb = $('#disk-reg-toolbar', container);
  if (st.tab === 'registry') { filesTb.classList.add('hidden'); regTb.classList.remove('hidden'); }
  const qEl = $('#df-q', container); const catEl = $('#df-cat', container); const rq = $('#dr-q', container); const rcat = $('#dr-cat', container);
  async function loadFiles() {
    const body = $('#disk-body', container);
    body.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading files…</p></div>`;
    const params = new URLSearchParams({ tab: 'files', limit: st.limit, offset: st.offset });
    if (st.q) params.set('q', st.q); if (st.category) params.set('category', st.category); if (st.deleted) params.set('deleted', '1'); if (st.extracted) params.set('extracted', '1');
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/disk?${params}`); } catch (e) { if (alive()) body.innerHTML = errorState('Could not load filesystem', e.message); return; }
    if (!alive()) return;
    if (st.categories === null) {
      st.categories = data.categories || [];
      catEl.innerHTML = `<option value="">All categories</option>` + st.categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
      catEl.value = st.category;
    }
    $('#disk-count', container).textContent = `${fmtNum(data.total)} entries`;
    if (!data.items.length) { body.innerHTML = emptyState('◉', 'No files', ''); $('#disk-pager', container).innerHTML = ''; return; }
    body.innerHTML = `<table class="data"><thead><tr><th>Path</th><th>Category</th><th>Size</th><th>Modified (UTC)</th><th>Inode</th><th>Flags / extraction</th><th>Ref</th></tr></thead><tbody>${data.items.map((f) => `<tr><td class="break" style="max-width:420px">${f.extracted_path ? `<button class="btn btn-ghost btn-sm file-link" data-file-id="${f.id}" style="padding:0;color:var(--accent);font-weight:600;text-align:left">${esc(f.path)}</button>` : `<span class="mono" style="font-size:11.5px">${esc(f.path)}</span>`} ${f.deleted ? '<span class="badge badge-red">deleted</span>' : ''} ${f.is_dir ? '<span class="badge badge-neutral">dir</span>' : ''}</td><td><span class="badge ${['webshell', 'persistence', 'suspicious_script', 'executable_suspicious', 'credential_material'].includes(f.category) ? 'badge-yellow' : 'badge-neutral'}">${esc(f.category || '—')}</span></td><td class="mono small nowrap">${esc(f.size_human || '—')}</td><td class="mono small muted nowrap">${esc(fmtShort(f.mtime))}</td><td class="mono small muted">${esc(f.inode || '—')}</td><td>${(f.flags || []).map((x) => `<span class="badge badge-accent" style="margin:1px 2px 1px 0">${esc(String(x).replace('pattern:', ''))}</span>`).join('')}${f.extracted_path ? '<span class="badge badge-green" style="margin-left:2px">extracted</span>' : ''}</td><td><span class="chip">${esc(f.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    $$('#disk-body .file-link', container).forEach((b) => b.addEventListener('click', () => openFileModal(Number(b.dataset.fileId), b.textContent.trim())));
    renderPager($('#disk-pager', container), st, data.total, data.items.length, (o) => { st.offset = o; loadFiles(); });
  }
  async function loadRegistry() {
    const body = $('#disk-body', container);
    body.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading registry values…</p></div>`;
    const params = new URLSearchParams({ tab: 'registry', limit: st.limit, offset: st.offset });
    if (st.regQ) params.set('q', st.regQ); if (st.regCategory) params.set('category', st.regCategory);
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/disk?${params}`); } catch (e) { if (alive()) body.innerHTML = errorState('Could not load registry values', e.message); return; }
    if (!alive()) return;
    if (st.regCategories === null) {
      st.regCategories = data.categories || [];
      rcat.innerHTML = `<option value="">All categories</option>` + st.regCategories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
      rcat.value = st.regCategory;
    }
    $('#reg-count', container).textContent = `${fmtNum(data.total)} values`;
    if (!data.items.length) { body.innerHTML = emptyState('▦', 'No registry values', ''); $('#disk-pager', container).innerHTML = ''; return; }
    body.innerHTML = `<table class="data"><thead><tr><th>Category</th><th>Hive</th><th>Key path</th><th>Value name</th><th>Data</th><th>Ref</th></tr></thead><tbody>${data.items.map((r) => `<tr class="clickable" data-reg-id="${r.id}" data-idx="${esc(r.ref)}"><td><span class="badge ${['run_key', 'winlogon', 'appinit', 'active_setup', 'defender_exclusion', 'defender_config'].includes(r.category) ? 'badge-yellow' : 'badge-neutral'}">${esc(r.category || '—')}</span></td><td class="small muted">${esc(r.hive || '—')}</td><td class="mono small break" style="max-width:300px">${esc(r.key_path || '')}</td><td class="small break" style="max-width:200px">${esc(r.value_name || '')}</td><td class="mono small break" style="max-width:360px">${esc(String(r.value_data || '').slice(0, 260))}</td><td><span class="chip">${esc(r.ref)}</span></td></tr>`).join('')}</tbody></table>`;
    $$('#disk-body tr[data-reg-id]', container).forEach((tr) => tr.addEventListener('click', () => openRegistryModal(data.items.find((x) => x.id === Number(tr.dataset.regId)))));
    renderPager($('#disk-pager', container), st, data.total, data.items.length, (o) => { st.offset = o; loadRegistry(); });
  }
  const loader = st.tab === 'files' ? loadFiles : loadRegistry;
  $$('#disk-tabs button', container).forEach((b) => b.addEventListener('click', () => {
    st.tab = b.dataset.dtab; st.offset = 0;
    $$('#disk-tabs button', container).forEach((x) => x.classList.toggle('active', x === b));
    if (st.tab === 'files') { filesTb.classList.remove('hidden'); regTb.classList.add('hidden'); loadFiles(); }
    else { filesTb.classList.add('hidden'); regTb.classList.remove('hidden'); loadRegistry(); }
  }));
  qEl.addEventListener('input', debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; if (st.tab === 'files') loadFiles(); }, 320));
  catEl.addEventListener('change', (e) => { st.category = e.target.value; st.offset = 0; loadFiles(); });
  $('#df-del', container).addEventListener('change', (e) => { st.deleted = e.target.checked; st.offset = 0; loadFiles(); });
  $('#df-ext', container).addEventListener('change', (e) => { st.extracted = e.target.checked; st.offset = 0; loadFiles(); });
  rq.addEventListener('input', debounce((e) => { st.regQ = e.target.value.trim(); st.offset = 0; if (st.tab === 'registry') loadRegistry(); }, 320));
  rcat.addEventListener('change', (e) => { st.regCategory = e.target.value; st.offset = 0; loadRegistry(); });
  loader();
}

async function openFileModal(fid, path) {
  const modal = openModal({ title: `Extracted file — disk:${fid}`, bodyHtml: `<div class="center-state"><div class="spinner"></div><p>Reading extracted file…</p></div>`, wide: 'xwide' });
  try {
    const res = await api(`/api/cases/${rel(state.currentCaseId)}/disk/files/${fid}/preview`);
    const p = res.preview || {};
    const flags = (res.flags || []).map((x) => `<span class="badge badge-accent">${esc(String(x).replace('pattern:', ''))}</span>`).join(' ');
    let bodyHtml = `<div class="kv-grid" style="margin-bottom:12px"><div class="kv"><span class="k">Original path</span><span class="v mono break">${esc(res.path)}</span></div><div class="kv"><span class="k">Extracted copy</span><span class="v mono break">${esc(res.extracted_path || '—')}</span></div><div class="kv"><span class="k">Size</span><span class="v mono">${esc(fmtNum(p.size || 0))} bytes</span></div><div class="kv"><span class="k">Flags</span><span class="v">${flags || '<span class="muted">none</span>'}</span></div></div>`;
    if (p.binary) {
      bodyHtml += `<div class="hint-box" style="margin-bottom:10px">${esc(p.note || 'Binary content')}</div><pre class="code-block">${esc(p.hex_preview || '')}</pre>`;
    } else {
      bodyHtml += `<div class="section-title" style="margin-bottom:6px">Content preview ${p.truncated ? '<span class="muted" style="text-transform:none;letter-spacing:0;font-weight:400">(truncated — showing first ' + fmtNum((p.content || '').length) + ' chars)</span>' : ''}</div><pre class="code-block">${esc(p.content || '')}</pre>`;
    }
    $('.modal-body', modal.overlay).innerHTML = bodyHtml;
  } catch (e) {
    $('.modal-body', modal.overlay).innerHTML = errorState('Preview unavailable', e.message);
  }
}
function openRegistryModal(item) {
  if (!item) return;
  let pretty = item.value_data || '';
  try { const obj = JSON.parse(pretty); pretty = JSON.stringify(obj, null, 2); } catch (e) { /* keep raw */ }
  const body = `<div class="kv-grid" style="margin-bottom:12px"><div class="kv"><span class="k">Ref</span><span class="v"><span class="chip">${esc(item.ref)}</span></span></div><div class="kv"><span class="k">Category</span><span class="v">${esc(item.category || '—')}</span></div><div class="kv"><span class="k">Hive</span><span class="v break">${esc(item.hive || '—')}</span></div><div class="kv"><span class="k">Value type</span><span class="v mono">${esc(item.value_type || '—')}</span></div><div class="kv" style="grid-column:1/-1"><span class="k">Key path</span><span class="v mono break">${esc(item.key_path || '')}</span></div><div class="kv" style="grid-column:1/-1"><span class="k">Value name</span><span class="v break">${esc(item.value_name || '')}</span></div></div><div class="section-title" style="margin-bottom:6px">Value data</div><pre class="code-block">${esc(pretty)}</pre>`;
  openModal({ title: `Registry value — ${item.value_name || item.ref}`, bodyHtml: body, wide: 'wide' });
}

/* ------------------------------------------------------------------ IOCs tab */
function renderIocsTab(container, s, token, alive) {
  const st = state.tabs.iocs;
  const types = ['', 'ipv4', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email', 'win_path', 'unix_path', 'registry_key'];
  container.innerHTML = `
    <div class="toolbar">
      <input type="search" id="ioc-q" placeholder="Search IOCs…" value="${esc(st.q)}" class="input-sm">
      <select id="ioc-type" class="input-sm">${types.map((x) => `<option value="${x}" ${st.type === x ? 'selected' : ''}>${x === '' ? 'All types' : x}</option>`).join('')}</select>
      <label class="checkbox-row"><input type="checkbox" id="ioc-common" ${st.include_common ? 'checked' : ''}> Include common</label>
      <label class="checkbox-row"><input type="checkbox" id="ioc-public" ${st.public_only ? 'checked' : ''}> Public only</label>
      <span class="spacer"></span><span class="count-label" id="ioc-count"></span>
    </div>
    <div class="card"><div class="table-wrap" id="ioc-body"><div class="center-state"><div class="spinner"></div></div></div><div class="pager" id="ioc-pager"></div></div>`;
  async function load() {
    const body = $('#ioc-body', container);
    body.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading indicators…</p></div>`;
    const params = new URLSearchParams({ limit: st.limit, offset: st.offset, public_only: st.public_only ? '1' : '0', include_common: st.include_common ? '1' : '0' });
    if (st.q) params.set('q', st.q); if (st.type) params.set('type', st.type);
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/iocs?${params}`); } catch (e) { if (alive()) body.innerHTML = errorState('Could not load indicators', e.message); return; }
    if (!alive()) return;
    $('#ioc-count', container).textContent = `${fmtNum(data.total)} indicators` + ((data.by_type || []).length ? ' · ' + data.by_type.slice(0, 5).map((t) => `${t.type} ${t.c}`).join(' · ') : '');
    if (!data.items.length) { body.innerHTML = emptyState('◎', 'No indicators', ''); $('#ioc-pager', container).innerHTML = ''; return; }
    const rows = [];
    for (const i of data.items) {
      const open = st.expanded.has(i.ref);
      const samples = (i.samples || []).map((x) => `<div class="mini-row"><span class="mr-time">${esc(x.source || '')}${x.evidence_id ? ' · ev:' + x.evidence_id : ''}</span><div class="mr-text">${x.ref ? `<span class="chip" style="margin-right:5px">${esc(x.ref)}</span>` : ''}${esc(x.context || '')}</div></div>`).join('');
      rows.push(`<tr class="clickable" data-ioc-ref="${esc(i.ref)}"><td><span class="chip">${esc(i.ref)}</span></td><td><span class="badge ${i.is_common ? 'badge-neutral' : 'badge-accent'}">${esc(i.type)}</span>${i.is_common ? ' <span class="badge badge-neutral">common</span>' : ''}${!i.is_public ? ' <span class="badge badge-neutral">private</span>' : ''}</td><td class="mono break" style="font-size:11.5px">${esc(i.value)}</td><td class="mono right">${fmtNum(i.occurrences)}</td><td class="mono small muted nowrap">${esc(fmtShort(i.first_seen))}</td><td class="mono small muted nowrap">${esc(fmtShort(i.last_seen))}</td><td class="muted small">${(i.samples || []).length} sample${(i.samples || []).length === 1 ? '' : 's'} ▾</td></tr>`);
      rows.push(`<tr class="row-expanded ${open ? '' : 'hidden'}" data-ioc-detail="${esc(i.ref)}"><td colspan="7"><div class="expand-box"><div class="muted" style="font-size:11.5px">Occurrences</div>${samples || '<div class="muted">No context.</div>'}</div></td></tr>`);
    }
    body.innerHTML = `<table class="data"><thead><tr><th>Ref</th><th>Type</th><th>Value</th><th class="right">Count</th><th>First seen (UTC)</th><th>Last seen (UTC)</th><th>Contexts</th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
    $$('#ioc-body tr[data-ioc-ref]', container).forEach((tr) => tr.addEventListener('click', () => {
      const ref = tr.dataset.iocRef; const detail = $$('#ioc-body tr[data-ioc-detail]', container).find((x) => x.dataset.iocDetail === ref);
      if (!detail) return; const hidden = detail.classList.toggle('hidden');
      if (hidden) st.expanded.delete(ref); else st.expanded.add(ref);
    }));
    renderPager($('#ioc-pager', container), st, data.total, data.items.length, (o) => { st.offset = o; load(); });
  }
  $('#ioc-q', container).addEventListener('input', debounce((e) => { st.q = e.target.value.trim(); st.offset = 0; load(); }, 320));
  $('#ioc-type', container).addEventListener('change', (e) => { st.type = e.target.value; st.offset = 0; load(); });
  $('#ioc-common', container).addEventListener('change', (e) => { st.include_common = e.target.checked; st.offset = 0; load(); });
  $('#ioc-public', container).addEventListener('change', (e) => { st.public_only = e.target.checked; st.offset = 0; load(); });
  load();
}

/* ------------------------------------------------------------------ report tab */
function renderReportTab(container, s, token, alive) {
  container.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading report…</p></div>`;
  (async () => {
    let data;
    try { data = await api(`/api/cases/${rel(s.id)}/report`); } catch (e) { if (alive()) container.innerHTML = errorState('Could not load report', e.message); return; }
    if (!alive()) return;
    if (!data.exists) {
      container.innerHTML = `<div class="card">${emptyState('▥', 'No report', '', `<button class="btn btn-primary" id="rep-run">✦ Run analysis</button>`)}</div>`;
      const b = $('#rep-run', container); if (b) b.addEventListener('click', () => openReanalyzeModal());
      return;
    }
    container.innerHTML = `
      <div class="report-shell">
        <div class="report-toolbar"><div class="rt-meta">report.md · ${esc(fmtShort(data.modified))} UTC</div>
          <div style="display:flex;gap:7px;flex-wrap:wrap"><button class="btn btn-sm" id="rep-print">Print / PDF</button><a class="btn btn-sm" href="/api/cases/${rel(s.id)}/report/download">Download .md</a><a class="btn btn-sm btn-ghost" href="/api/cases/${rel(s.id)}/export/findings.json">findings.json</a><a class="btn btn-sm btn-ghost" href="/api/cases/${rel(s.id)}/export/iocs.json">iocs.json</a><a class="btn btn-sm btn-ghost" href="/api/cases/${rel(s.id)}/export/case_manifest.json">manifest</a></div></div>
        <div class="md" id="report-md">${data.html}</div>
      </div>`;
    $('#rep-print', container).addEventListener('click', () => window.print());
  })();
}

/* ------------------------------------------------------------------ ask tab */
function renderAskTab(container, s, token, alive) {
  const hasKey = !!(state.health && state.health.api_key_configured);
  const hist = state.askHistory[s.id] || (state.askHistory[s.id] = []);
  const suggestions = [
    'Summarize confirmed findings',
    'Which IOCs appear in multiple artifacts?',
    'What evidence gaps remain?',
    'What should we do first?',
  ];
  container.innerHTML = `
    <div class="ask-wrap">
      ${hasKey ? '' : '<div class="hint-box warn" style="margin-bottom:12px">No API key configured.</div>'}
      <div class="ask-suggestions">${suggestions.map((q) => `<button type="button" class="suggestion" data-q="${esc(q)}">${esc(q)}</button>`).join('')}</div>
      <div class="ask-composer card card-pad">
        <textarea id="ask-input" placeholder="Ask about the case…" ${hasKey ? '' : 'disabled'}></textarea>
        <div class="ask-composer-foot"><span></span><button class="btn btn-primary" id="ask-send" ${hasKey ? '' : 'disabled'}>✦ Ask</button></div>
      </div>
      <div id="ask-job" class="hidden"></div>
      <div id="ask-conversation"></div>
    </div>`;
  const input = $('#ask-input', container); const sendBtn = $('#ask-send', container);
  const conv = $('#ask-conversation', container);
  function renderConversation() {
    const items = state.askHistory[s.id] || [];
    conv.innerHTML = items.map((it) => `<div class="qa-item"><div class="qa-question"><span style="color:var(--accent)">?</span><span>${esc(it.question)}</span></div><div class="qa-answer"><div class="md">${it.html || ''}</div></div>${it.meta ? `<div class="qa-meta">${esc(it.meta)}</div>` : ''}</div>`).join('');
  }
  renderConversation();
  $$('.suggestion', container).forEach((b) => b.addEventListener('click', () => { input.value = b.dataset.q; input.focus(); }));
  const submit = async () => {
    const question = input.value.trim();
    if (question.length < 3) { toast('Type a question first', 'info'); return; }
    sendBtn.disabled = true;
    const panel = mountJobPanel($('#ask-job', container), 'Asking the DFIR analyst');
    let res;
    try { res = await api(`/api/cases/${rel(s.id)}/ask`, { method: 'POST', body: { question } }); }
    catch (e) { sendBtn.disabled = false; panel.container.classList.add('error'); $('.job-console', panel.container).textContent = e.message; toast(e.message, 'error'); return; }
    panel.poll(res.job_id, {
      onDone: (job) => {
        sendBtn.disabled = false;
        const r = job.result || {};
        const u = r.usage || {};
        const meta = [u.steps ? `${u.steps} steps` : '', u.tool_calls != null ? `${u.tool_calls} tool calls` : '', u.total_tokens ? `${fmtNum(u.total_tokens)} tokens` : '', u.cost != null ? `$${Number(u.cost).toFixed(4)}` : ''].filter(Boolean).join(' · ');
        state.askHistory[s.id].push({ question, html: r.answer_html || '', meta });
        input.value = '';
        renderConversation();
        toast('Analyst answered', 'ok');
      },
      onError: (job) => { sendBtn.disabled = false; toast((job && job.error) || 'Ask failed', 'error'); },
    });
  };
  sendBtn.addEventListener('click', submit);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });
}

/* ------------------------------------------------------------------ modals / path browser / reanalyze */
function openModal({ title, bodyHtml = '', footerHtml = '', wide = '', onMount = null }) {
  const root = document.getElementById('modal-root');
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal ${wide}" role="dialog" aria-modal="true"><div class="modal-head"><h3>${esc(title)}</h3><button type="button" class="modal-close" aria-label="Close">×</button></div><div class="modal-body">${bodyHtml}</div>${footerHtml ? `<div class="modal-foot">${footerHtml}</div>` : ''}</div>`;
  root.appendChild(overlay);
  const keyHandler = (e) => { if (e.key === 'Escape') close(); };
  function close() { overlay.remove(); document.removeEventListener('keydown', keyHandler); }
  overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) close(); });
  $('.modal-close', overlay).addEventListener('click', close);
  document.addEventListener('keydown', keyHandler);
  if (onMount) onMount(overlay, close);
  return { overlay, close };
}

function openPathBrowser(existing, onAdd) {
  const selected = new Map();
  for (const e of existing || []) selected.set(e.path, { path: e.path, name: e.name || baseName(e.path), kind: e.kind || 'auto' });
  let curPath = '';
  const modal = openModal({
    title: 'Select evidence',
    wide: 'xwide',
    bodyHtml: `<div class="browser-top"><button class="btn btn-sm" id="br-up">↑ Up</button><input type="text" class="browser-path" id="br-path" placeholder="/mnt/c/Users/… or /home/…"><button class="btn btn-sm" id="br-go">Go</button><span class="browser-meta" id="br-path-info"></span></div><div class="browser-shortcuts" id="br-shortcuts"></div><div class="browser-list" id="br-list"><div class="center-state"><div class="spinner"></div></div></div>`,
    footerHtml: `<span class="browser-meta" id="br-sel-info" style="margin-right:auto"></span><button class="btn" id="br-cancel">Cancel</button><button class="btn btn-primary" id="br-add">Add selected</button>`,
  });
  const body = $('.modal-body', modal.overlay);
  const listEl = $('#br-list', modal.overlay); const pathInput = $('#br-path', modal.overlay);
  const shortcutsEl = $('#br-shortcuts', modal.overlay); const selInfo = $('#br-sel-info', modal.overlay);
  let parentPath = null;
  let loadSeq = 0;
  function updateSelInfo() {
    selInfo.textContent = `${selected.size} selected`;
    $('#br-add', modal.overlay).textContent = selected.size ? `Add ${selected.size} file${selected.size === 1 ? '' : 's'}` : 'Add selected';
  }
  async function load(path) {
    const seq = ++loadSeq;
    listEl.innerHTML = `<div class="center-state"><div class="spinner"></div><p>Loading folder…</p></div>`;
    let data;
    try { data = await api('/api/browse?path=' + encodeURIComponent(path || '')); }
    catch (e) {
      if (seq !== loadSeq) return;
      listEl.innerHTML = `<div class="empty-state" style="padding:28px"><div class="empty-ico">!</div><h3>Cannot open folder</h3><p>${esc(e.message)}</p><button class="btn btn-sm" id="br-home">Go to Home</button></div>`;
      const h = $('#br-home', listEl); if (h) h.addEventListener('click', () => load(''));
      return;
    }
    if (seq !== loadSeq || !document.body.contains(listEl)) return;
    curPath = data.path; parentPath = data.parent; pathInput.value = curPath;
    $('#br-up').disabled = !parentPath;
    $('#br-path-info').textContent = `${data.dirs.length} folders · ${data.files.length} files`;
    if (!shortcutsEl.dataset.ready) {
      shortcutsEl.innerHTML = data.shortcuts.map((s) => `<button class="btn btn-sm btn-ghost" data-sp="${esc(s.path)}">${esc(s.label)}</button>`).join('');
      $$('button[data-sp]', shortcutsEl).forEach((b) => b.addEventListener('click', () => load(b.dataset.sp)));
      shortcutsEl.dataset.ready = '1';
    }
    let html = '';
    for (const d of data.dirs) html += `<div class="browser-row dir" data-dir="${esc(d.path)}"><span class="b-dir-ico">▸</span><span class="b-name">${esc(d.name)}/</span><span class="b-size">folder</span></div>`;
    for (const f of data.files) {
      const checked = selected.has(f.path);
      html += `<div class="browser-row file" data-file="${esc(f.path)}"><input type="checkbox" ${checked ? 'checked' : ''} data-check="${esc(f.path)}"><span class="b-type badge ${f.kind === 'evtx' ? 'badge-neutral' : f.kind === 'memory' ? 'badge-accent' : 'badge-yellow'}">${esc(kindLabel(f.kind))}</span><span class="b-name mono" title="${esc(f.path)}">${esc(f.name)}</span><span class="b-size">${esc(f.size_human)}</span></div>`;
    }
    if (!html) html = `<div class="empty-state" style="padding:28px"><div class="empty-ico">▤</div><h3>No supported files here</h3></div>`;
    listEl.innerHTML = html;
    $$('.browser-row.dir', listEl).forEach((row) => row.addEventListener('click', () => load(row.dataset.dir)));
    $$('.browser-row.file', listEl).forEach((row) => {
      const path = row.dataset.file;
      const cb = $('input[type="checkbox"]', row);
      const file = data.files.find((x) => x.path === path);
      const toggle = (ev) => {
        if (ev.target !== cb) cb.checked = !cb.checked;
        if (cb.checked) selected.set(path, { path, name: file ? file.name : baseName(path), kind: 'auto' });
        else selected.delete(path);
        updateSelInfo();
      };
      row.addEventListener('click', toggle);
    });
    updateSelInfo();
  }
  $('#br-go', modal.overlay).addEventListener('click', () => load(pathInput.value.trim()));
  pathInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); load(pathInput.value.trim()); } });
  $('#br-up', modal.overlay).addEventListener('click', () => { if (parentPath) load(parentPath); });
  $('#br-cancel', modal.overlay).addEventListener('click', () => modal.close());
  $('#br-add', modal.overlay).addEventListener('click', () => {
    if (!selected.size) { toast('Select at least one evidence file', 'info'); return; }
    const files = Array.from(selected.values());
    modal.close(); onAdd(files);
  });
  updateSelInfo();
  load('');
}

function openReanalyzeModal() {
  const s = state.currentCase; if (!s) return;
  const hasKey = !!(state.health && state.health.api_key_configured);
  const modal = openModal({
    title: s.has_ai_narrative ? 'Re-run analysis' : 'Run AI analysis',
    wide: 'wide',
    bodyHtml: `
      <div class="form-row">
        <div class="field"><label class="checkbox-row"><input type="checkbox" id="ra-llm" ${hasKey ? 'checked' : 'disabled'}> <span>Run AI analyst</span></label>${hasKey ? '' : '<span class="help">No API key configured.</span>'}</div>
        <div class="field"><label for="ra-vol">Volatility</label><select id="ra-vol"><option value="quick">quick</option><option value="standard" selected>standard</option><option value="full">full</option></select></div>
        <div class="field"><label for="ra-steps">Max steps</label><input type="number" id="ra-steps" min="4" max="80" value="32"></div>
      </div>
      <div id="ra-error" class="form-error hidden" style="margin-top:12px"></div>
      <div id="ra-job" class="hidden"></div>`,
    footerHtml: `<button class="btn" id="ra-cancel">Cancel</button><button class="btn btn-primary" id="ra-start">▶ Start</button>`,
  });
  const startBtn = $('#ra-start', modal.overlay); const cancelBtn = $('#ra-cancel', modal.overlay);
  cancelBtn.addEventListener('click', () => modal.close());
  startBtn.addEventListener('click', async () => {
    const err = $('#ra-error', modal.overlay); err.classList.add('hidden');
    startBtn.disabled = true; cancelBtn.disabled = true;
    const payload = {
      use_llm: hasKey && $('#ra-llm', modal.overlay).checked,
      vol_profile: $('#ra-vol', modal.overlay).value,
      max_steps: Math.max(4, Math.min(80, Number($('#ra-steps', modal.overlay).value) || 32)),
    };
    let res;
    try { res = await api(`/api/cases/${rel(s.id)}/analyze`, { method: 'POST', body: payload }); }
    catch (e) { startBtn.disabled = false; cancelBtn.disabled = false; err.textContent = e.message; err.classList.remove('hidden'); return; }
    const panel = mountJobPanel($('#ra-job', modal.overlay), payload.use_llm ? 'AI re-analysis + report' : 'Deterministic re-analysis');
    panel.poll(res.job_id, {
      onDone: () => {
        modal.close(); toast('Analysis complete — case reloaded', 'ok');
        refreshCase();
      },
      onError: (job) => { startBtn.disabled = false; cancelBtn.disabled = false; err.textContent = (job && job.error) || 'Analysis failed'; err.classList.remove('hidden'); },
    });
  });
}

document.addEventListener('DOMContentLoaded', init);
