// frontend/script.js — Vertical Threat Bar (Option 1)
const API_BASE = "http://localhost:5000"; // change if backend uses other host/port

/* DOM refs */
const intro = document.getElementById('intro');
const app = document.getElementById('app');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearBtn = document.getElementById('clearBtn');
const headerInput = document.getElementById('headerInput');
const statusEl = document.getElementById('status');
const themeToggle = document.getElementById('themeToggle');

const metaFrom = document.getElementById('metaFrom');
const metaFromDomain = document.getElementById('metaFromDomain');
const metaTo = document.getElementById('metaTo');
const metaReply = document.getElementById('metaReply');
const metaReturn = document.getElementById('metaReturn');
const metaSubject = document.getElementById('metaSubject');
const metaMessageId = document.getElementById('metaMessageId');
const metaDate = document.getElementById('metaDate');
const metaAttachments = document.getElementById('metaAttachments');

const timelineList = document.getElementById('timelineList');
const indicatorsList = document.getElementById('indicatorsList');
const hopsList = document.getElementById('hopsList');

const threatBar = document.getElementById('threatLevelBar');
const threatText = document.getElementById('threatLabel');
const indSpoof = document.getElementById('indSpoof');
const indPhish = document.getElementById('indPhish');
const indSocial = document.getElementById('indSocial');
const indDomain = document.getElementById('indDomain');
const indURL = document.getElementById('indURL');

window.__lastAnalysisData = null;

/* utilities */
const esc = s => (s||'').toString().replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const setText = (el, v) => { if (!el) return; el.textContent = (v===undefined||v===null||v==='') ? '—' : v; };

/* THEME */
function loadTheme() {
  try {
    const saved = localStorage.getItem('emailizer_theme') || 'dark';
    if (saved === 'light') document.body.classList.add('light');
    else document.body.classList.remove('light');
  } catch (e) {}
}
function toggleTheme() {
  document.body.classList.toggle('light');
  const now = document.body.classList.contains('light') ? 'light' : 'dark';
  localStorage.setItem('emailizer_theme', now);
}

/* RENDER helpers */
function renderMetadata(d) {
  setText(metaFrom, d.from);
  setText(metaFromDomain, d.fromDomain);
  setText(metaTo, d.to);
  setText(metaReply, d.replyTo);
  setText(metaReturn, d.returnPath);
  setText(metaSubject, d.subject);
  setText(metaMessageId, d.messageId);
  setText(metaDate, d.date);
  setText(metaAttachments, (d.attachments && d.attachments.length) ? d.attachments.join(', ') : '—');
}

function renderTimeline(d) {
  timelineList.innerHTML = '';
  const hops = (d.hops || []);
  if (!hops.length) { timelineList.textContent = 'No timeline available'; return; }
  hops.forEach((h, idx) => {
    const it = document.createElement('div');
    it.className = 'timeline-item';
    it.innerHTML = `<div style="width:8px;height:8px;border-radius:50%;background:${(h.geo && h.geo.lat) ? 'var(--neon)' : '#666'};margin-top:6px"></div>
      <div><strong>#${idx+1} ${esc(h.ip)}</strong><div style="color:var(--muted);font-size:12px">${esc(h.geo ? (h.geo.city||h.geo.country||'unknown') : 'private/unknown')}</div></div>`;
    timelineList.appendChild(it);
  });
}

function renderIndicatorsPanel(d) {
  indicatorsList.innerHTML = '';
  const list = (d.indicators || []);
  if (!list.length) { indicatorsList.textContent = '—'; return; }
  list.forEach(ind => {
    const el = document.createElement('div');
    el.style.padding='10px';
    el.style.marginBottom='8px';
    el.style.borderRadius='8px';
    el.style.background='rgba(255,255,255,0.02)';
    const color = ind.severity === 'HIGH' ? 'var(--danger)' : (ind.severity === 'MEDIUM' ? 'var(--accent)' : 'var(--safe)');
    el.innerHTML = `<div style="font-weight:800;color:${color}">${esc(ind.type)} <span style="color:var(--muted);font-weight:600">(${esc(ind.severity||'')})</span></div>
      <div style="font-size:13px;color:var(--muted)">${esc(ind.note||'')}</div>`;
    indicatorsList.appendChild(el);
  });
}

function renderHops(d) {
  hopsList.innerHTML = '';
  const hops = (d.hops || []);
  if (!hops.length) { hopsList.textContent = 'No hops yet'; return; }
  hops.forEach((h, i) => {
    const r = document.createElement('div');
    r.className = 'hop-row';
    r.innerHTML = `<div style="font-weight:800">${i+1}. ${esc(h.ip)}</div>
      <div style="color:var(--muted);font-size:13px">${esc(h.geo ? (h.geo.city||h.geo.country) : 'private/unknown')}</div>
      <div style="font-size:12px;color:var(--muted)">RDNS: ${esc(h.reverseDNS||'-')} • ASN: ${esc((h.geo && h.geo.as) || '-')}</div>`;
    hopsList.appendChild(r);
  });
}

/* VISUAL: update vertical threat bar + indicators (color-only) */
function updateThreatVisuals(level = 'LOW', result = {}) {
  // Normalize level
  const lvl = (level || 'LOW').toUpperCase();
  // set bar class
  threatBar.className = 'bar-fill ' + (lvl === 'HIGH' ? 'high' : (lvl === 'MEDIUM' ? 'medium' : 'low'));
  // label text (keeps minimal)
  threatText.textContent = lvl;

  // helper to set dot color based on numeric value
  function setDot(dotEl, score) {
    if (!dotEl) return;
    dotEl.classList.remove('green','yellow','red','neutral');
    // if no numeric score available, use neutral
    if (score === undefined || score === null || isNaN(Number(score))) { dotEl.classList.add('neutral'); return; }
    const s = Number(score);
    if (s >= 70) dotEl.classList.add('red');
    else if (s >= 40) dotEl.classList.add('yellow');
    else dotEl.classList.add('green');
  }

  // choose scores: use field values if present, else infer
  setDot(indSpoof, result.spoofScore);
  setDot(indPhish, result.phishingScore || result.phishScore);
  setDot(indSocial, result.socialScore);
  // domain: invert domain reputation -> risk
  const domainRisk = result.domainRep !== undefined ? (100 - Number(result.domainRep || 0)) : null;
  setDot(indDomain, domainRisk);
  // URL risk: if urlRisks array present, use max or avg
  let urlScore = null;
  if (Array.isArray(result.urlRisks) && result.urlRisks.length) {
    urlScore = Math.max(...result.urlRisks.map(u=>u.score||0));
  } else if (result.urlRisk !== undefined) {
    urlScore = Number(result.urlRisk || 0);
  }
  setDot(indURL, urlScore);
}

/* ANALYZE */
async function analyze() {
  const headerText = headerInput.value.trim();
  if (!headerText) { alert('Please paste the full raw email header first.'); return; }
  statusEl.textContent = 'Analyzing…';
  analyzeBtn.disabled = true;

  try {
    const res = await fetch(`${API_BASE}/api/analyze`, {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ headerText, bodyText: '' })
    });
    if (!res.ok) throw new Error('Server error: ' + res.status);
    const data = await res.json();

    // defensive defaults
    data.hops = data.hops || [];
    data.indicators = data.indicators || [];
    data.attachments = data.attachments || [];
    data.urlRisks = data.urlRisks || data.urls || [];

    window.__lastAnalysisData = data;

    // render UI
    renderMetadata(data);
    renderTimeline(data);
    renderIndicatorsPanel(data);
    renderHops(data);

    // update threat visuals (no numeric scores shown, only colored dots + bar)
    updateThreatVisuals(data.threatLevel, data);

    statusEl.textContent = 'Done';
  } catch (err) {
    console.error('analysis error', err);
    statusEl.textContent = 'Error';
    alert('Analysis failed: ' + (err.message || err));
  } finally {
    analyzeBtn.disabled = false;
  }
}

/* CLEAR */
clearBtn.onclick = () => {
  headerInput.value = '';
  statusEl.textContent = 'Ready';
  timelineList.textContent = 'No timeline available';
  hopsList.textContent = 'No hops yet';
  indicatorsList.textContent = '—';
  // set neutral visuals
  threatBar.className = 'bar-fill low';
  threatText.textContent = 'LOW';
  indSpoof.className = 'ind-dot neutral';
  indPhish.className = 'ind-dot neutral';
  indSocial.className = 'ind-dot neutral';
  indDomain.className = 'ind-dot neutral';
  indURL.className = 'ind-dot neutral';
  // clear metadata
  setText(metaFrom,''); setText(metaFromDomain,''); setText(metaTo,''); setText(metaReply,'');
  setText(metaReturn,''); setText(metaSubject,''); setText(metaMessageId,''); setText(metaDate,''); setText(metaAttachments,'');
};

/* THEME wiring */
themeToggle.onclick = toggleTheme;

/* INIT */
window.addEventListener('load', () => {
  loadTheme();
  setTimeout(()=>{ try { intro.style.opacity = 0; setTimeout(()=>{ intro.style.display='none'; app.classList.remove('hidden'); }, 350); } catch(e){} }, 600);
  analyzeBtn.addEventListener('click', analyze);
});
