/**
 * script.js — PassGuard Client-Side Logic
 * =========================================
 * Handles:
 *  • Live password analysis (debounced API calls)
 *  • UI updates (meter, score, checks, charts)
 *  • Password generator controls
 *  • History table management
 *  • Reuse detection UI
 *  • Breach checking
 *  • PDF export
 *  • Dark / Light theme toggle
 *  • Toast notifications
 *  • Copy to clipboard
 *
 * No external JS libraries — pure vanilla JavaScript.
 * This keeps the project dependency-free on the frontend.
 */

'use strict';

/* ──────────────────────────────────────────────
   1. DOM References
   ────────────────────────────────────────────── */
const passwordInput     = document.getElementById('password-input');
const toggleVisBtn      = document.getElementById('toggle-visibility');
const meterBar          = document.getElementById('meter-bar');
const scoreNumber       = document.getElementById('score-number');
const strengthLabel     = document.getElementById('strength-label');
const entropyBadge      = document.getElementById('entropy-badge');
const crackOnline       = document.getElementById('crack-online');
const crackGpu          = document.getElementById('crack-gpu');
const checksList        = document.getElementById('checks-list');
const weaknessList      = document.getElementById('weakness-list');
const suggestionList    = document.getElementById('suggestion-list');
const breachBanner      = document.getElementById('breach-banner');
const entropyCanvas     = document.getElementById('entropy-canvas');
const entropyValueBig   = document.getElementById('entropy-value-big');
const charTotal         = document.getElementById('char-total');
const toast             = document.getElementById('toast');
const saveModal         = document.getElementById('save-modal');
const saveLabelInput    = document.getElementById('save-label');
const themeToggle       = document.getElementById('theme-toggle');
const generatedList     = document.getElementById('generated-list');
const historyTbody      = document.getElementById('history-tbody');
const reuseInput        = document.getElementById('reuse-input');
const reuseResult       = document.getElementById('reuse-result');

// Store last analysis result so other features (PDF, store) can use it
let lastResult = null;
let debounceTimer = null;

/* ──────────────────────────────────────────────
   2. Panel Navigation
   ────────────────────────────────────────────── */
const navBtns  = document.querySelectorAll('.nav-tab');
const panels   = document.querySelectorAll('.panel');

navBtns.forEach(btn => {
  btn.addEventListener('click', () => {
    const target = btn.id.replace('btn-', 'panel-');

    navBtns.forEach(b => b.classList.remove('active'));
    panels.forEach(p => p.classList.remove('active'));

    btn.classList.add('active');
    document.getElementById(target).classList.add('active');

    // Load history when that tab is opened
    if (target === 'panel-history') loadHistory();
  });
});

/* ──────────────────────────────────────────────
   3. Dark / Light Theme Toggle
   ────────────────────────────────────────────── */
const savedTheme = localStorage.getItem('passguard-theme') || 'dark';
document.body.className = savedTheme;
themeToggle.textContent = savedTheme === 'dark' ? '🌙' : '☀️';

themeToggle.addEventListener('click', () => {
  const isDark = document.body.classList.contains('dark');
  document.body.className   = isDark ? 'light' : 'dark';
  themeToggle.textContent   = isDark ? '☀️' : '🌙';
  localStorage.setItem('passguard-theme', isDark ? 'light' : 'dark');

  // Redraw canvas with new theme colors
  if (lastResult) drawEntropyGauge(lastResult.entropy);
});

/* ──────────────────────────────────────────────
   4. Password Visibility Toggle
   ────────────────────────────────────────────── */
toggleVisBtn.addEventListener('click', () => {
  const isHidden = passwordInput.type === 'password';
  passwordInput.type      = isHidden ? 'text' : 'password';
  toggleVisBtn.textContent = isHidden ? '🙈' : '👁';
});

/* ──────────────────────────────────────────────
   5. Live Password Analysis (debounced)
   ────────────────────────────────────────────── */
/**
 * Why debounce?
 * Without debouncing, every single keypress fires an API call.
 * A fast typist generates 10+ calls per second — wasted network
 * traffic and server load.  We wait 350ms after the last keypress
 * before sending the request.
 */
passwordInput.addEventListener('input', () => {
  clearTimeout(debounceTimer);
  const pw = passwordInput.value;

  // Reset breach banner when the password changes
  breachBanner.className = 'breach-banner hidden';

  if (!pw) {
    resetUI();
    return;
  }

  debounceTimer = setTimeout(() => analyzePassword(pw), 350);
});

async function analyzePassword(password) {
  try {
    const res    = await postJSON('/api/analyze', { password });
    lastResult   = res;
    updateUI(res);
  } catch (err) {
    console.error('Analysis error:', err);
  }
}

/* ──────────────────────────────────────────────
   6. Update UI from Analysis Result
   ────────────────────────────────────────────── */
function updateUI(result) {
  const { score, strength, color, entropy, crack_times, checks, weaknesses, suggestions, char_stats } = result;

  // ── Meter ──
  meterBar.style.width      = `${score}%`;
  meterBar.style.background = color;

  // ── Score & Strength ──
  animateNumber(scoreNumber, parseInt(scoreNumber.textContent), score);
  strengthLabel.textContent = strength;
  strengthLabel.style.color = color;

  // ── Entropy Badge ──
  entropyBadge.textContent = `${entropy} bits`;

  // ── Crack Times ──
  crackOnline.textContent = crack_times.online_throttled;
  crackGpu.textContent    = crack_times.offline_fast_gpu;

  // ── Checks ──
  const checkItems = checksList.querySelectorAll('.check-item');
  checkItems.forEach(item => {
    const key  = item.dataset.key;
    const pass = checks[key];
    item.classList.remove('pass', 'fail', 'pending');
    item.classList.add(pass ? 'pass' : 'fail');
    item.querySelector('.check-icon').textContent = '';  // CSS ::before handles icon
  });

  // ── Char Stats ──
  const total = char_stats.length || 1;   // avoid division by zero
  setStatBar('upper',   char_stats.upper,   total);
  setStatBar('lower',   char_stats.lower,   total);
  setStatBar('digits',  char_stats.digits,  total);
  setStatBar('special', char_stats.special, total);
  charTotal.textContent = char_stats.length;

  // ── Feedback Lists ──
  renderList(weaknessList,   weaknesses);
  renderList(suggestionList, suggestions);

  // ── Entropy Gauge ──
  drawEntropyGauge(entropy);
}

/* ──────────────────────────────────────────────
   7. Canvas Entropy Gauge (half-circle arc)
   ────────────────────────────────────────────── */
/**
 * Draws a semicircular gauge from 0 to 100+ bits.
 * This is the page's "signature element" — a distinctive visual
 * that a plain progress bar can't replicate.
 *
 * Canvas API notes:
 *  arc(cx, cy, r, startAngle, endAngle, counterclockwise)
 *  Angles: 0 = 3 o'clock, Math.PI = 9 o'clock, Math.PI*2 = full circle
 *  We start at Math.PI (left) and end at 0 (right) for a top-half arc.
 */
function drawEntropyGauge(entropy) {
  const canvas  = entropyCanvas;
  const ctx     = canvas.getContext('2d');
  const W       = canvas.width;
  const H       = canvas.height;
  const cx      = W / 2;
  const cy      = H - 10;   // centre of arc near bottom of canvas
  const radius  = 80;
  const isDark  = document.body.classList.contains('dark');

  ctx.clearRect(0, 0, W, H);

  // Track arc (background)
  ctx.beginPath();
  ctx.arc(cx, cy, radius, Math.PI, 0, false);
  ctx.lineWidth   = 14;
  ctx.strokeStyle = isDark ? '#1e2035' : '#e0e4f0';
  ctx.lineCap     = 'round';
  ctx.stroke();

  // Filled arc — clamped at 100 bits max for display purposes
  const fraction   = Math.min(entropy / 100, 1);
  const endAngle   = Math.PI + fraction * Math.PI;  // progress along the semicircle
  const arcColor   = entropyColor(entropy);

  ctx.beginPath();
  ctx.arc(cx, cy, radius, Math.PI, endAngle, false);
  ctx.lineWidth   = 14;
  ctx.strokeStyle = arcColor;
  ctx.lineCap     = 'round';
  ctx.stroke();

  // Update overlay text
  entropyValueBig.textContent = Math.round(entropy);
  entropyValueBig.style.color = arcColor;
}

function entropyColor(entropy) {
  if (entropy >= 80) return '#00e676';
  if (entropy >= 60) return '#69f0ae';
  if (entropy >= 40) return '#ffd740';
  if (entropy >= 25) return '#ff6d00';
  return '#f44336';
}

/* ──────────────────────────────────────────────
   8. Helper: animated number counter
   ────────────────────────────────────────────── */
function animateNumber(el, from, to) {
  const diff     = to - from;
  const duration = 350;
  const start    = performance.now();

  function step(now) {
    const progress = Math.min((now - start) / duration, 1);
    el.textContent = Math.round(from + diff * progress);
    if (progress < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

/* ──────────────────────────────────────────────
   9. Helper: stat bars
   ────────────────────────────────────────────── */
function setStatBar(type, count, total) {
  const fill = document.getElementById(`stat-${type}`);
  const num  = document.getElementById(`stat-${type}-n`);
  const pct  = total > 0 ? (count / total) * 100 : 0;
  fill.style.width = `${pct}%`;
  num.textContent  = count;
}

/* ──────────────────────────────────────────────
   10. Helper: render feedback list
   ────────────────────────────────────────────── */
function renderList(el, items) {
  el.innerHTML = '';
  if (!items || items.length === 0) {
    el.innerHTML = '<li class="placeholder">None</li>';
    return;
  }
  items.forEach(text => {
    const li = document.createElement('li');
    li.textContent = text;
    el.appendChild(li);
  });
}

/* ──────────────────────────────────────────────
   11. Reset UI (empty password)
   ────────────────────────────────────────────── */
function resetUI() {
  meterBar.style.width    = '0%';
  scoreNumber.textContent = '0';
  strengthLabel.textContent = '—';
  entropyBadge.textContent  = '0 bits';
  crackOnline.textContent   = '—';
  crackGpu.textContent      = '—';
  charTotal.textContent     = '0';
  entropyValueBig.textContent = '0';

  weaknessList.innerHTML   = '<li class="placeholder">Enter a password to see analysis</li>';
  suggestionList.innerHTML = '<li class="placeholder">Suggestions will appear here</li>';

  document.querySelectorAll('.check-item').forEach(item => {
    item.classList.remove('pass', 'fail');
    item.classList.add('pending');
  });

  ['upper','lower','digits','special'].forEach(t => {
    setStatBar(t, 0, 1);
  });

  drawEntropyGauge(0);
  lastResult = null;
}

/* ──────────────────────────────────────────────
   12. Breach Check
   ────────────────────────────────────────────── */
document.getElementById('btn-check-breach').addEventListener('click', async () => {
  const pw = passwordInput.value;
  if (!pw) { showToast('Enter a password first'); return; }

  breachBanner.className = 'breach-banner hidden';
  showToast('🔍 Checking HaveIBeenPwned…');

  try {
    const res = await postJSON('/api/check_breach', { password: pw });

    if (res.error) {
      breachBanner.className   = 'breach-banner';
      breachBanner.textContent = `⚠️ ${res.error}`;
    } else if (res.breached) {
      breachBanner.className   = 'breach-banner breached';
      breachBanner.textContent = `🚨 This password has been found in ${res.count.toLocaleString()} data breaches! Do NOT use it.`;
    } else {
      breachBanner.className   = 'breach-banner not-breached';
      breachBanner.textContent = '✅ This password was not found in known data breaches.';
    }
  } catch {
    breachBanner.className   = 'breach-banner';
    breachBanner.textContent = '⚠️ Could not reach the breach database. Check your connection.';
  }
});

/* ──────────────────────────────────────────────
   13. Save Password to History (modal)
   ────────────────────────────────────────────── */
document.getElementById('btn-store').addEventListener('click', () => {
  const pw = passwordInput.value;
  if (!pw) { showToast('Enter a password first'); return; }
  saveModal.classList.remove('hidden');
  saveLabelInput.value = '';
  saveLabelInput.focus();
});

document.getElementById('modal-cancel').addEventListener('click', () => {
  saveModal.classList.add('hidden');
});

document.getElementById('modal-confirm').addEventListener('click', async () => {
  const pw    = passwordInput.value;
  const label = saveLabelInput.value.trim();
  saveModal.classList.add('hidden');

  try {
    const res = await postJSON('/api/store', { password: pw, label });
    showToast(`✅ Saved (score: ${res.score}/100)`);
  } catch {
    showToast('❌ Failed to save password record');
  }
});

/* ──────────────────────────────────────────────
   14. PDF Export
   ────────────────────────────────────────────── */
document.getElementById('btn-export-pdf').addEventListener('click', async () => {
  if (!lastResult) { showToast('Analyze a password first'); return; }

  showToast('📄 Generating PDF…');

  try {
    const response = await fetch('/api/export_pdf', {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify(lastResult),
    });

    if (!response.ok) throw new Error('PDF generation failed');

    // Stream the blob as a download
    const blob = await response.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = 'password_security_report.pdf';
    a.click();
    URL.revokeObjectURL(url);
    showToast('✅ PDF downloaded!');
  } catch {
    showToast('❌ PDF export failed');
  }
});

/* ──────────────────────────────────────────────
   15. Password Generator
   ────────────────────────────────────────────── */
const genLength    = document.getElementById('gen-length');
const lenDisplay   = document.getElementById('len-display');

genLength.addEventListener('input', () => {
  lenDisplay.textContent = genLength.value;
});

document.getElementById('btn-generate').addEventListener('click', async () => {
  const payload = {
    length      : parseInt(genLength.value),
    use_upper   : document.getElementById('gen-upper').checked,
    use_lower   : document.getElementById('gen-lower').checked,
    use_digits  : document.getElementById('gen-digits').checked,
    use_symbols : document.getElementById('gen-symbols').checked,
    passphrase  : document.getElementById('gen-passphrase').checked,
  };

  try {
    const res = await postJSON('/api/generate', payload);
    renderGeneratedPasswords(res.passwords);
  } catch {
    showToast('❌ Generator error');
  }
});

function renderGeneratedPasswords(passwords) {
  generatedList.innerHTML = '';
  passwords.forEach(pw => {
    const item = document.createElement('div');
    item.className = 'gen-pw-item';
    item.innerHTML = `
      <span class="gen-pw-text">${escapeHtml(pw)}</span>
      <button class="btn btn-outline copy-btn" data-pw="${escapeHtml(pw)}">📋 Copy</button>
      <button class="btn btn-secondary copy-btn" data-use="${escapeHtml(pw)}" title="Analyze this password">🔍 Test</button>
    `;
    generatedList.appendChild(item);
  });

  // Copy buttons
  generatedList.querySelectorAll('[data-pw]').forEach(btn => {
    btn.addEventListener('click', () => {
      copyToClipboard(btn.dataset.pw);
      btn.textContent = '✅ Copied!';
      setTimeout(() => btn.textContent = '📋 Copy', 1800);
    });
  });

  // Test (analyze) buttons
  generatedList.querySelectorAll('[data-use]').forEach(btn => {
    btn.addEventListener('click', () => {
      passwordInput.value = btn.dataset.use;
      // Switch to analyzer tab
      document.getElementById('btn-analyzer').click();
      analyzePassword(btn.dataset.use);
    });
  });
}

/* ──────────────────────────────────────────────
   16. History Panel
   ────────────────────────────────────────────── */
document.getElementById('btn-refresh-history').addEventListener('click', loadHistory);

async function loadHistory() {
  historyTbody.innerHTML = '<tr><td colspan="6" class="table-empty">Loading…</td></tr>';
  try {
    const res = await fetch('/api/history').then(r => r.json());
    renderHistory(res.history);
  } catch {
    historyTbody.innerHTML = '<tr><td colspan="6" class="table-empty">Failed to load history</td></tr>';
  }
}

function renderHistory(history) {
  if (!history || history.length === 0) {
    historyTbody.innerHTML = '<tr><td colspan="6" class="table-empty">No passwords saved yet. Use the Analyzer tab to save one.</td></tr>';
    return;
  }

  historyTbody.innerHTML = '';
  history.forEach((entry, index) => {
    const chip = strengthChip(entry.strength);
    const tr   = document.createElement('tr');
    tr.innerHTML = `
      <td>${index + 1}</td>
      <td>${escapeHtml(entry.label || '—')}</td>
      <td>${chip}</td>
      <td>${entry.score ?? '—'}/100</td>
      <td>${entry.created_at ? entry.created_at.replace('T', ' ') : '—'}</td>
      <td><button class="btn btn-danger btn-delete" data-id="${entry.id}">🗑 Delete</button></td>
    `;
    historyTbody.appendChild(tr);
  });

  // Delete buttons
  historyTbody.querySelectorAll('.btn-delete').forEach(btn => {
    btn.addEventListener('click', async () => {
      if (!confirm('Delete this entry?')) return;
      await fetch(`/api/delete/${btn.dataset.id}`, { method: 'DELETE' });
      showToast('Entry deleted');
      loadHistory();
    });
  });
}

function strengthChip(strength) {
  const map = {
    'Very Strong': 'chip-very-strong',
    'Strong'     : 'chip-strong',
    'Medium'     : 'chip-medium',
    'Weak'       : 'chip-weak',
    'Very Weak'  : 'chip-very-weak',
  };
  const cls = map[strength] || '';
  return `<span class="strength-chip ${cls}">${escapeHtml(strength || '—')}</span>`;
}

/* ──────────────────────────────────────────────
   17. Reuse Check
   ────────────────────────────────────────────── */
document.getElementById('btn-check-reuse').addEventListener('click', async () => {
  const pw = reuseInput.value;
  if (!pw) { showToast('Enter a password to check'); return; }

  try {
    const res = await postJSON('/api/check_reuse', { password: pw });
    reuseResult.classList.remove('hidden', 'reused', 'ok');

    if (res.reused) {
      reuseResult.classList.add('reused');
      reuseResult.textContent = `⚠️ This password matches ${res.count} record(s) in your history. Do not reuse passwords!`;
    } else {
      reuseResult.classList.add('ok');
      reuseResult.textContent = '✅ This password has not been used before (no match found in history).';
    }
  } catch {
    showToast('❌ Reuse check failed');
  }
});

/* ──────────────────────────────────────────────
   18. Toast Notification
   ────────────────────────────────────────────── */
let toastTimer = null;
function showToast(message, duration = 2800) {
  toast.textContent = message;
  toast.classList.remove('hidden');
  // Force reflow so the transition plays even when called rapidly
  void toast.offsetWidth;
  toast.classList.add('show');

  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.classList.remove('show');
    setTimeout(() => toast.classList.add('hidden'), 350);
  }, duration);
}

/* ──────────────────────────────────────────────
   19. Utility: Copy to Clipboard
   ────────────────────────────────────────────── */
function copyToClipboard(text) {
  /**
   * navigator.clipboard.writeText() is the modern async API.
   * We fall back to document.execCommand for older browsers /
   * insecure contexts (non-HTTPS).
   */
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text)
      .then(() => showToast('✅ Copied to clipboard!'))
      .catch(() => showToast('❌ Copy failed'));
  } else {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity  = '0';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast('✅ Copied!');
  }
}

/* ──────────────────────────────────────────────
   20. Utility: postJSON helper
   ────────────────────────────────────────────── */
async function postJSON(url, body) {
  const response = await fetch(url, {
    method : 'POST',
    headers: { 'Content-Type': 'application/json' },
    body   : JSON.stringify(body),
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({ error: 'Request failed' }));
    throw new Error(err.error || 'Request failed');
  }
  return response.json();
}

/* ──────────────────────────────────────────────
   21. Utility: escape HTML to prevent XSS
   ────────────────────────────────────────────── */
/**
 * Why is this needed?
 * If a generated password contains characters like < > " '
 * and we inject it into innerHTML without escaping, the browser
 * could interpret it as HTML tags — a Cross-Site Scripting (XSS)
 * vulnerability.  Always escape user/server data before inserting
 * it into the DOM via innerHTML.
 */
function escapeHtml(text) {
  if (!text) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/* ──────────────────────────────────────────────
   22. Keyboard Accessibility
   ────────────────────────────────────────────── */
// Close modal on Escape key
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !saveModal.classList.contains('hidden')) {
    saveModal.classList.add('hidden');
  }
});

// Close modal on overlay click
saveModal.addEventListener('click', e => {
  if (e.target === saveModal) saveModal.classList.add('hidden');
});

/* ──────────────────────────────────────────────
   23. Initialisation
   ────────────────────────────────────────────── */
// Draw empty gauge on load
drawEntropyGauge(0);
