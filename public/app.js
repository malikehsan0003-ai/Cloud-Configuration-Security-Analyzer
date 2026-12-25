(() => {
  let lastResult = null;
  let activeFilter = 'ALL';
  let samples = [];
  let recommendedGitignore = '';

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str = '') {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
  }

  function setStatus(msg, isError = false) {
    const el = $('status-bar');
    if (!msg) {
      el.classList.add('hidden');
      return;
    }
    el.textContent = msg;
    el.classList.toggle('error', isError);
    el.classList.remove('hidden');
  }

  function downloadFile(name, content, type = 'text/plain;charset=utf-8') {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  }

  // Tabs
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      document.querySelectorAll('.tab').forEach((t) => {
        const active = t === btn;
        t.classList.toggle('active', active);
        t.setAttribute('aria-selected', String(active));
      });
      document.querySelectorAll('.tab-pane').forEach((p) => {
        p.classList.toggle('active', p.id === `tab-${target}`);
      });
      setStatus('');
    });
  });

  // Load 1-click Demo Presets
  async function loadSamples() {
    try {
      const res = await fetch('/api/scan/samples');
      if (!res.ok) return;
      const data = await res.json();
      samples = data.samples || [];
      recommendedGitignore = data.recommendedGitignore || '';

      const wrap = $('sample-chips');
      wrap.innerHTML = '';
      samples.forEach((s) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'chip';
        btn.textContent = s.label;
        btn.addEventListener('click', () => {
          $('file-name-input').value = s.fileName;
          $('config-textarea').value = s.content;
          runTextScan();
        });
        wrap.appendChild(btn);
      });
    } catch {}
  }

  // File Upload
  $('config-file-input').addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 350_000) {
      setStatus('File too large (max 350 KB).', true);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      $('file-name-input').value = file.name;
      $('config-textarea').value = String(reader.result || '');
      showToast(`Loaded ${file.name}`);
    };
    reader.readAsText(file);
  });

  $('clear-input-btn').addEventListener('click', () => {
    $('config-textarea').value = '';
    setStatus('');
  });

  // Run Scans
  async function runTextScan() {
    const content = $('config-textarea').value;
    const fileName = $('file-name-input').value.trim() || 'pasted-config';
    if (!content.trim()) {
      setStatus('Please paste configuration content or click a demo chip first.', true);
      return;
    }
    setStatus('Scanning for leaked secrets and misconfigurations...');
    $('scan-text-btn').disabled = true;
    try {
      const res = await fetch('/api/scan/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content, fileName }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Scan failed');
      setStatus('');
      renderResults(data);
    } catch (err) {
      setStatus(err.message, true);
    } finally {
      $('scan-text-btn').disabled = false;
    }
  }

  async function runGitHubScan(urlOverride) {
    const repoUrl = (urlOverride ?? $('github-url-input').value).trim();
    if (!repoUrl) {
      setStatus('Please enter a public GitHub repository URL.', true);
      return;
    }
    $('github-url-input').value = repoUrl;
    setStatus(`Scanning public files in ${repoUrl}...`);
    $('scan-github-btn').disabled = true;
    try {
      const res = await fetch('/api/scan/github', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repoUrl }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'GitHub scan failed');
      setStatus('');
      renderResults(data);
    } catch (err) {
      setStatus(err.message, true);
    } finally {
      $('scan-github-btn').disabled = false;
    }
  }

  $('scan-text-btn').addEventListener('click', runTextScan);
  $('github-form').addEventListener('submit', (e) => {
    e.preventDefault();
    runGitHubScan();
  });
  document.querySelectorAll('.gh-demo').forEach((btn) => {
    btn.addEventListener('click', () => runGitHubScan(btn.dataset.repo));
  });

  // Render Dashboard
  function renderResults(data) {
    lastResult = data;
    if (data.recommendedGitignore) recommendedGitignore = data.recommendedGitignore;
    activeFilter = 'ALL';
    syncFilterButtons();

    $('results-section').classList.remove('hidden');

    const score = data.score ?? 100;
    const circumference = 314.16;
    const ring = $('score-ring');
    const color = score >= 85 ? '#10b981' : score >= 65 ? '#eab308' : score >= 45 ? '#f97316' : '#ef4444';
    ring.style.stroke = color;
    ring.style.strokeDashoffset = String(circumference * (1 - score / 100));

    $('score-value').textContent = String(score);
    const gradeEl = $('score-grade');
    gradeEl.textContent = `Grade ${data.grade || 'A'}`;
    gradeEl.style.color = color;

    $('scan-target-label').textContent = data.target || 'Scan target';
    const filesEl = $('scanned-files-list');
    filesEl.innerHTML = (data.scannedFiles || [])
      .map((f) => `<span class="file-pill">${escapeHtml(f)}</span>`)
      .join('');

    const sev = data.summary?.bySeverity || {};
    $('count-critical').textContent = String(sev.CRITICAL || 0);
    $('count-high').textContent = String(sev.HIGH || 0);
    $('count-medium').textContent = String(sev.MEDIUM || 0);
    $('count-low').textContent = String(sev.LOW || 0);
    $('total-findings-badge').textContent = `${data.summary?.total || 0} findings`;

    renderFindingsList();
    $('results-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function syncFilterButtons() {
    document.querySelectorAll('.filter-chip').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.filter === activeFilter);
    });
  }

  function renderFindingsList() {
    const listEl = $('findings-list');
    const all = lastResult?.findings || [];
    const filtered = activeFilter === 'ALL' ? all : all.filter((f) => f.severity === activeFilter);

    if (!filtered.length) {
      listEl.innerHTML = all.length
        ? `<div class="clean-state">No ${escapeHtml(activeFilter)} findings in this scan.</div>`
        : '<div class="clean-state">✅ Zero security issues or leaked secrets detected! Looks clean.</div>';
      return;
    }

    listEl.innerHTML = filtered
      .map((f) => {
        const loc = f.file ? `${f.file}${f.line ? `:L${f.line}` : ''}` : f.resourceId || '';
        const evidence = f.evidence
          ? `<div class="evidence-box">Detected: ${escapeHtml(f.evidence)}</div>`
          : '';
        return `
        <article class="finding-card sev-${escapeHtml(f.severity)}">
          <div class="finding-top">
            <span class="sev-badge ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            <span class="finding-title">${escapeHtml(f.title)}</span>
            <span class="finding-loc">${escapeHtml(loc)}</span>
          </div>
          <p class="finding-desc">${escapeHtml(f.explanation || '')}</p>
          ${evidence}
          <p class="finding-desc"><strong>Impact:</strong> ${escapeHtml(f.impact || '—')}</p>
          <div class="fix-box"><strong>Fix:</strong> ${escapeHtml(f.remediation || 'Review and tighten this configuration.')}</div>
        </article>`;
      })
      .join('');
  }

  document.querySelectorAll('.filter-chip, .sev-stat').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeFilter = btn.dataset.filter || 'ALL';
      syncFilterButtons();
      renderFindingsList();
    });
  });

  // Exports
  $('copy-gitignore-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(recommendedGitignore || '.env\n.env.*\n!.env.example\n*.pem\n*.key\n');
      showToast('Safe .gitignore copied to clipboard!');
    } catch {
      downloadFile('.gitignore', recommendedGitignore || '.env\n');
    }
  });

  $('export-md-btn').addEventListener('click', () => {
    if (!lastResult) return;
    const lines = [
      `# CloudGuard Security Audit Report`,
      `- **Target:** ${lastResult.target}`,
      `- **Score:** ${lastResult.score}/100 (Grade ${lastResult.grade})`,
      `- **Findings:** ${lastResult.summary?.total || 0}`,
      `- **Date:** ${lastResult.timestamp}`,
      '',
      '## Findings',
      ...(lastResult.findings || []).map(
        (f) =>
          `### [${f.severity}] ${f.title}\n- **Location:** ${f.file || f.resourceId}\n- **Evidence:** \`${f.evidence || 'N/A'}\`\n- **Impact:** ${f.impact}\n- **Fix:** ${f.remediation}\n`
      ),
    ];
    downloadFile('cloudguard-security-report.md', lines.join('\n'), 'text/markdown;charset=utf-8');
  });

  $('export-json-btn').addEventListener('click', () => {
    if (!lastResult) return;
    downloadFile('cloudguard-security-report.json', JSON.stringify(lastResult, null, 2), 'application/json');
  });

  $('print-pdf-btn').addEventListener('click', () => window.print());

  loadSamples();
})();
