'use strict';

/**
 * Scan a binary: choose or drop one compiled binary, upload it, follow its analysis, cancel it, and
 * read the result: what the file is, the hardening checks, the findings, the components found in it
 * and what the analysis could not cover. The Workbench saves the report of a finished scan and posts
 * its findings by itself: the page says where they went, opens the saved report in the Findings
 * reader, and offers Retry when a step failed. A finished scan can also be downloaded as PDF, SARIF
 * or JSON, each generated at that moment, and chosen findings can be sent to a connected defect
 * tracker, one request per finding, after a confirm step. With no tracker the page recommends
 * connecting one.
 * The file goes to the Workbench as the body of one request, as it is: the page never reads it. The
 * Workbench keeps the binary in memory only while it is analysed and never stores it; this page
 * keeps the file no longer than the upload takes.
 * Independent of app.js state: it needs no workspace and no model.
 * CSP-safe: DOM nodes and textContent only. Every name and string of a result comes from the
 * uploaded binary, so it is rendered as text, and a ticket link opens only an https URL the kernel
 * accepts.
 */
(() => {
  const { el, button, toast, checkedHttpsUrl } = window.ThreatlintKernel;
  const $ = id => document.getElementById(id);
  // The upload route takes one binary of up to 100 MB (lib/binary-scan.cjs MAX_BINARY), and this is
  // its sentence for a larger one (lib/routes/binary-scan.cjs).
  const MAX_BYTES = 100 * 1024 * 1024;
  const TOO_LARGE = 'The binary exceeds the 100 MB limit';
  const POLL_MS = 750;
  // A poll that got no answer, or one that may be answered next time, is asked again this often
  // before the page stops following the scan.
  const POLL_RETRIES = 5;
  /** No answer, a rate limit or a server error: the scan may well still run, so the poll is repeated. */
  const mayPass = error => !error.status || error.status === 429 || error.status >= 500;
  const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'];
  const SEVERITY_LABELS = {
    CRITICAL: 'Critical',
    HIGH: 'High',
    MEDIUM: 'Medium',
    LOW: 'Low',
    INFO: 'Info',
    UNKNOWN: 'Unknown',
  };
  // What is ticked for the tracker when a result is shown.
  const PRESELECTED = ['CRITICAL', 'HIGH', 'MEDIUM'];
  const HARDENING_STATES = {
    pass: 'Pass',
    fail: 'Fail',
    not_applicable: 'Not applicable',
    unknown: 'Unknown',
  };
  const EXPORTS = ['pdf', 'sarif', 'json'];
  // A refused token or role, or a rate limit, fails every remaining finding the same way.
  const STOPS = [401, 403, 429];
  // Scan ids are server UUIDs and finding ids 24 hex characters; nothing else is put in a request.
  const SCAN_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
  const FINDING_ID = /^[0-9a-f]{24}$/;
  // What the Workbench says of the report it saved and the findings it posted, on a scan record.
  const FILING = ['saved', 'posted', 'saveError', 'postError'];
  // The scan-import page's sentence for a saved report whose findings were posted.
  const FILED = 'Posted to Findings; the report is in the Report library.';
  const RECOMMENDATION =
    'Connect your defect tracker. We strongly recommend it: findings from every scan then land in one place, with owners, status and history, and reporting takes one click instead of a file hand-off.';
  const state = {
    file: null,
    // An upload is on its way, or a scan is followed until it ends.
    uploading: false,
    active: null,
    cancelling: false,
    misses: 0,
    // The scan on the page, its result envelope and the rows of its findings.
    scan: null,
    result: null,
    rows: [],
    // The trackers that can take a ticket: null until the first answer.
    trackers: null,
    providers: [],
    sending: false,
    // Saving and posting are being tried again, and why the last try was refused.
    retrying: false,
    retryRefusal: '',
  };

  const text = value => (value == null ? '' : String(value));
  const count = value => (Number.isFinite(Number(value)) && Number(value) > 0 ? Number(value) : 0);
  const plural = (number, word) => `${number} ${word}${number === 1 ? '' : 's'}`;
  const can = permission => window.ThreatlintProfile?.permissions?.[permission] !== false;
  const running = scan => scan?.status === 'running';
  /** The result envelope of a scan record, wherever the server put it, or null. */
  function resultOf(scan) {
    const result = scan?.result && typeof scan.result === 'object' ? scan.result : scan;
    return result?.kind === 'binary-scan' ? result : null;
  }
  function megabytes(bytes) {
    return bytes < 1024 * 1024
      ? `${Math.max(1, Math.round(bytes / 1024))} KB`
      : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  }
  function formatTime(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
  }

  /**
   * Same-origin request through the profile fetch, answered in JSON. A body is sent as JSON and a
   * file as it is, as the bytes of the request; either makes it a POST unless the method is named.
   * A refusal throws an Error carrying the server's message and the HTTP status.
   */
  async function request(url, options = {}) {
    if (window.ThreatlintProfile) await window.ThreatlintProfile.ready;
    const { body, file, ...rest } = options;
    const sent = file
      ? { headers: { 'Content-Type': 'application/octet-stream' }, body: file }
      : body === undefined
        ? null
        : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
    const response = await (window.ThreatlintProfile?.fetch || fetch)(url, {
      cache: 'no-store',
      ...rest,
      ...(sent ? { method: rest.method || 'POST', ...sent } : {}),
    });
    const payload = await response.json().catch(() => ({}));
    if (response.ok) return payload;
    const error = new Error(
      text(payload?.error) ||
        (response.status === 413
          ? TOO_LARGE
          : `The request could not be completed (${response.status}).`),
    );
    error.status = response.status;
    throw error;
  }
  const scanPath = id => `/api/binary-scans/${encodeURIComponent(id)}`;

  // ── File ─────────────────────────────────────────────────────────────────
  function status(message, error = false) {
    $('binary-status').textContent = message;
    $('binary-status').classList.toggle('error', error);
  }
  function setError(message) {
    $('binary-error').textContent = message || '';
  }
  function controls() {
    const busy = state.uploading || Boolean(state.active);
    $('binary-scan-start').disabled = !state.file || busy;
    $('binary-scan-start').textContent = busy ? 'Working…' : 'Start analysis';
    $('binary-choose').disabled = busy;
    $('binary-scan-cancel').hidden = !state.active;
    $('binary-scan-cancel').disabled = !state.active || state.cancelling;
  }
  function clearFile() {
    state.file = null;
    $('binary-file').value = '';
    $('binary-file-name').textContent = 'No file selected';
    $('binary-file-name').title = '';
    $('binary-file-clear').hidden = true;
    $('binary-drop').classList.remove('has-file');
    controls();
  }
  function refuseFile(message) {
    clearFile();
    setError(message);
  }
  /** Takes one file, or refuses it here, before anything is uploaded. */
  function setFile(file) {
    if (!file) return;
    if (!file.size) {
      refuseFile(`${file.name} is empty. Choose the binary again.`);
      return;
    }
    if (file.size > MAX_BYTES) {
      refuseFile(TOO_LARGE);
      return;
    }
    setError('');
    state.file = file;
    $('binary-file-name').textContent = `${file.name} · ${megabytes(file.size)}`;
    $('binary-file-name').title = file.name;
    $('binary-file-clear').hidden = false;
    $('binary-drop').classList.add('has-file');
    controls();
  }

  // ── Start, follow, cancel ────────────────────────────────────────────────
  async function start(event) {
    event.preventDefault();
    const file = state.file;
    if (!file || state.uploading || state.active || !can('review')) return;
    state.uploading = true;
    setError('');
    controls();
    status('Uploading the binary…');
    try {
      // The name and the organization the page shows go in the address: the body is the file.
      const named = new URLSearchParams({
        filename: file.name,
        ...window.ThreatlintProfile?.startsFor?.(),
      });
      const started = await request(`/api/binary-scans?${named}`, { file });
      // The page keeps the file no longer than the upload.
      clearFile();
      if (!SCAN_ID.test(text(started.id))) throw new Error('The scan could not be started.');
      follow(started.id);
    } catch (error) {
      status(error.message, true);
    } finally {
      state.uploading = false;
      controls();
    }
  }
  function follow(id) {
    state.active = id;
    state.cancelling = false;
    state.misses = 0;
    controls();
    status('Analysing the binary in memory…');
    poller.start(0);
  }
  function stopFollowing() {
    state.active = null;
    state.cancelling = false;
    controls();
  }
  // One chain per followed scan: the next poll leaves POLL_MS after an answer that says it runs.
  // A poll that got no answer, a rate limit or a server error is repeated; any other refusal ends
  // the following and says why.
  const poller = window.ThreatlintPollerPager.createPoller({
    request: () => request(scanPath(state.active)),
    onResult(scan) {
      state.misses = 0;
      if (running(scan)) return POLL_MS;
      stopFollowing();
      show(scan);
      void loadHistory();
      return null;
    },
    onError(error) {
      if (mayPass(error) && ++state.misses <= POLL_RETRIES) return POLL_MS * 3;
      stopFollowing();
      status(`Could not read the scan: ${error.message}`, true);
      return null;
    },
  });
  async function cancel() {
    const id = state.active;
    if (!id || state.cancelling) return;
    state.cancelling = true;
    controls();
    status('Cancellation requested. Waiting for the analysis to stop…');
    try {
      await request(`${scanPath(id)}/cancel`, { body: {} });
    } catch (error) {
      if (state.active !== id) return;
      state.cancelling = false;
      controls();
      status(error.message, true);
    }
  }

  // ── Result ───────────────────────────────────────────────────────────────
  /** What the status line says about a scan; it ends by saying that the binary is gone, once it is. */
  function outcome(scan, result) {
    const destroyed = scan.upload?.destroyed === true ? ' The binary was destroyed.' : '';
    if (scan.status === 'cancelled')
      return `${text(scan.error) || 'The scan was cancelled.'} No clean result is claimed.${destroyed}`;
    if (scan.status === 'failed' || !result)
      return `${text(scan.error) || 'The analysis failed.'} No clean result is claimed.${destroyed}`;
    return `Analysis finished · ${plural(result.findings.length, 'finding')} · ${text(result.coverage?.status) || 'unknown'} coverage.${destroyed}`;
  }

  // ── Saved report and posted findings ─────────────────────────────────────
  const sentence = value => (typeof value === 'string' ? value : '');
  /** The id of the report the Workbench saved for a scan, or ''. */
  const savedReport = scan => sentence(scan?.saved?.reportId).trim() && scan.saved.reportId;
  /**
   * Where the report and the findings of a scan went, as sentences: what was done, and for a step
   * that failed the server's sentence. Nothing for a scan the Workbench filed nothing of.
   * Whether the report is shared, and with which organization, is what the Workbench says of the
   * report it saved (saved.shared, saved.organization), never the organization open in the page.
   */
  function filed(scan) {
    const saved = Boolean(savedReport(scan));
    const posted = Boolean(scan.posted) && typeof scan.posted === 'object';
    const shared = saved && scan.saved.shared === true;
    if (saved && posted && !shared) return [FILED];
    const lines = [
      !saved
        ? sentence(scan.saveError)
        : shared
          ? `Saved to Reports and shared with ${sentence(scan.saved.organization).trim() || 'your organization'}.`
          : 'The report is in the Report library.',
      posted
        ? `${plural(count(scan.posted.findings), 'finding')} posted.`
        : sentence(scan.postError),
    ];
    // One sentence can be the reason of both steps.
    return [...new Set(lines.filter(Boolean))];
  }
  /** The line under the status: where the results went, the saved report, and Retry after a failure. */
  function renderFiling() {
    const scan = state.result ? state.scan : null;
    const failed = Boolean(scan) && Boolean(sentence(scan.saveError) || sentence(scan.postError));
    $('binary-saved-note').textContent = [
      ...(scan ? filed(scan) : []),
      state.retrying ? 'Trying again…' : state.retryRefusal,
    ]
      .filter(Boolean)
      .join(' ');
    $('binary-saved-open').hidden = !scan || !savedReport(scan);
    $('binary-saved-retry').hidden = !failed;
    $('binary-saved-retry').disabled = state.retrying;
  }
  function openSaved() {
    const reportId = savedReport(state.scan);
    if (!reportId) return;
    document.dispatchEvent(new CustomEvent('threatlint:open-report', { detail: { reportId } }));
  }
  /**
   * Asks the Workbench to save the report and post the findings again; it repeats only the step
   * that failed. Its answer is the scan's record without the result, so only what it says of the
   * two steps is taken.
   */
  async function retry() {
    const id = state.scan?.id;
    if (!SCAN_ID.test(text(id)) || state.retrying || !can('review')) return;
    state.retrying = true;
    state.retryRefusal = '';
    renderFiling();
    let record = null;
    let refusal = '';
    try {
      record = await request(`${scanPath(id)}/retry`, {
        body: { ...window.ThreatlintProfile?.startsFor?.() },
      });
    } catch (error) {
      refusal = error.message;
    }
    state.retrying = false;
    // Another scan may be on the page by now.
    if (state.scan?.id === id) {
      if (record) {
        const scan = { ...state.scan };
        for (const key of FILING) {
          delete scan[key];
          if (record[key] !== undefined) scan[key] = record[key];
        }
        state.scan = scan;
      }
      state.retryRefusal = refusal;
    }
    renderFiling();
  }

  function fact(list, label, value) {
    if (value) list.append(el('dt', '', label), el('dd', '', value));
  }
  function renderSubject(result) {
    const subject = result.subject || {};
    const list = $('binary-subject');
    list.replaceChildren();
    fact(list, 'File', text(subject.name));
    fact(list, 'SHA-256', text(subject.sha256));
    fact(
      list,
      'Size',
      Number.isFinite(subject.bytes) ? `${megabytes(subject.bytes)} (${subject.bytes} bytes)` : '',
    );
    fact(
      list,
      'Format',
      [
        subject.format,
        subject.architecture,
        subject.bits ? `${subject.bits}-bit` : '',
        subject.kind,
      ]
        .map(text)
        .filter(Boolean)
        .join(' · '),
    );
    fact(list, 'Scanned at', formatTime(result.observedAt));
  }
  function severityBadge(severity) {
    const badge = el('span', 'platform-severity', SEVERITY_LABELS[severity]);
    badge.dataset.severity = severity;
    return badge;
  }
  function renderSummary(result) {
    const totals = Object.fromEntries(SEVERITIES.map(severity => [severity, 0]));
    for (const finding of result.findings) totals[severityOf(finding)] += 1;
    $('binary-summary').replaceChildren(
      ...SEVERITIES.filter(severity => severity !== 'UNKNOWN' || totals[severity]).map(severity => {
        const item = el('span', 'binary-summary-item');
        item.append(severityBadge(severity), el('strong', '', totals[severity]));
        return item;
      }),
    );
  }
  function row(...cells) {
    const line = el('tr');
    line.append(...cells.map(cell => el('td', '', text(cell))));
    return line;
  }
  function emptyRow(columns, message) {
    const cell = el('td', 'subtle', message);
    cell.colSpan = columns;
    const line = el('tr');
    line.append(cell);
    return line;
  }
  function renderTables(result) {
    const hardening = Array.isArray(result.hardening) ? result.hardening : [];
    $('binary-hardening').replaceChildren(
      ...(hardening.length
        ? hardening.map(check => {
            const line = row(
              check.check,
              HARDENING_STATES[check.state] || HARDENING_STATES.unknown,
              check.detail,
              check.path,
            );
            line.dataset.state = Object.hasOwn(HARDENING_STATES, check.state)
              ? check.state
              : 'unknown';
            return line;
          })
        : [emptyRow(4, 'No hardening check applies to this file.')]),
    );
    const components = Array.isArray(result.components) ? result.components : [];
    $('binary-components').replaceChildren(
      ...(components.length
        ? components.map(item => row(item.name, item.version, item.path, item.evidence))
        : [emptyRow(4, 'No component version was recognised.')]),
    );
  }
  function renderCoverage(result) {
    const coverage = result.coverage || {};
    const members = coverage.members || {};
    const lines = [
      `Coverage: ${text(coverage.status) || 'unknown'}`,
      ...(count(members.listed)
        ? [
            `${count(members.analysed)} of ${count(members.listed)} files inside it analysed, ${count(members.skipped)} skipped`,
          ]
        : []),
    ];
    const limitations = Array.isArray(coverage.limitations) ? coverage.limitations : [];
    $('binary-coverage').replaceChildren(
      el('summary', '', lines.join(' · ')),
      ...(coverage.findingLimitReached === true
        ? [el('p', 'small subtle', 'The findings limit was reached. More findings may exist.')]
        : []),
      ...(limitations.length
        ? limitations.map(limitation => el('p', 'small subtle', text(limitation)))
        : [el('p', 'small subtle', 'No limitation was recorded.')]),
    );
  }
  const severityOf = finding =>
    Object.hasOwn(SEVERITY_LABELS, finding?.severity) ? finding.severity : 'UNKNOWN';
  function detail(label, content) {
    const block = el('div', 'platform-detail');
    block.append(el('strong', '', label), el('p', '', text(content) || 'Not supplied.'));
    return block;
  }
  /** One finding as text only, with its tick for the tracker and the place for what sending it gave. */
  function findingRow(finding) {
    const severity = severityOf(finding);
    const article = el('article', 'platform-finding');
    article.dataset.severity = severity;
    const heading = el('div', 'platform-finding-heading');
    let checkbox = null;
    if (FINDING_ID.test(text(finding.id))) {
      article.dataset.findingId = finding.id;
      checkbox = el('input');
      checkbox.type = 'checkbox';
      checkbox.checked = PRESELECTED.includes(severity);
      checkbox.dataset.needs = 'manageFindings';
      checkbox.setAttribute('aria-label', `Send to the tracker: ${text(finding.title)}`);
      checkbox.addEventListener('change', syncSend);
      heading.append(checkbox);
    }
    heading.append(severityBadge(severity), el('h3', '', text(finding.title)));
    const cwe = Array.isArray(finding.cwe) ? finding.cwe.map(text).join(', ') : text(finding.cwe);
    const code = el('pre');
    code.append(el('code', '', text(finding.snippet) || 'No evidence supplied.'));
    const sent = el('p', 'small binary-sent');
    sent.setAttribute('role', 'status');
    article.append(
      heading,
      el(
        'p',
        'micro subtle',
        [finding.path, finding.ruleId, cwe, finding.category, finding.confidence]
          .map(text)
          .filter(Boolean)
          .join(' · '),
      ),
      detail('Impact', finding.impact),
      code,
      detail('Recommendation', finding.recommendation),
      sent,
    );
    return { finding, severity, article, checkbox, sent };
  }
  function renderFindings(result) {
    const sorted = [...result.findings].sort(
      (a, b) => SEVERITIES.indexOf(severityOf(a)) - SEVERITIES.indexOf(severityOf(b)),
    );
    state.rows = sorted.map(findingRow);
    $('binary-findings').replaceChildren(
      ...(state.rows.length
        ? state.rows.map(item => item.article)
        : [
            el(
              'p',
              'subtle',
              'No findings in the checks that ran. Read the coverage before drawing conclusions.',
            ),
          ]),
    );
    applyFilter();
  }
  /** Shows the findings of the chosen severity; a hidden finding keeps its tick. */
  function applyFilter() {
    const wanted = $('binary-severity-filter').value;
    let shown = 0;
    for (const item of state.rows) {
      item.article.hidden = Boolean(wanted) && item.severity !== wanted;
      if (!item.article.hidden) shown += 1;
    }
    $('binary-findings-count').textContent = state.rows.length
      ? `${shown} of ${plural(state.rows.length, 'finding')} shown`
      : '';
  }
  function syncExports() {
    const ready = Boolean(state.result) && SCAN_ID.test(text(state.scan?.id));
    $('binary-export').hidden = !ready;
    for (const format of EXPORTS) {
      const link = $(`binary-export-${format}`);
      if (ready) {
        const url = `${scanPath(state.scan.id)}/export?format=${format}`;
        link.href = window.ThreatlintProfile?.url?.(url) || url;
        link.download = `threatlint-binary.${format}`;
        link.referrerPolicy = 'no-referrer';
      } else link.removeAttribute('href');
    }
  }
  /** Puts one ended scan on the page: its status line and, when it has one, its result. */
  function show(scan) {
    const envelope = resultOf(scan);
    const result = envelope
      ? { ...envelope, findings: Array.isArray(envelope.findings) ? envelope.findings : [] }
      : null;
    state.scan = scan;
    state.result = scan.status === 'failed' || scan.status === 'cancelled' ? null : result;
    state.rows = [];
    state.retryRefusal = '';
    status(outcome(scan, state.result), !state.result);
    renderFiling();
    $('binary-result').hidden = !state.result;
    if (state.result) {
      renderSubject(state.result);
      renderSummary(state.result);
      renderTables(state.result);
      renderFindings(state.result);
      renderCoverage(state.result);
    }
    syncExports();
    closeConfirm();
    $('binary-send-status').textContent = '';
    syncSend();
  }
  function clearResult() {
    state.scan = null;
    state.result = null;
    state.rows = [];
    state.retryRefusal = '';
    renderFiling();
    $('binary-result').hidden = true;
    syncExports();
    closeConfirm();
    syncSend();
    status('No binary has been analysed yet.');
  }

  // ── Scans still in memory ────────────────────────────────────────────────
  async function openScan(id) {
    if (state.active || state.sending) return;
    try {
      const scan = await request(scanPath(id));
      if (running(scan)) follow(id);
      else show(scan);
    } catch (error) {
      status(error.message, true);
    }
  }
  async function remove(id) {
    if (!can('review')) return;
    try {
      await request(scanPath(id), { method: 'DELETE' });
      if (state.scan?.id === id) clearResult();
      toast('The scan was removed. The saved report and the posted findings stay.');
    } catch (error) {
      status(error.message, true);
    }
    await loadHistory();
  }
  function historyRow(scan) {
    // Only a scan that has a result has counted findings: a failed or cancelled one has no count.
    const counted = Boolean(scan.summary) && typeof scan.summary === 'object';
    const findings = SEVERITIES.reduce(
      (total, severity) => total + count(scan.summary?.[severity]),
      0,
    );
    const line = el('div', 'binary-history-row');
    const label = [
      formatTime(scan.startedAt),
      text(scan.subject?.name),
      text(scan.status),
      counted && !running(scan) ? plural(findings, 'finding') : '',
    ]
      .filter(Boolean)
      .join(' · ');
    line.append(button(label, 'button secondary small-button', () => void openScan(scan.id)));
    if (!running(scan)) {
      const removal = button(
        'Remove',
        'text-button',
        () => void remove(scan.id),
        `Remove the scan of ${text(scan.subject?.name) || 'this binary'}`,
      );
      removal.title =
        'Removes the scan from this list. The saved report and the posted findings stay.';
      // Removing changes what the Workbench holds: not offered to a viewer (role-controls.js).
      removal.dataset.needs = 'review';
      line.append(removal);
    }
    return line;
  }
  async function loadHistory() {
    let scans;
    try {
      scans = await request('/api/binary-scans');
    } catch (error) {
      $('binary-history').replaceChildren(el('p', 'small subtle', error.message));
      return;
    }
    const listed = (Array.isArray(scans) ? scans : []).filter(scan => SCAN_ID.test(text(scan?.id)));
    $('binary-history').replaceChildren(
      ...(listed.length
        ? listed.map(historyRow)
        : [el('p', 'small subtle', 'No scan is held in memory.')]),
    );
    // A scan started before the page was reloaded is followed again.
    const stillRunning = listed.find(running);
    if (stillRunning && !state.active && !state.uploading) follow(stillRunning.id);
  }

  // ── Defect tracker ───────────────────────────────────────────────────────
  const chosen = () => state.rows.filter(item => item.checkbox?.checked);
  const trackerLabel = connection =>
    `${text(connection.name)} · ${text(state.providers.find(provider => provider?.id === connection.provider)?.label || connection.provider)}`;
  function closeConfirm() {
    $('binary-send-confirm-row').hidden = true;
  }
  function syncSend() {
    const selected = chosen().length;
    const tracker = (state.trackers || []).some(
      connection => connection.id === $('binary-tracker-select').value,
    );
    $('binary-send').disabled = !selected || !tracker || state.sending || !state.result;
    $('binary-send-count').textContent = !state.result
      ? 'Analyse a binary first.'
      : selected
        ? `${plural(selected, 'finding')} selected.`
        : 'No finding is selected.';
    if (!selected || !tracker) closeConfirm();
  }
  /** The three states of the tracker row: the sentence why none can be used, a tracker, or none. */
  function renderTrackers(refusal = '') {
    const trackers = state.trackers || [];
    $('binary-tracker-note').textContent = refusal || (trackers.length ? '' : RECOMMENDATION);
    $('binary-tracker-note').classList.toggle(
      'binary-recommendation',
      !refusal && !trackers.length,
    );
    $('binary-tracker-connect').hidden = Boolean(refusal) || trackers.length > 0;
    $('binary-send-row').hidden = !trackers.length;
    const select = $('binary-tracker-select');
    const previous = select.value;
    select.replaceChildren(
      ...trackers.map(connection => {
        const option = el('option', '', trackerLabel(connection));
        option.value = connection.id;
        return option;
      }),
    );
    select.value =
      trackers.find(connection => connection.id === previous)?.id ||
      trackers.find(connection => connection.isDefault)?.id ||
      trackers[0]?.id ||
      '';
    syncSend();
  }
  async function loadTrackers() {
    const refusal = window.ThreatlintProfile?.noTickets?.() || '';
    if (refusal) {
      state.trackers = [];
      renderTrackers(refusal);
      return;
    }
    try {
      const payload = await request('/api/management/connections');
      state.providers = Array.isArray(payload.providers) ? payload.providers : [];
      const connections = Array.isArray(payload.connections) ? payload.connections : [];
      const pullOnly = connection =>
        connection?.pullOnly === true ||
        state.providers.find(provider => provider?.id === connection?.provider)?.pullOnly === true;
      // The Management page's rule for which trackers can take a new ticket (management-tickets.js).
      const createTicketDialogs = window.ThreatlintManagement?.createTicketDialogs;
      if (!createTicketDialogs) throw new Error('Reload the page to try again.');
      state.trackers = createTicketDialogs({
        trackersOnly: true,
        state: { connections },
        noTickets: '',
        pullOnly,
      }).trackerConnections();
      renderTrackers();
    } catch (error) {
      state.trackers = [];
      renderTrackers(`The defect trackers could not be read: ${error.message}`);
    }
  }
  function askToSend() {
    const selected = chosen().length;
    const tracker = (state.trackers || []).find(
      connection => connection.id === $('binary-tracker-select').value,
    );
    if (!selected || !tracker || state.sending || !can('manageFindings')) return;
    $('binary-send-question').textContent =
      `Send ${plural(selected, 'finding')} to ${trackerLabel(tracker)}? Each finding becomes its own ticket. A finding already sent to this tracker keeps its ticket.`;
    $('binary-send-confirm').textContent = `Send ${plural(selected, 'finding')}`;
    $('binary-send-confirm-row').hidden = false;
  }
  /** What sending one finding gave: its ticket, as a link only when the kernel accepts its address. */
  function showTicket(item, payload) {
    const ticket = text(payload.finding?.externalId);
    const href = checkedHttpsUrl(payload.finding?.url);
    const label = el(href ? 'a' : 'span', '', ticket || 'a ticket');
    if (href) {
      label.href = href;
      label.target = '_blank';
      label.rel = 'noopener noreferrer';
    }
    item.sent.replaceChildren(payload.existing ? 'Already sent as ' : 'Sent as ', label, '.');
  }
  /**
   * Sends the ticked findings one by one through the idempotent route, so a finding already sent to
   * this tracker returns its ticket instead of a second one. The server reads each finding from the
   * scan it holds; the page names only the ids. A 401, 403 or 429 stops the rest.
   */
  async function send() {
    const rows = chosen();
    const connectionId = $('binary-tracker-select').value;
    const scanId = state.scan?.id;
    if (!rows.length || !connectionId || !scanId || state.sending || !can('manageFindings')) return;
    state.sending = true;
    closeConfirm();
    syncSend();
    const counts = { created: 0, existing: 0, failed: 0 };
    let stopped = '';
    for (const item of rows) item.sent.textContent = 'Waiting…';
    for (const [index, item] of rows.entries()) {
      item.sent.textContent = 'Sending…';
      try {
        const payload = await request('/api/management/findings/create-from-binary-scan', {
          body: { connectionId, scanId, findingId: item.finding.id },
        });
        counts[payload.existing ? 'existing' : 'created'] += 1;
        showTicket(item, payload);
        item.checkbox.checked = false;
      } catch (error) {
        counts.failed += 1;
        item.sent.textContent = `Not sent: ${error.message}`;
        if (STOPS.includes(error.status)) {
          for (const rest of rows.slice(index + 1)) rest.sent.textContent = 'Not sent.';
          stopped = ` Sending stopped: ${error.message} ${error.status === 429 ? 'Wait for the rate limit to reset' : 'Check the tracker token and your role'}, then send the remaining findings again.`;
          break;
        }
      }
    }
    state.sending = false;
    $('binary-send-status').textContent =
      `${counts.created} sent · ${counts.existing} already sent · ${counts.failed} failed.${stopped}`;
    syncSend();
    if (!counts.failed) toast('Findings sent and linked to their tickets.');
  }

  // ── Wiring ───────────────────────────────────────────────────────────────
  function wire() {
    const drop = $('binary-drop');
    $('binary-choose').addEventListener('click', () => $('binary-file').click());
    $('binary-file').addEventListener('change', event => {
      setFile(event.target.files[0]);
      event.target.value = '';
    });
    $('binary-file-clear').addEventListener('click', () => {
      setError('');
      clearFile();
    });
    for (const type of ['dragenter', 'dragover'])
      drop.addEventListener(type, event => {
        event.preventDefault();
        drop.classList.add('dragging');
      });
    drop.addEventListener('dragleave', event => {
      if (!drop.contains(event.relatedTarget)) drop.classList.remove('dragging');
    });
    drop.addEventListener('drop', event => {
      event.preventDefault();
      drop.classList.remove('dragging');
      if (state.uploading || state.active) return;
      const files = event.dataTransfer?.files;
      if (files?.length > 1) {
        refuseFile('Drop one binary at a time.');
        return;
      }
      setFile(files?.[0]);
    });
    $('binary-scan-form').addEventListener('submit', event => void start(event));
    $('binary-scan-cancel').addEventListener('click', () => void cancel());
    $('binary-saved-open').addEventListener('click', openSaved);
    $('binary-saved-retry').addEventListener('click', () => void retry());
    $('binary-severity-filter').addEventListener('change', applyFilter);
    $('binary-tracker-select').addEventListener('change', syncSend);
    $('binary-tracker-connect').addEventListener('click', () =>
      document.dispatchEvent(
        new CustomEvent('threatlint:settings-open', { detail: { section: 'integrations' } }),
      ),
    );
    $('binary-send').addEventListener('click', askToSend);
    $('binary-send-back').addEventListener('click', closeConfirm);
    $('binary-send-confirm').addEventListener('click', () => void send());
    document.addEventListener('threatlint:view', event => {
      if (event.detail?.view !== 'binary') return;
      void loadHistory();
      void loadTrackers();
    });
    // The page starts without a result, whatever the markup says.
    $('binary-result').hidden = true;
    renderFiling();
    syncExports();
    controls();
    syncSend();
  }
  wire();
})();
