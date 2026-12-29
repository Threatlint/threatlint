/**
 * False positive review: run status, progress, and per-item history.
 *
 * Every runner event (avit_batch_start, sctask_item, avit_item, avit_batch_complete, avit_batch_error) is applied
 * to the cards and appended to two chronological logs: one per AVIT / SCTASK card and one for the whole run.
 * Entries are only ever appended; the current stage stays at the top of each card. All values are set as text.
 * The steps of a kept review's ServiceNow update retry (avit_item with writebackRetry), which the Workbench adds to
 * the log of the set that kept the review, update only the card whose own final event kept it (writeback.id); they
 * never start a run or add a card, and the retry's final event becomes the card's result.
 *
 * Leaving and returning: a run belongs to the Workbench, not to this page (web/lib/avit-runs.cjs). It keeps going
 * when the page is left, reloaded, or loses its connection; on (re)connecting the page attaches and the server
 * replays the run's log (`replay`), then live events continue. sessionStorage keeps a copy under the view's
 * storeKey, so the page shows the run immediately on load and still has it if the Workbench itself was restarted
 * (then marked interrupted).
 *
 * A set may have any number of AVITs. The first CARDS of them have a card, in review order, and so have those under
 * way, the last RECENT that ended and the first CARDS that ended with an error or blocked; Show more adds the next
 * CARDS. An AVIT without a card keeps its events, so its card shows its whole history when it is drawn. The counts
 * cover every AVIT, with or without a card.
 *
 * One view shows one run (a ServiceNow review set). create(root) draws it into root; create(null) builds it
 * detached and hands it out as `element`, so the review-sets list (workbench-review-sets.js) can keep a view per
 * set applying its events and mount only the selected one: the element ids inside a view stay unique on the page.
 */
(() => {
  'use strict';
  const { el } = window.ThreatlintKernel;
  const STORE_KEY = 'threatlint.fpreview.run.v1';
  const MAX_STORED = 4000;
  const MAX_LOG = 3000;
  // A log with more events than this is not copied to sessionStorage, which could not hold it: such a set shows
  // again when the Workbench replays it.
  const MAX_COPIED = 10_000;
  const CARDS = 500;
  const RECENT = 100;
  // The most AVITs a task's card lists by number; its counts cover them all.
  const CHIPS = 500;
  const QUEUED = 'Waiting for an available reviewer';
  const AVIT_STAGES = {
    queued: 'Queued',
    fetching: 'Fetching',
    checkout: 'Cloning',
    triage: 'Reviewing',
    reported: 'Report saved',
    resolving: 'Updating ServiceNow',
    'fix-pr': 'Opening fix PR',
    'rule-not-tuned': 'Rule not tuned',
    'triage-not-applied': 'Triage not applied',
    'fix-not-prepared': 'Fix PR not prepared',
    done: 'Done',
    info: 'Info',
    blocked: 'Blocked',
    error: 'Error',
    'out-of-scope': 'Out of scope',
    cancelled: 'Cancelled',
    skipped: 'Skipped',
  };
  const TASK_STAGES = {
    queued: 'Queued',
    expanding: 'Reading task',
    reviewing: 'Reviewing its AVITs',
    resolving: 'Updating the task',
    done: 'Done',
    error: 'Error',
    cancelled: 'Cancelled',
  };
  const ACTIONS = {
    attached: 'Attached',
    closed: 'Closed',
    noted: 'Note added',
    'pull-request': 'Fix PR',
    'semgrep-ignored': 'Semgrep ignored',
    tuned: 'Rule tuned',
    semgrep: 'Semgrep',
    warning: 'Warning',
  };
  const RESULTS = ['closed', 'noted', 'blocked', 'error', 'skipped'];
  // The results somebody has to look at.
  const ATTENTION = new Set(['blocked', 'error']);
  const RUN_STATUS = {
    waiting: 'Waiting for another review set to finish',
    expanding: 'Expanding SCTASKs and ISSTs',
    running: 'Reviewing',
    complete: 'Complete',
    cancelled: 'Stopped',
    error: 'Did not start',
    interrupted: 'Interrupted',
    ended: 'Ended · outcome unavailable',
  };

  // One formatter for every time: making one for each event is most of the work of replaying a large set.
  const TIME = new Intl.DateTimeFormat([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  const clock = at => {
    const date = new Date(at);
    return Number.isNaN(date.getTime()) ? '' : TIME.format(date);
  };
  const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
  /** Whether value parses as a URL on its own, with no base: it starts with its own scheme. */
  function absoluteUrl(value) {
    if (!value) return false;
    try {
      new URL(value);
      return true;
    } catch {
      return false;
    }
  }
  /**
   * The AVIT's ServiceNow record as a link that opens in a new tab, or null when neither the
   * record URL nor the instance gives one that passes these checks. The run's cards and the
   * kept-review panel (fpreview-pending.js) both link through it.
   */
  function recordLink(id, recordUrl, instance) {
    let url;
    try {
      if (!recordUrl && !instance) return null;
      url = new URL(
        recordUrl ||
          `/nav_to.do?uri=${encodeURIComponent(`sn_vul_app_vulnerable_item.do?sysparm_query=number=${id}`)}`,
        instance || undefined,
      );
      // A value that is not itself an absolute URL is a reference relative to the instance and
      // must stay on it (//host, /\host and their tab and backslash spellings name another
      // host). A full https URL to another host is still accepted, as a saved report keeps it.
      if (!absoluteUrl(recordUrl) && url.origin !== new URL(instance).origin) return null;
      if (
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        url.pathname !== '/nav_to.do'
      )
        return null;
    } catch {
      return null;
    }
    const link = el('a', 'avit-id', id);
    link.href = url.href;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.title = `Open ${id} in ServiceNow`;
    return link;
  }
  /** The bucket for a final event when an older runner sent no `result`. */
  function resultOf(event) {
    if (event.result && RESULTS.includes(event.result)) return event.result;
    if (event.stage === 'error') return 'error';
    if (event.stage === 'blocked') return 'blocked';
    if (['out-of-scope', 'cancelled', 'skipped'].includes(event.stage)) return 'skipped';
    return event.disposition === 'REPO REMOVED' || event.outcome?.closed === true
      ? 'closed'
      : 'noted';
  }

  /**
   * options: getServiceNowInstance (record links), storeKey (this view's sessionStorage log), title (the
   * heading), onStop (shows a Stop button in the header while the run is active and calls it on press) and
   * onSaveError(error) (a failed save; return true when space was freed, and the save is tried once more).
   */
  function create(
    root,
    {
      getServiceNowInstance = () => '',
      storeKey = STORE_KEY,
      title: heading = 'Review set',
      onStop = null,
      onSaveError = null,
    } = {},
  ) {
    let run,
      persist = true,
      saveTimer = null,
      stored = [],
      copied = true,
      replaying = null,
      stopping = false,
      waiting = false,
      discarded = false;
    const container = root || el('div', 'fp-run-view');

    // ── Layout ──
    const section = el('section', 'fp-run hidden');
    section.id = 'fpreview-run';
    section.setAttribute('aria-labelledby', 'fpreview-run-title');
    const header = el('header', 'fp-run-header');
    const spinner = el('span', 'fp-spinner');
    spinner.setAttribute('aria-hidden', 'true');
    const title = el('h2', '', heading);
    title.id = 'fpreview-run-title';
    const status = el('span', 'avit-stage');
    status.id = 'fpreview-run-status';
    const started = el('time', 'fp-run-time small subtle');
    header.append(spinner, title, status, started);
    // The one obvious place to stop the set this view shows; the review-sets list has the same action.
    const stop = onStop ? el('button', 'button secondary small-button fp-run-stop', 'Stop') : null;
    if (stop) {
      stop.type = 'button';
      stop.hidden = true;
      stop.addEventListener('click', () => {
        if (!stopping) onStop();
      });
      header.append(stop);
    }
    const bar = el('div', 'fp-progress');
    bar.id = 'fpreview-progress';
    bar.setAttribute('role', 'progressbar');
    bar.setAttribute('aria-label', 'AVITs reviewed');
    bar.setAttribute('aria-valuemin', '0');
    const segments = Object.fromEntries(
      RESULTS.map(result => {
        const segment = el('span', `fp-progress-seg seg-${result}`);
        bar.append(segment);
        return [result, segment];
      }),
    );
    const counts = el('p', 'fp-run-counts');
    counts.id = 'fpreview-counts';
    counts.setAttribute('aria-live', 'polite');
    const tasksLine = el('p', 'fp-run-tasks small subtle');
    tasksLine.id = 'fpreview-task-counts';
    const note = el('p', 'fp-run-note small');
    note.id = 'fpreview-run-note';
    const logBox = el('details', 'fp-history fp-run-log');
    logBox.open = true;
    const logSummary = el('summary', '', 'Activity log');
    const log = el('ol', 'fp-history-list');
    log.id = 'fpreview-run-log';
    logBox.append(logSummary, log);
    section.append(header, bar, counts, tasksLine, note, logBox);
    const tasks = el('div', 'fpreview-cards fp-task-cards');
    tasks.id = 'fpreview-tasks';
    const avits = el('div', 'fpreview-cards fp-avit-cards');
    avits.id = 'fpreview-avit-cards';
    const more = el('div', 'fp-more');
    const moreText = el('span', 'small subtle');
    const moreButton = el('button', 'button secondary small-button', 'Show more');
    moreButton.type = 'button';
    moreButton.addEventListener('click', showMore);
    more.append(moreText, moreButton);
    container.replaceChildren(section, tasks, avits, more);
    const userToggled = details =>
      details.querySelector('summary').addEventListener('click', () => {
        details.dataset.userToggled = '1';
      });
    userToggled(logBox);

    function reset() {
      run = {
        status: 'idle',
        total: 0,
        maxConcurrency: 1,
        avits: new Map(),
        tasks: new Map(),
        avitTasks: new Map(),
        // The AVITs in review order, how many of them have a card in any case, and those beyond that have one.
        order: [],
        shown: CARDS,
        recent: new Set(),
        attention: new Set(),
        drawn: 0,
        // How many AVITs ended with each result, and how many are under way.
        tally: Object.fromEntries(RESULTS.map(result => [result, 0])),
        active: 0,
        events: 0,
        startedAt: null,
        input: { avits: [], sctasks: [], issts: [] },
        truncated: null,
        error: '',
      };
      tasks.replaceChildren();
      avits.replaceChildren();
      log.replaceChildren();
      note.textContent = '';
      if (replaying?.lines) replaying.lines = [];
      logBox.open = true;
      delete logBox.dataset.userToggled;
      section.classList.add('hidden');
      countCards();
    }

    // ── History entries ──
    function entry(list, at, label, detail, kind = '') {
      const item = el('li', `fp-history-entry ${kind}`.trim());
      const time = el('time', 'fp-history-time', clock(at));
      time.dateTime = at;
      item.append(
        time,
        el('span', 'fp-history-stage', label),
        el('span', 'fp-history-detail', detail || ''),
      );
      list.append(item);
      return item;
    }
    function runLog(at, subject, label, detail, kind) {
      run.events++;
      const line = { at, subject, label, detail, kind };
      if (replaying?.lines) {
        replaying.lines.push(line);
        return;
      }
      const follow = !replaying?.follow && log.scrollHeight - log.scrollTop - log.clientHeight < 60;
      logLine(line);
      if (log.children.length > MAX_LOG) {
        log.firstElementChild.remove();
        log.dataset.trimmed = '1';
      }
      countLog();
      if (follow) log.scrollTop = log.scrollHeight;
    }
    function logLine({ at, subject, label, detail, kind, avits: count }) {
      const item = entry(log, at, label, detail, kind);
      item.prepend(el('span', 'fp-history-subject', subject || 'Set'));
      if (count) item.dataset.avits = String(count);
    }
    function countLog() {
      logSummary.textContent = `Activity log · ${plural(run.events, 'event')}${log.dataset.trimmed ? ' (oldest hidden)' : ''}`;
    }
    /** AVITs without a card that a Stop ended before they began share one entry of the log. */
    function runLogCancelled(at, label, detail) {
      const { lines } = replaying || {};
      const last = lines ? lines.at(-1) : log.lastElementChild;
      const before = Number((lines ? last?.avits : last?.dataset.avits) || 0);
      const subject = plural(before + 1, 'AVIT');
      if (!before) runLog(at, subject, label, detail);
      else run.events++;
      if (lines) Object.assign(lines.at(-1), { avits: before + 1, subject });
      else {
        log.lastElementChild.dataset.avits = String(before + 1);
        log.lastElementChild.querySelector('.fp-history-subject').textContent = subject;
        countLog();
      }
    }
    /**
     * Consecutive model tool calls on one AVIT are counted in one entry (with the time of the first and the
     * name of the latest tool) so a long investigation does not bury the stage changes around it.
     */
    function toolEntry(list, card, at, tool, count) {
      const last = list.lastElementChild;
      const total = (last?.dataset.tools ? Number(last.dataset.tools) : 0) + count;
      const detail = `Inspecting the repository · ${plural(total, 'tool call')} (latest: ${tool})`;
      if (last?.dataset.tools) {
        last.dataset.tools = String(total);
        last.querySelector('.fp-history-detail').textContent = detail;
        return detail;
      }
      const item = entry(list, at, 'Reviewing', detail, 'tool');
      item.dataset.tools = String(total);
      card
        ?.querySelector('.fp-history summary')
        ?.replaceChildren(
          document.createTextNode(`History · ${plural(list.children.length, 'event')}`),
        );
      return detail;
    }

    // ── Cards ──
    function linkAvit(item, recordUrl) {
      let instance;
      try {
        instance = getServiceNowInstance();
      } catch {
        return;
      }
      const link = recordLink(item.id, recordUrl, instance);
      if (link) item.node.querySelector('.avit-id').replaceWith(link);
    }
    /** The card's elements; an AVIT's are drawn by draw(), a task's at once. */
    function cardNode(kind, id) {
      const node = el('article', kind === 'avit' ? 'avit-card' : 'avit-card sctask-card');
      node.id = `${kind}-${id}`;
      const head = el('header');
      const spin = el('span', 'fp-spinner');
      spin.setAttribute('aria-hidden', 'true');
      head.append(spin, el('span', 'avit-id', id), el('span', 'avit-stage stage-queued', 'Queued'));
      if (kind === 'avit') head.append(el('span', 'avit-disposition'));
      head.append(el('time', 'avit-updated small subtle'));
      const history = el('details', 'fp-history');
      history.open = true;
      history.append(el('summary', '', 'History'), el('ol', 'fp-history-list'));
      userToggled(history);
      node.append(head, el('div', 'avit-detail'));
      if (kind === 'avit')
        node.append(
          el('ul', 'avit-outcome'),
          el('div', 'avit-actions'),
          el('div', 'avit-tasks small subtle'),
        );
      else node.append(el('div', 'fp-task-progress small subtle'), el('ul', 'fp-task-avits'));
      // "Result from Set 2": another review set reviewed or updated this record, and this one shows that result.
      node.append(el('div', 'fp-shared small subtle'));
      node.append(history);
      (kind === 'avit' ? avits : tasks).append(node);
      return node;
    }
    /** An element of the card, looked up once: a task's card holds hundreds of numbers and changes with every AVIT. */
    function part(item, selector) {
      if (!item.parts.has(selector)) item.parts.set(selector, item.node.querySelector(selector));
      return item.parts.get(selector);
    }
    function taskItem(id) {
      if (!run.tasks.has(id))
        run.tasks.set(id, {
          id,
          node: cardNode('sctask', id),
          parts: new Map(),
          result: null,
          active: false,
        });
      return run.tasks.get(id);
    }
    /** The AVIT as this view follows it: `node` is its card, or null while it has none. */
    function avitItem(id) {
      if (run.avits.has(id)) return run.avits.get(id);
      const item = {
        id,
        index: run.order.length,
        node: null,
        events: [],
        result: null,
        active: false,
        began: false,
      };
      run.avits.set(id, item);
      run.order.push(item);
      if (item.index < run.shown) draw(item);
      return item;
    }
    /** Gives an AVIT its card, as its events so far left it. */
    function draw(item) {
      if (item.node) return;
      item.node = cardNode('avit', item.id);
      item.parts = new Map();
      run.drawn++;
      linkAvit(item);
      fromTasks(item);
      for (const event of item.events) paint(item, event);
      item.node.classList.toggle('active', item.active);
    }
    function undraw(item) {
      item.node.remove();
      item.node = null;
      run.drawn--;
    }
    function fromTasks(item) {
      const owners = run.avitTasks.get(item.id);
      if (owners) item.node.querySelector('.avit-tasks').textContent = `From ${owners.join(', ')}`;
    }
    /** An AVIT beyond the first cards that ended with an error or blocked keeps its card, while CARDS others do not. */
    function showAttention(item) {
      if (item.index < run.shown) return;
      if (ATTENTION.has(item.result)) {
        run.recent.delete(item);
        run.attention.add(item);
        if (item.node && run.attention.size > CARDS) undraw(item);
      } else if (run.attention.delete(item))
        run.recent.add(item); // The result of a kept review's retry.
      else return;
      if (!replaying) drawBeyond();
    }
    /** An AVIT beyond the first cards that is under way has one too, until RECENT others ended after it. */
    function showUnderWay(item) {
      if (item.index < run.shown || run.recent.has(item)) return;
      run.recent.add(item);
      if (!replaying) draw(item);
      for (const older of run.recent) {
        if (run.recent.size <= RECENT) break;
        if (!older.result) continue;
        run.recent.delete(older);
        if (older.node) undraw(older);
      }
    }
    /** Draws the cards kept beyond the first ones, and returns their AVITs. */
    function drawBeyond() {
      const kept = [...run.recent];
      for (const item of run.attention) {
        if (kept.length >= run.recent.size + CARDS) break;
        kept.push(item);
      }
      kept.forEach(draw);
      return kept;
    }
    function showMore() {
      run.shown += CARDS;
      for (const item of run.order.slice(run.shown - CARDS, run.shown)) {
        run.recent.delete(item);
        run.attention.delete(item);
        draw(item);
        avits.append(item.node);
      }
      for (const item of drawBeyond()) avits.append(item.node);
      countCards();
      if (more.hidden) {
        title.tabIndex = -1;
        title.focus();
      }
    }
    function countCards() {
      const hidden = run.order.length - run.drawn;
      more.hidden = !hidden;
      if (!hidden) return;
      const { size } = run.attention;
      const attention = !size
        ? ''
        : size > CARDS
          ? ` ${(size - CARDS).toLocaleString('en-US')} more that ended with an error or blocked have no card yet.`
          : ' Every AVIT that ended with an error or blocked has one.';
      moreText.textContent = `${run.drawn.toLocaleString('en-US')} of ${run.order.length.toLocaleString('en-US')} AVITs have a card here.${attention} The counts above include all of them.`;
      moreButton.textContent = `Show ${Math.min(CARDS, Math.max(0, run.order.length - run.shown))} more`;
    }
    /** Adds an event to an AVIT's history, and to its card when it has one. */
    function keep(item, event) {
      const last = item.events.at(-1);
      if (event.tool && last?.tool)
        item.events[item.events.length - 1] = {
          ...last,
          tool: event.tool,
          repeat: (last.repeat || 1) + (event.repeat || 1),
        };
      else item.events.push(event);
      if (item.node) paint(item, event);
    }
    function addHistory(item, at, label, detail, kind) {
      const list = part(item, '.fp-history-list');
      const added = entry(list, at, label, detail, kind);
      part(item, '.fp-history summary').textContent =
        `History · ${plural(list.children.length, 'event')}`;
      return added;
    }
    /** A task's progress is one entry of its card, brought up to date for each AVIT reviewed. */
    function addProgress(task, at, label, detail) {
      const last = part(task, '.fp-history-list').lastElementChild;
      if (!last?.dataset.progress) {
        addHistory(task, at, label, detail).dataset.progress = '1';
        return;
      }
      const time = last.querySelector('.fp-history-time');
      time.textContent = clock(at);
      time.dateTime = at;
      last.querySelector('.fp-history-detail').textContent = detail || '';
    }
    function setStage(item, stageKey, labels, at) {
      const stage = part(item, '.avit-stage');
      if (labels[stageKey]) {
        stage.textContent = labels[stageKey];
        stage.className = `avit-stage stage-${stageKey === 'expanding' || stageKey === 'reviewing' ? 'triage' : stageKey}`;
      }
      const time = part(item, '.avit-updated');
      time.textContent = clock(at);
      time.dateTime = at;
    }
    /** The card of a record that ended: its result, no spinner, and its history shut unless it needs attention. */
    function finishCard(item, event) {
      const result = resultOf(event);
      item.node.classList.remove('active');
      item.node.dataset.result = result;
      const history = item.node.querySelector('.fp-history');
      if (!history.dataset.userToggled && result !== 'error' && result !== 'blocked')
        history.open = false;
      // A final event mirrored from the review set that owned the record names that set on the card.
      const owner = typeof event.sharedFrom?.name === 'string' ? event.sharedFrom.name : '';
      item.node.querySelector('.fp-shared').textContent = owner ? `Result from ${owner}` : '';
    }
    function begin(item) {
      if (item.result || item.active) return;
      item.active = item.began = true;
      run.active++;
      item.node?.classList.add('active');
      showUnderWay(item);
    }
    function end(item, result) {
      if (item.result) run.tally[item.result]--;
      else for (const task of run.avitTasks.get(item.id) || []) run.tasks.get(task).reviewed++;
      run.tally[result]++;
      item.result = result;
      if (item.active) run.active--;
      item.active = false;
      showAttention(item);
    }

    /** An avit_item event, or the entry of an AVIT that waits, on the AVIT's card. */
    function paint(item, event) {
      const { at } = event;
      if (event.type === 'queued') {
        addHistory(item, at, 'Queued', QUEUED);
        return;
      }
      if (event.url) linkAvit(item, event.url);
      if (event.pullRequest || event.outcome?.pullRequest)
        renderPullRequest(item, event.pullRequest || event.outcome.pullRequest);
      if (event.action === 'cleanup-warning') {
        addHistory(item, at, 'Cleanup pending', event.detail || '', 'warning');
        return;
      }
      if (event.tool) {
        const list = item.node.querySelector('.fp-history-list');
        const detail = toolEntry(list, item.node, at, event.tool, event.repeat || 1);
        item.node.querySelector('.avit-detail').textContent = `${detail}…`;
        return;
      }
      setStage(item, event.stage, AVIT_STAGES, at);
      if (event.detail !== undefined && !event.action)
        item.node.querySelector('.avit-detail').textContent = event.detail;
      if (event.disposition) {
        const badge = item.node.querySelector('.avit-disposition');
        badge.className = 'avit-disposition disposition-badge';
        badge.textContent = event.disposition;
      }
      const { label, detail, kind } = described(event);
      addHistory(item, at, label, detail, kind);
      if (event.outcome || event.done) renderOutcome(item, event);
      if (event.done) finishCard(item, event);
    }
    /** An avit_item event in words, for its card's history and the activity log. */
    function described(event) {
      const label = event.action
        ? ACTIONS[event.action] || 'Updated'
        : AVIT_STAGES[event.stage] || event.stage;
      const kind =
        event.stage === 'error'
          ? 'error'
          : event.stage === 'info'
            ? 'info'
            : ['blocked', 'rule-not-tuned', 'triage-not-applied', 'fix-not-prepared'].includes(
                  event.stage,
                ) || event.action === 'warning'
              ? 'warning'
              : event.action || (event.done && event.stage === 'done')
                ? 'success'
                : '';
      const detail = `${event.detail || ''}${event.disposition && event.stage === 'reported' ? ` · ${event.disposition}` : ''}`;
      return { label, detail, kind };
    }

    function queueAvit(avit, queued) {
      const item = avitItem(avit);
      if (!item.events.length) keep(item, queued);
      return item;
    }
    /** Lists a task's AVITs on its card: the first CHIPS by number, and how many of all are reviewed. */
    function listChips(task) {
      const list = task.node.querySelector('.fp-task-avits');
      list.replaceChildren();
      task.chips = new Map();
      for (const avit of task.avits.slice(0, CHIPS)) {
        const chip = el('li', 'fp-chip', avit);
        task.chips.set(avit, chip);
        list.append(chip);
        paintChip(chip, avit);
      }
      if (task.avits.length > CHIPS)
        list.append(el('li', 'small subtle', `and ${task.avits.length - CHIPS} more`));
      task.reviewed = task.avits.filter(avit => run.avits.get(avit)?.result).length;
      taskProgress(task);
    }
    function paintChip(chip, avit) {
      const { result, active } = run.avits.get(avit) || {};
      chip.className = `fp-chip ${result ? `chip-${result}` : active ? 'chip-active' : ''}`.trim();
      chip.title = `${avit}: ${result || (active ? 'in progress' : 'queued')}`;
    }
    function taskProgress(task) {
      part(task, '.fp-task-progress').textContent =
        `${task.reviewed} / ${task.avits.length} AVITs reviewed${task.shared?.length ? ` · ${task.shared.length} shared with an earlier entry, reviewed once` : ''}`;
    }

    // ── Summary ──
    function summarize() {
      section.classList.remove('hidden');
      const { tally, active } = run;
      const total = Math.max(run.total, run.avits.size);
      const done = RESULTS.reduce((sum, result) => sum + tally[result], 0);
      const queued = Math.max(0, total - done - active);
      const running = run.status === 'running' || run.status === 'expanding';
      const waits = running && waiting && !stopping;
      const indeterminate = running && !waits && (run.status === 'expanding' || !total);
      bar.classList.toggle('indeterminate', indeterminate);
      bar.setAttribute('aria-valuemax', String(total));
      if (indeterminate) {
        bar.removeAttribute('aria-valuenow');
        bar.setAttribute('aria-valuetext', 'Expanding the submitted SCTASKs and ISSTs');
      } else {
        bar.setAttribute('aria-valuenow', String(done));
        bar.setAttribute(
          'aria-valuetext',
          waits
            ? RUN_STATUS.waiting
            : `${done} of ${plural(total, 'AVIT')} done${running ? `, ${active} active, ${queued} queued` : ''}`,
        );
      }
      for (const result of RESULTS)
        segments[result].style.width = total ? `${(tally[result] / total) * 100}%` : '0%';
      // A polite live region: its nodes are replaced only when its words change, as every event
      // summarizes and new nodes are spoken again even when they say the same.
      const rest = `${running ? ` · ${active} active · ${queued} queued` : ''} · ${tally.closed} closed · ${tally.noted} noted${tally.blocked ? ` · ${tally.blocked} blocked` : ''} · ${plural(tally.error, 'error')}${tally.skipped ? ` · ${tally.skipped} skipped` : ''}`;
      if (counts.textContent !== `${done} / ${total}${rest}`)
        counts.replaceChildren(
          el('strong', 'fp-count-done', `${done} / ${total}`),
          document.createTextNode(rest),
        );
      const taskTally = Object.fromEntries(RESULTS.map(result => [result, 0]));
      for (const item of run.tasks.values()) if (item.result) taskTally[item.result]++;
      const taskKeys = [...run.tasks.keys()];
      const groupLabel = [
        plural(taskKeys.filter(key => key.startsWith('SCTASK')).length, 'SCTASK'),
        plural(taskKeys.filter(key => key.startsWith('ISST')).length, 'ISST'),
      ]
        .filter(label => !label.startsWith('0 '))
        .join(' · ');
      tasksLine.textContent = run.tasks.size
        ? `${groupLabel} · ${taskTally.closed} closed · ${taskTally.noted} left open · ${plural(taskTally.error, 'error')}${taskTally.skipped ? ` · ${taskTally.skipped} not updated` : ''}`
        : '';
      status.textContent =
        running && stopping
          ? `Stopping · ${done} of ${total} reviewed`
          : waits
            ? RUN_STATUS.waiting
            : run.status === 'running' && total
              ? `${done} of ${total} reviewed · ${active} active`
              : RUN_STATUS[run.status] || '';
      if (stop) {
        // Stopping… is aria-disabled, not disabled, so a keyboard user's focus stays on it; once the
        // set ends and Stop hides, focus goes to the set's heading instead of the page.
        if (stopping) stop.setAttribute('aria-disabled', 'true');
        else stop.removeAttribute('aria-disabled');
        stop.textContent = stopping ? 'Stopping…' : 'Stop';
        if (!running && !stop.hidden && document.activeElement === stop) {
          stop.hidden = true;
          title.tabIndex = -1;
          title.focus();
        }
        stop.hidden = !running;
      }
      status.className = `avit-stage stage-${{ running: 'triage', expanding: 'triage', complete: 'done', cancelled: 'cancelled', error: 'error', interrupted: 'cancelled', ended: 'cancelled' }[waits ? 'waiting' : run.status] || 'queued'}`;
      section.classList.toggle('active', running && !waits);
      section.setAttribute('aria-busy', String(running));
      if (run.startedAt) {
        started.textContent = `Started ${clock(run.startedAt)}`;
        started.dateTime = run.startedAt;
      }
      const notes = [];
      if (waits)
        notes.push(
          'This set begins when one of the running sets ends, after those that were started before it. Stop takes it out of the queue.',
        );
      else if (running)
        notes.push(
          `Up to ${plural(run.maxConcurrency, 'review')} at once. Finished findings keep their results while other reviews continue.`,
        );
      if (run.truncated)
        notes.push(
          `Limited to ${run.truncated.reviewed} of ${run.truncated.total} AVITs (the maximum per set): ${run.truncated.skipped.length} not reviewed and listed as skipped. Run them again in another review set.`,
        );
      if (run.status === 'interrupted')
        notes.push(
          'The runner reported an error or this set’s saved history could not be recovered. Reconnecting can recover the history while the Workbench stays open. Check ServiceNow and Semgrep for changes from any interrupted item before retrying.',
        );
      if (run.error) notes.push(run.error);
      note.textContent = notes.join(' ');
      note.className = `fp-run-note small ${notes.length ? 'fp-status-warn' : ''}`.trim();
      countCards();
      foldLog();
    }

    // ── Events ──
    function apply(event) {
      const at = event.at || new Date().toISOString();
      switch (event.type) {
        case 'fp_run_start': {
          const groups = (event.sctasks?.length || 0) + (event.issts?.length || 0);
          reset();
          run.status = groups ? 'expanding' : 'running';
          run.startedAt = at;
          run.input = {
            avits: event.avits,
            sctasks: event.sctasks || [],
            issts: event.issts || [],
          };
          run.total = event.avits.length;
          run.maxConcurrency = concurrency(event.execution, run.maxConcurrency);
          const queued = { type: 'queued', at };
          for (const avit of event.avits) queueAvit(avit, queued);
          const groupText = [
            plural(event.sctasks?.length || 0, 'SCTASK'),
            plural(event.issts?.length || 0, 'ISST'),
          ]
            .filter(label => !label.startsWith('0 '))
            .join(' and ');
          runLog(
            at,
            '',
            'Started',
            `${plural(event.avits.length, 'AVIT')}${groupText ? ` and ${groupText}` : ''} submitted${event.model ? ` · ${event.model}` : ''}`,
          );
          break;
        }
        case 'sctask_item': {
          const item = taskItem(event.sctask);
          setStage(item, event.stage, TASK_STAGES, at);
          if (event.avits) {
            item.avits = event.avits;
            item.shared = event.shared || [];
            for (const avit of event.avits) {
              if (!run.avitTasks.has(avit)) run.avitTasks.set(avit, []);
              if (!run.avitTasks.get(avit).includes(event.sctask))
                run.avitTasks.get(avit).push(event.sctask);
            }
            listChips(item);
          }
          part(item, '.avit-detail').textContent = event.detail || '';
          const label = TASK_STAGES[event.stage] || event.stage;
          if (event.progress) addProgress(item, at, label, event.detail);
          else addHistory(item, at, label, event.detail, event.stage === 'error' ? 'error' : '');
          runLog(
            at,
            event.sctask,
            label,
            event.detail,
            event.stage === 'error'
              ? 'error'
              : event.done && event.stage === 'done'
                ? 'success'
                : '',
          );
          if (event.done) {
            item.result = resultOf(event);
            item.active = false;
            finishCard(item, event);
          } else if (event.stage !== 'queued' && !item.result) {
            item.active = true;
            item.node.classList.add('active');
          }
          break;
        }
        case 'avit_batch_start': {
          run.status = 'running';
          run.total = event.avits.length;
          run.truncated = event.truncated || null;
          run.maxConcurrency = concurrency(event.execution, run.maxConcurrency);
          const queued = { type: 'queued', at };
          const listed = new Set(event.avits.map(avit => queueAvit(avit, queued)));
          // The Workbench's order is the review order, and so decides which AVITs have a card from the start.
          run.order = [...run.order.filter(item => !listed.has(item)), ...listed];
          for (const [index, item] of run.order.entries()) {
            item.index = index;
            if (index < run.shown) draw(item);
            else if (item.node && !run.recent.has(item)) undraw(item);
            if (!item.node) continue;
            fromTasks(item);
            if (listed.has(item)) avits.append(item.node);
          }
          {
            const owners = [
              plural(event.sctasks?.length || 0, 'SCTASK'),
              plural(event.issts?.length || 0, 'ISST'),
            ]
              .filter(label => !label.startsWith('0 '))
              .join(' and ');
            runLog(
              at,
              '',
              'Queued',
              `${plural(event.avits.length, 'AVIT')} to review${owners ? ` (including the AVITs of ${owners})` : ''}`,
            );
          }
          if (event.truncated)
            runLog(
              at,
              '',
              'Limit',
              `Only the first ${event.truncated.reviewed} of ${event.truncated.total} AVITs are reviewed (maximum ${event.max || event.truncated.reviewed} per run); ${event.truncated.skipped.length} skipped: ${event.truncated.skipped.join(', ')}`,
              'warning',
            );
          break;
        }
        case 'avit_item': {
          // A kept review's ServiceNow update retry (writebackRetry), during or after the set,
          // updates only the card whose own final event kept that review (keptId), so a retry of a
          // review another set kept, even of the same AVIT, leaves this set's cards and counts.
          if (foreignRetry(event)) return;
          const item = avitItem(event.avit);
          const stamped = event.at ? event : { ...event, at };
          if (event.target) item.target = event.target;
          if (event.action === 'cleanup-warning') {
            keep(item, stamped);
            runLog(at, event.avit, 'Cleanup pending', event.detail || '', 'warning');
            break; // Preserve the completed review's verdict and terminal stage.
          }
          if (event.tool) {
            begin(item);
            const fresh = !item.events.at(-1)?.tool;
            keep(item, stamped);
            if (fresh)
              runLog(at, event.avit, 'Reviewing', 'Model inspecting the repository', 'tool');
            break;
          }
          const { label, detail, kind } = described(event);
          if (event.done) {
            if (event.stage === 'cancelled' && !item.began && !item.node)
              runLogCancelled(at, label, detail);
            else runLog(at, event.avit, label, detail, kind);
            end(item, resultOf(event));
            // The review kept for a ServiceNow update retry, if this final event kept one: a
            // retry's last step names it again while it stays kept, and none once it is removed.
            item.keptId = typeof event.writeback?.id === 'string' ? event.writeback.id : null;
          } else {
            runLog(at, event.avit, label, detail, kind);
            if (event.stage !== 'queued') begin(item);
          }
          keep(item, stamped);
          for (const number of run.avitTasks.get(event.avit) || []) {
            const task = run.tasks.get(number);
            const chip = task.chips.get(event.avit);
            if (chip) paintChip(chip, event.avit);
            taskProgress(task);
          }
          break;
        }
        case 'avit_batch_complete':
          run.status = event.cancelled ? 'cancelled' : 'complete';
          runLog(
            at,
            '',
            event.cancelled ? 'Stopped' : 'Complete',
            event.cancelled
              ? 'The set was stopped; finished items keep their results'
              : 'Every item has reached a final state',
            event.cancelled ? 'warning' : 'success',
          );
          settle();
          break;
        case 'avit_batch_error':
          run.status = run.events > 1 ? 'interrupted' : 'error';
          run.error = event.message || 'The set could not start';
          runLog(at, '', 'Error', run.error, 'error');
          settle();
          break;
        case 'fp_interrupted':
          if (run.status !== 'running' && run.status !== 'expanding') return;
          // ended: the Workbench finished the set while this page was away and no longer has it, so
          // its outcome is unknown here; not a failure.
          run.status = event.ended === true ? 'ended' : 'interrupted';
          runLog(
            at,
            '',
            event.ended === true ? 'Ended' : 'Interrupted',
            event.detail || 'The connection closed before the set finished',
            event.ended === true ? 'warning' : 'error',
          );
          settle();
          break;
        default:
          return;
      }
      if (replaying) reveal();
      else summarize();
    }
    /** A retry step for no card of this set: no card's final event kept that review. */
    function foreignRetry(event) {
      return !!event.writebackRetry && run.avits.get(event.avit)?.keptId !== event.writebackRetry;
    }
    /** Nothing is still in progress once the run ends: stop every spinner. */
    function settle() {
      stopping = waiting = false;
      run.active = 0;
      for (const item of [...run.avits.values(), ...run.tasks.values()]) {
        item.active = false;
        item.node?.classList.remove('active');
      }
    }
    function renderOutcome(item, event) {
      const list = item.node.querySelector('.avit-outcome');
      list.replaceChildren();
      const o = event.outcome || {};
      const semgrep = o.semgrep || [];
      const diagnostics = [event.detail || '', ...semgrep].join('\n');
      if (o.attached) list.append(el('li', '', 'PDF report attached to the AVIT'));
      if (o.closed === true)
        list.append(el('li', '', 'Closed as false positive with the Threatlint work note'));
      if (/Semgrep affected IDs\/count differ from the requested branch scope/i.test(diagnostics)) {
        list.append(
          el(
            'li',
            'fp-status-warn',
            'Review the triage audit and reconcile the affected findings before making any further Semgrep updates.',
          ),
        );
      }
      if (o.closed === 'state not applied')
        list.append(
          el(
            'li',
            '',
            'ServiceNow did not keep the closed state/substate (check its business rules)',
          ),
        );
      if (o.leftOpen)
        list.append(
          el('li', '', 'Left open with the Threatlint work note and the report attached.'),
        );
      for (const line of semgrep) {
        if (
          line.replace(/^[✓!]\s*/, '') === event.detail ||
          (event.stage === 'rule-not-tuned' && line.startsWith('! Rule not tuned:'))
        )
          continue;
        list.append(el('li', '', line.replace(/^[✓!]\s*/, 'Semgrep: ')));
      }
      if (
        o.triageReason &&
        o.triageReason !== event.detail &&
        !semgrep.some(line => line.includes(o.triageReason))
      )
        list.append(el('li', 'fp-status-warn', o.triageReason));
    }
    function renderPullRequest(item, result) {
      const actions = item.node.querySelector('.avit-actions');
      actions.replaceChildren();
      if (result.status === 'skipped') {
        actions.append(el('span', 'small subtle', `Fix PR: ${result.reason}`));
        return;
      }
      let url;
      try {
        url = new URL(result.url);
      } catch {
        return;
      }
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash)
        return;
      const ado =
        url.hostname === 'dev.azure.com' && /\/_git\/[^/]+\/pullrequest\/\d+$/i.test(url.pathname);
      let github = false;
      if (item.target?.scm === 'github') {
        try {
          const repository = new URL(item.target.web_url);
          const prefix = repository.pathname.replace(/\/$/, '') + '/pull/';
          github =
            repository.protocol === 'https:' &&
            !repository.username &&
            !repository.password &&
            url.origin === repository.origin &&
            url.pathname.startsWith(prefix) &&
            /^\d+$/.test(url.pathname.slice(prefix.length));
        } catch {
          /* A GitHub PR link needs its reviewed repository URL. */
        }
      }
      if (!ado && !github) return;
      const link = el(
        'a',
        'small',
        result.draft === true ? 'Open draft fix PR ↗' : 'Open fix PR ↗',
      );
      link.href = url.href;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      actions.append(link);
    }

    // ── Session persistence ──
    function remember(event) {
      if (!persist) return;
      if (event.type === 'fp_run_start') {
        stored = [];
        copied = true;
      }
      if (!copied) return;
      const last = stored[stored.length - 1];
      // Consecutive tool calls on one AVIT are stored as one event with a repeat count.
      if (event.tool && last?.tool && last.avit === event.avit)
        last.repeat = (last.repeat || 1) + 1;
      else if (stored.length < MAX_STORED || event.done || event.type !== 'avit_item')
        stored.push(event);
      clearTimeout(saveTimer);
      if (stored.length > MAX_COPIED) dropCopy();
      else saveTimer = setTimeout(save, 200);
    }
    /** Too long a log to copy: only its first event stays, which names the run. */
    function dropCopy() {
      stored.length = 1;
      copied = false;
      forgetCopy();
    }
    function forgetCopy() {
      try {
        (window.ThreatlintProfile?.sessionStorage || sessionStorage).removeItem(storeKey);
      } catch {
        /* nothing was stored */
      }
    }
    function save(retry = true) {
      if (discarded) return;
      try {
        (window.ThreatlintProfile?.sessionStorage || sessionStorage).setItem(
          storeKey,
          JSON.stringify(stored),
        );
      } catch (error) {
        // The history stays on the page; a full store may make room by dropping an older set's log.
        if (retry && onSaveError?.(error)) save(false);
      }
    }

    function handle(event) {
      const stamped = event.at ? event : { ...event, at: new Date().toISOString() };
      // A write-back retry never starts a set's view: with no set shown, or no card of it that kept
      // the review, its steps show nowhere here and are not stored.
      if (stamped.writebackRetry && (!run.startedAt || foreignRetry(stamped))) return;
      if (stamped.type !== 'fp_run_start' && !run.startedAt && stamped.type !== 'avit_batch_error')
        apply({ type: 'fp_run_start', at: stamped.at, avits: [], sctasks: [] });
      remember(stamped);
      apply(stamped);
    }
    /** Applies a whole log (restore and replay) without storing it again event by event. */
    function applyAll(events) {
      const trimmed = log.dataset.trimmed;
      persist = false;
      try {
        try {
          deferred(events);
        } catch {
          // Apply the log again one summary at a time, from its fp_run_start, so a log that fails
          // stops where, and with the error and summary, it always did.
          replaying = null;
          if (trimmed === undefined) delete log.dataset.trimmed;
          else log.dataset.trimmed = trimmed;
          stepwise(events);
        }
      } finally {
        replaying = null;
        persist = true;
      }
    }
    /**
     * Applies the log with each event's summary and log follow left out, then does them once.
     * apply() still shows the section and opens or shuts the log after each event (reveal), as
     * summarize() would. Every log starts with fp_run_start, which empties the log, and nothing
     * scrolls it during the synchronous loop, so each entry was followed and the last write left
     * it at the bottom; foldLog() makes that write early if the log opens or shuts, and live
     * following resumes from there.
     * The summary also runs before each later fp_run_start. The only value apply() accepts and the
     * summary fails on is a task number that is not text, and it stays until fp_run_start resets
     * the run, so a summary that would fail after any event fails at the next of these points and
     * applyAll() applies the log again stepwise, stopping where live application stops.
     */
    function deferred(events) {
      // Of a log with more events than the activity log shows, only the newest entries are drawn, at the end.
      const replay = { follow: true, lines: events.length > MAX_LOG ? [] : null };
      replaying = replay;
      for (const [index, event] of events.entries()) {
        if (index && event?.type === 'fp_run_start') summarize();
        apply(event);
      }
      replaying = null;
      if (replay.lines) {
        if (replay.lines.length > MAX_LOG) log.dataset.trimmed = '1';
        for (const line of replay.lines.slice(-MAX_LOG)) logLine(line);
        countLog();
      }
      drawBeyond();
      if (replay.follow) log.scrollTop = log.scrollHeight;
      summarize();
    }
    function stepwise(events) {
      for (const event of events) apply(event);
    }
    /** The parts of summarize() later events depend on: the section shown, the log open or shut. */
    function reveal() {
      section.classList.remove('hidden');
      foldLog();
    }
    function foldLog() {
      const running = run.status === 'running' || run.status === 'expanding';
      if (running || logBox.dataset.userToggled || run.status === 'idle') return;
      const open = run.status !== 'complete' || run.events <= 40;
      if (replaying?.follow && open !== logBox.open) {
        log.scrollTop = log.scrollHeight;
        replaying.follow = false;
      }
      logBox.open = open;
    }
    /** Shows this browser session's last run on load, before the Workbench is reached. Returns true when shown.
     *  It is not marked interrupted here: the run may still be going, and the server's replay decides. */
    function restore() {
      let events = [];
      try {
        events = JSON.parse(
          (window.ThreatlintProfile?.sessionStorage || sessionStorage).getItem(storeKey) || '[]',
        );
      } catch {
        events = [];
      }
      if (!Array.isArray(events) || !events.length || events[0]?.type !== 'fp_run_start')
        return false;
      stored = events;
      applyAll(events);
      return true;
    }
    /** Replaces the page's view with the Workbench's authoritative log of the current or last run. */
    function replay(events) {
      if (!Array.isArray(events) || events[0]?.type !== 'fp_run_start') return false;
      applyAll(events);
      // Same bound as live storage: past MAX_STORED, keep only final outcomes and task/run events.
      stored = events.filter(
        (event, index) => index < MAX_STORED || event.done || event.type !== 'avit_item',
      );
      clearTimeout(saveTimer);
      copied = true;
      if (stored.length > MAX_COPIED) dropCopy();
      else save();
      return true;
    }

    function setTitle(name) {
      title.textContent = name;
      stop?.setAttribute('aria-label', `Stop ${name}`);
    }

    reset();
    setTitle(heading);
    return {
      element: container,
      setTitle,
      /** A stop was asked for (or refused: false); the header says so until the run ends. */
      setStopping(flag) {
        stopping = !!flag && (run.status === 'running' || run.status === 'expanding');
        if (run.status !== 'idle') summarize();
      },
      /** The Workbench took the set in, and it waits for one of the running sets to end. */
      setWaiting(flag) {
        waiting = !!flag;
        if (run.status !== 'idle') summarize();
      },
      /** The run as this view has it, for a list row when the Workbench has no summary of it. */
      summary() {
        const results = { ...run.tally };
        return {
          status: run.status,
          total: Math.max(run.total, run.avits.size),
          done: RESULTS.reduce((sum, result) => sum + results[result], 0),
          results,
          startedAt: run.startedAt,
          input: run.input,
        };
      },
      /** Called once the detached view is in the document again: the log follows its newest entry. */
      mounted() {
        log.scrollTop = log.scrollHeight;
      },
      /** Forgets this view's stored log, and stops writing it for good. */
      discard() {
        clearTimeout(saveTimer);
        discarded = true;
        forgetCopy();
      },
      start(plan) {
        handle({
          type: 'fp_run_start',
          avits: plan.avits,
          sctasks: plan.sctasks,
          issts: plan.issts,
          model: plan.model,
          execution: plan.execution,
        });
      },
      handle,
      restore,
      replay,
      get runId() {
        return stored[0]?.runId || null;
      },
      /** The set no longer runs on the Workbench: interrupted, or `ended` there while this page was away. */
      interrupt(detail, ended = false) {
        handle({ type: 'fp_interrupted', detail, ...(ended ? { ended: true } : {}) });
      },
      get running() {
        return run.status === 'running' || run.status === 'expanding';
      },
    };
  }

  function concurrency(execution, fallback) {
    return Number.isInteger(execution?.maxConcurrency) &&
      execution.maxConcurrency >= 1 &&
      execution.maxConcurrency <= 8
      ? execution.maxConcurrency
      : fallback;
  }

  /** Mirrors the server's parseBatchInput: AVIT, SCTASK, ISST, and RITM numbers in any mix, in input order, deduplicated. */
  function parseInput(text) {
    const tokens = [
      ...new Set(
        String(text || '')
          .toUpperCase()
          .split(/[\s,;]+/)
          .filter(Boolean),
      ),
    ];
    const invalid = tokens.filter(
      token =>
        !/^AVIT\d{7,15}$/.test(token) &&
        !/^SCTASK\d{7,10}$/.test(token) &&
        !/^ISST\d{7,15}$/.test(token) &&
        !/^RITM\d{7,10}$/.test(token),
    );
    if (invalid.length)
      throw new Error(
        `Not an AVIT, SCTASK, ISST, or RITM number: ${invalid.slice(0, 5).join(', ')} (expected AVIT plus 7 to 15 digits, e.g. AVIT000000095938462; SCTASK plus 7 to 10 digits, e.g. SCTASK14120565; ISST plus 7 to 15 digits, e.g. ISST0012345; or RITM plus 7 to 10 digits, e.g. RITM0012345)`,
      );
    return {
      order: tokens,
      avits: tokens.filter(token => token.startsWith('AVIT')),
      sctasks: tokens.filter(token => /^SCTASK\d{7,10}$/.test(token)),
      issts: tokens.filter(token => /^ISST\d{7,15}$/.test(token)),
      ritms: tokens.filter(token => /^RITM\d{7,10}$/.test(token)),
    };
  }

  window.ThreatlintFpRun = { create, parseInput, recordLink };
})();
