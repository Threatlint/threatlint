'use strict';

/** Catalog, workspaces (local folders and HTTPS clones), reports, and the local model list. */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { AGENTS, AGENT_ALIASES, SKILLS, publicAgent, canonicalAgentId } = require('../agents.cjs');
const { parseReport } = require('../reports.cjs');
const { primaryFinding } = require('../report-one-page.cjs');
const { listConfiguredModels } = require('../model-discovery.cjs');
const { handle, HttpError } = require('../http.cjs');
const servicenow = require('../servicenow.cjs');
const catalog = require('../model-catalog.cjs');
const { modelPolicy } = require('../model-policy.cjs');
const { createWorkspaces } = require('../workspaces.cjs');
const { createServiceSettings } = require('../service-settings.cjs');

const EXAMPLES = path.join(__dirname, '../../examples');
const expandHome = value => value.replace(/^~(?=\/|$)/, os.homedir());

/** copies are those that ThreatLint made of repositories (repository-copies.cjs). */
function registerWorkspaceRoutes(
  app,
  { store, reports, build, integrations = {}, terminal, diskLimits, copies },
) {
  const credentialSources = integrations.credentialSources || catalog.credentialSources;
  const settings = createServiceSettings({ integrations });
  const { sessions } = store;
  const workspaces = createWorkspaces({ store, integrations, diskLimits });
  const sessionFor = id =>
    sessions.get(id) ||
    (() => {
      throw new HttpError('Session not found', 404);
    })();

  app.get(
    '/api/config',
    handle(async () => {
      // The UI's first render waits for this, so the independent probes run at the same time.
      // Each starts inside an async function, so a synchronous throw becomes a handled rejection.
      const [providers, semgrep] = await Promise.all([
        (async () => credentialSources())(),
        (async () => (integrations.semgrepVersion || servicenow.semgrepVersion)())(),
      ]);
      return {
        desktop: !!process.versions.electron,
        persistent: !!store.directory,
        build,
        providers,
        modelPolicy: modelPolicy(),
        semgrep,
        semgrepAgents: [...servicenow.SEMGREP_AGENTS],
        // Retired agent ids the browser maps when it reads saved custom workflows.
        agentAliases: { ...AGENT_ALIASES },
        servicenow: {
          ...servicenow.access(),
          instance: process.env.THREATLINT_SNOW_INSTANCE || '',
        },
      };
    }),
  );
  app.get(
    '/api/semgrep/engine',
    handle(() => (integrations.semgrepEngineStatus || require('../semgrep-engine.cjs').status)()),
  );
  // Saved ServiceNow connection (shared with the CLI). GET never returns the secret.
  app.get(
    '/api/servicenow/settings',
    handle(() => settings.serviceNow()),
  );
  app.post(
    '/api/servicenow/settings',
    handle(req => settings.saveServiceNow(req.body || {})),
  );
  // Semgrep API token for rule tuning and triage. GET never returns the token.
  app.get(
    '/api/semgrep/settings',
    handle(() => settings.semgrep()),
  );
  app.post(
    '/api/semgrep/settings',
    handle(req => settings.saveSemgrep(req.body)),
  );
  // Required credentials for AVIT review, by source only (`threatlint setup --check`).
  app.get(
    '/api/setup/status',
    handle(async () => ({
      items: await require('../python-cli.cjs').setupStatus(integrations.threatlintCli),
    })),
  );
  app.get('/api/agents', (_req, res) => res.json(Object.values(AGENTS).map(publicAgent)));
  app.get('/api/skills', (_req, res) => res.json(Object.values(SKILLS)));
  app.get('/api/examples/fp-review', (_req, res) =>
    res.json({
      ...parseReport(
        fs.readFileSync(path.join(EXAMPLES, 'fp-review.md'), 'utf8'),
        'appsec-findings-reviewer',
      ),
      example: true,
    }),
  );
  app.get('/api/examples/runtime', (_req, res) =>
    res.json(JSON.parse(fs.readFileSync(path.join(EXAMPLES, 'runtime-scan.json'), 'utf8'))),
  );

  // Models the configured (or session) credential can use, for the settings dropdown. POST keeps a typed key out of URLs and logs.
  // This is the page's Load models, so for Copilot it reads the GitHub CLI token again (refreshCli).
  app.post(
    '/api/models',
    handle(req => listConfiguredModels(req.body, integrations, { refreshCli: true, terminal })),
  );
  app.get(
    '/api/lmstudio/models',
    handle(req =>
      listConfiguredModels(
        {
          provider: 'lmstudio',
          baseUrl: typeof req.query.baseUrl === 'string' ? req.query.baseUrl : undefined,
        },
        integrations,
      ),
    ),
  );

  app.get(
    '/api/fs/browse',
    handle(req => {
      let requested;
      try {
        requested = fs.realpathSync(
          expandHome(typeof req.query.path === 'string' ? req.query.path : os.homedir()),
        );
      } catch (error) {
        throw new HttpError(`Cannot browse directory: ${error.message}`);
      }
      if (!fs.statSync(requested).isDirectory()) throw new HttpError('Not a directory');
      const entries = fs
        .readdirSync(requested, { withFileTypes: true })
        .filter(entry => entry.isDirectory())
        .map(entry => ({
          name: entry.name,
          isRepo: fs.existsSync(path.join(requested, entry.name, '.git')),
        }))
        .sort((a, b) => Number(b.isRepo) - Number(a.isRepo) || a.name.localeCompare(b.name));
      return {
        path: requested,
        parent: path.dirname(requested) === requested ? null : path.dirname(requested),
        entries,
      };
    }),
  );

  app.get('/api/sessions', (_req, res) =>
    res.json(
      workspaces.list().map(workspace => {
        const { files = null, reason } = copies.state(sessions.get(workspace.id)) ?? {};
        return { ...workspace, files, ...(reason ? { filesReason: reason } : {}) };
      }),
    ),
  );

  // The repository path is chosen by the local user on purpose: this loopback runner reviews their own folders.
  app.post(
    '/api/session/local',
    handle(req => workspaces.open(req.body)),
  );
  app.post(
    '/api/session/clone',
    handle(req => workspaces.clone(req.body)),
  );
  app.get(
    '/api/session/:id',
    handle(req => workspaces.get(req.params.id)),
  );
  app.get(
    '/api/session/:id/reports',
    handle(req => sessionFor(req.params.id).reports.map(reports.metadata).reverse()),
  );

  app.delete(
    '/api/session/:id/reports/:reportId',
    handle(req => {
      const session = sessionFor(req.params.id);
      const report = session.reports.find(item => item.id === req.params.reportId);
      if (!report || report.sessionId !== session.id) throw new HttpError('Report not found', 404);
      try {
        reports.remove(report);
      } catch {
        throw new HttpError(
          'The saved report could not be deleted. Check that the local report storage is writable.',
          500,
        );
      }
      return { id: report.id };
    }),
  );

  // A person asked for it and confirmed it: also a copy with changes goes. The workspace and its reports stay.
  app.delete(
    '/api/session/:id/files',
    handle(async req => {
      const session = sessionFor(req.params.id);
      await copies.discard(session);
      return { id: session.id };
    }),
  );

  app.get(
    '/api/report/:sessionId/:agentId/:ts/onepager',
    handle(async (req, res) => {
      const { sessionId, ts } = req.params;
      // An old link or stored report may name a retired agent id; either id finds the report.
      const agentId = canonicalAgentId(req.params.agentId);
      const report = sessions
        .get(sessionId)
        ?.reports.find(
          item => canonicalAgentId(item.agentId) === agentId && String(item.timestamp) === ts,
        );
      if (!report) throw new HttpError('Report not found', 404);
      const onePager = require('../one-pager.cjs');
      // A Threat Model or Architecture Review has one page for the whole review, and none per finding.
      const review = onePager.reviewKind(agentId);
      const findingId = req.query.finding;
      if (review && findingId !== undefined) throw new HttpError(onePager.WHOLE_REVIEW_ONLY);
      if (
        findingId !== undefined &&
        (typeof findingId !== 'string' ||
          !/^[A-Z][A-Z0-9]*-\d+$/.test(findingId) ||
          findingId.length > 40)
      ) {
        throw new HttpError('Choose a finding from this report');
      }
      let parsed;
      try {
        parsed = reports.read(report);
      } catch {
        throw new HttpError('The report file is no longer available', 404);
      }
      // With no finding named, a specialist security review also gets the page for the whole review.
      const summary = findingId === undefined ? onePager.summaryKind(agentId) : '';
      const finding = summary
        ? null
        : findingId
          ? parsed.findings.find(item => item.id === findingId)
          : primaryFinding(parsed.findings);
      if (!summary && !finding)
        throw new HttpError(
          findingId ? 'Finding not found in this report' : 'This report has no findings to export',
          404,
        );
      const pdf = await onePager.render(
        report.mdPath,
        summary ? { review: summary } : { findingId: finding.id },
      );
      const name = summary ? `${agentId}-${ts}` : finding.id;
      res
        .type('application/pdf')
        .attachment(`${onePager.PREFIX}${name}-threatlint-review.pdf`)
        .send(pdf);
    }),
  );

  app.get('/api/report/:sessionId/:agentId/:ts/:fmt', (req, res) => {
    const { sessionId, ts, fmt } = req.params;
    const agentId = canonicalAgentId(req.params.agentId);
    const report = sessions
      .get(sessionId)
      ?.reports.find(
        item => canonicalAgentId(item.agentId) === agentId && String(item.timestamp) === ts,
      );
    if (!report) return res.status(404).json({ error: 'Report not found' });
    if (fmt === 'json') {
      try {
        return res.json({ ...reports.read(report), ...reports.metadata(report) });
      } catch {
        return res.status(404).json({ error: 'The report file is no longer available' });
      }
    }
    const filePath = { md: report.mdPath, pdf: report.pdfPath, docx: report.docxPath }[fmt];
    if (!filePath || !fs.existsSync(filePath))
      return res.status(404).json({ error: 'Report format unavailable' });
    const name = report.title
      ? report.title
          .normalize('NFKD')
          .replace(/[^\w.-]+/g, '-')
          .replace(/-+/g, '-')
          .replace(/^-|-$/g, '')
          .slice(0, 120)
      : '';
    // Express 5 applies dotfiles 'ignore' to the whole absolute path; reports live under ~/.threatlint.
    return res.download(filePath, `${name || `threatlint-${agentId}-${ts}`}.${fmt}`, {
      dotfiles: 'allow',
    });
  });
}

module.exports = { registerWorkspaceRoutes };
