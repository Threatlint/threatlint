'use strict';

/**
 * Threatlint Workbench runner. The browser and the Electron app both call createWorkbench();
 * routes live in lib/routes, the WebSocket protocol in lib/socket.cjs.
 */

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const express = require('express');
const http = require('node:http');
const { createStore } = require('./lib/store.cjs');
const { createDiskLimits, profileBudget } = require('./lib/disk-limits.cjs');
const { createRepositoryCopies } = require('./lib/repository-copies.cjs');
const { createSourceManagers } = require('./lib/scm.cjs');
const { createRuntimeScanner } = require('./lib/runtime.cjs');
const { createDashboardStore } = require('./lib/metrics.cjs');
const { createTrackerMetrics } = require('./lib/tracker-metrics.cjs');
const { createAvitAggregateStore } = require('./lib/avit-aggregate-store.cjs');
const { createReportWriter } = require('./lib/report-writer.cjs');
const { createPipeline, buildUserMessage, validateAttachment } = require('./lib/pipeline.cjs');
const { createConversations } = require('./lib/chat.cjs');
const { attachSocket } = require('./lib/socket.cjs');
const {
  securityHeaders,
  localRequest,
  activeRequestCount,
  changingRequestCount,
} = require('./lib/http.cjs');
const { hostCapabilities } = require('./lib/capabilities.cjs');
const { createGatewayRows } = require('./lib/gateway-rows.cjs');
const { registerPageFiles, registerPageShell } = require('./lib/routes/page-files.cjs');
const { registerWorkspaceRoutes } = require('./lib/routes/workspace.cjs');
const { registerModelPreferenceRoutes } = require('./lib/routes/model-preferences.cjs');
const {
  registerOrganizationModelRoutes,
  registerModelQuestionRoutes,
} = require('./lib/routes/organization-model.cjs');
const { registerUiPreferenceRoutes } = require('./lib/routes/ui-preferences.cjs');
const { createSourceService } = require('./lib/source-service.cjs');
const { registerSourceRoutes } = require('./lib/routes/sources.cjs');
const { createRuntimeHistory } = require('./lib/runtime-history.cjs');
const { registerRuntimeRoutes } = require('./lib/routes/runtime.cjs');
const { registerInsightRoutes } = require('./lib/routes/insights.cjs');
const {
  registerMetricsRoutes,
  registerOrganizationMetricsRoutes,
} = require('./lib/routes/metrics.cjs');
const { prepareProcess } = require('./lib/system-env.cjs');
const { createAvitBatch } = require('./lib/avit-batch.cjs');
const { createAvitRuns } = require('./lib/avit-runs.cjs');
const { createReviewSlots, createUpdateLane } = require('./lib/concurrency.cjs');
const { createClaims } = require('./lib/review-claims.cjs');
const { createManualWrites } = require('./lib/manual-writes.cjs');
const { createReviewSetRegistry } = require('./lib/review-set-registry.cjs');
const { createScannerRuns } = require('./lib/scanner-runs.cjs');
const { registerTriageRoutes } = require('./lib/routes/triage.cjs');
const { registerSidekickRoutes } = require('./lib/routes/sidekick.cjs');
const { registerScanImportRoutes, scanImportBodyParsers } = require('./lib/routes/scan-import.cjs');
const { createOrganizationModel } = require('./lib/organization-model.cjs');
const { createModelQuestions, createWorkerModel } = require('./lib/model-questions.cjs');
const { createScanImports } = require('./lib/scan-import/jobs.cjs');
const { createBinaryScans } = require('./lib/binary-scan.cjs');
const { createBinaryScanFiling } = require('./lib/binary-scan-filing.cjs');
const { registerBinaryScanRoutes, binaryScanBodyParsers } = require('./lib/routes/binary-scan.cjs');
const { createUploadDeadline } = require('./lib/upload-deadline.cjs');
const { createDesignInputs } = require('./lib/design-inputs.cjs');
const {
  registerDesignInputRoutes,
  designInputBodyParsers,
} = require('./lib/routes/design-inputs.cjs');
const { createScannerBatch } = require('./lib/scanner-batch.cjs');
const { registerScannerRoutes } = require('./lib/routes/scanners.cjs');
const { createConnectionRegistries } = require('./lib/connection-registries.cjs');
const { registerManagementRoutes } = require('./lib/routes/management.cjs');
const {
  registerOrganizationIntegrationRoutes,
} = require('./lib/routes/organization-integrations.cjs');
const { createSavedSourceActivator } = require('./lib/saved-sources.cjs');
const {
  activationInput,
  activationAuth,
  checkoutInputs,
} = require('./lib/connection-activation.cjs');
const {
  scmHandoff,
  azureOrganizations,
  handedInputs,
  handoffFor,
} = require('./lib/scm-handoff.cjs');
const { privateHostsAllowed } = require('./lib/pinned-https.cjs');
const { sealSecretsAtStart } = require('./lib/seal-at-start.cjs');
const { createSecurityScanner } = require('./lib/security-scanner.cjs');
const { registerSecurityScannerRoutes } = require('./lib/routes/security-scanner.cjs');
const { ingestionFromScan } = require('./lib/finding-intelligence.cjs');
const { createScopedIntelligence } = require('./lib/scoped-intelligence.cjs');
const { createScopedRuntime } = require('./lib/scoped-runtime.cjs');
const { createWorkScope } = require('./lib/work-scope.cjs');
const { createDesktopAccess } = require('./lib/desktop-access.cjs');
const { registerFindingIntelligenceRoutes } = require('./lib/routes/finding-intelligence.cjs');
const { createLocalReportLibrary } = require('./lib/report-library.cjs');
const {
  registerLibraryRoutes,
  registerInternalLibraryRoutes,
} = require('./lib/routes/library.cjs');
const { registerWorkerRoutes } = require('./lib/routes/worker.cjs');
const { sharedLibraryConfig } = require('./lib/shared-library/config.cjs');
const { pauseStoredGitHubSession } = require('./lib/shared-library/session-file.cjs');
const { registerSharedStatusRoutes } = require('./lib/routes/shared-status.cjs');
const { registerSharedLibraryRoutes } = require('./lib/routes/shared-library.cjs');
const { registerSharedOrganizationRoutes } = require('./lib/routes/shared-organizations.cjs');
const { registerSharedMemberRoutes } = require('./lib/routes/shared-members.cjs');
const { registerSharedGithubAccessRoutes } = require('./lib/routes/shared-github-access.cjs');
const { registerOrganizationDecisionRoutes } = require('./lib/routes/organization-decisions.cjs');
const { registerWorkingCopyRoutes } = require('./lib/routes/working-copies.cjs');
const { createWorkingCopies, copyIn } = require('./lib/working-copies.cjs');
const { registerGitHubSignInRoutes } = require('./lib/routes/github-sign-in.cjs');
const { sayOpenFolders, secretFolder } = require('./lib/private-folder.cjs');
const { threatlintHome } = require('./lib/secret-box.cjs');
const {
  createLaunchGuard,
  announceLaunchLinks,
  stopOnSignals,
  LAUNCH_TOKEN_HEADER,
  TOKEN_USED,
} = require('./lib/launch-secret.cjs');
const { createMcpAccess, workbenchFolder } = require('./lib/mcp-access.cjs');

const BODY_LIMIT = '7mb';
const DEFAULT_PORT = 3000;

function defaultStorageDir() {
  if (process.env.NODE_TEST_CONTEXT) return null;
  return workbenchFolder();
}

function buildInfo() {
  try {
    const stamped = JSON.parse(process.env.THREATLINT_BUILD_INFO || 'null');
    if (stamped) return stamped;
  } catch {
    /* fall through to live source */
  }
  return { fingerprint: 'source', commit: 'live', version: require('./package.json').version };
}

/**
 * options: storageDir, sourceManagers, runtimeScanner (test seams),
 * launchSecret (the desktop's per-launch secret, lib/launch-secret.cjs: every API request, every
 * request that is not a GET or HEAD and every WebSocket upgrade must carry it; without one nothing
 * changes until enableLaunchTokens(), which `npm start` calls),
 * requireSignIn (the desktop app: nothing is started or changed while nobody is signed in to the team
 * library, lib/desktop-access.cjs; off by default, so `npm start` and a profile worker work without),
 * claims and updateLane (test seams: the record claims and update lane every set and every manual write share),
 * diskLimits (test seam: what decides whether a clone or checkout may start, lib/disk-limits.cjs),
 * runProvider (replaces model calls for reviews and conversations in tests/recordings),
 * integrations ({ semgrepVersion, fetchImpl, readParameters, semgrepToken, threatlintCli, convertToPdf } for external I/O;
 * scmCredentials replaces the source-control hand-off of CLI runs, managedSources the saved source rows).
 */
function createWorkbench(options = {}) {
  // OS certificate store and the user's PATH, so gateways behind TLS inspection and CLIs like `gh` work from the Dock.
  prepareProcess();
  // What this app can do, asked here and nowhere below. gateway holds what the web gateway hands to its
  // worker, and is null on the person's own computer.
  const host = hostCapabilities();
  const gateway = host.handOff ? createGatewayRows() : null;
  const app = express();
  app.disable('x-powered-by');
  // Before the first route: the router reads it once. Express otherwise answers /API/x as /api/x; the
  // launch guard ignores case either way, and this turns a mixed-case API path into a 404 as well. A
  // profile worker has no launch secret and keeps today's routing, so the web portal answers the
  // mixed-case paths it answers now (ui-preferences.test.cjs sends PUT /API/UI-PREFERENCES/).
  if (!host.handOff) app.set('case sensitive routing', true);
  const server = http.createServer(app);
  // A binary of 100 MB may take longer to arrive than the server gives every other request.
  const uploads = createUploadDeadline(server);
  const mcpAccess = createMcpAccess();
  const launch = createLaunchGuard({ secret: options.launchSecret, mcp: mcpAccess });
  const store = createStore(options.storageDir ?? defaultStorageDir());
  // The open organization (lib/shared-library/index.cjs), asked only once all of this is made. A worker of
  // the web gateway has no team library, so all of its work is in one scope.
  const work = createWorkScope({
    current: () => shared?.scope() ?? null,
    start: named => shared?.workContext(named) ?? null,
    endsWork: organization => shared?.endsWork(organization) ?? false,
  });
  const reports = createReportWriter(store, {
    convertToPdf: options.integrations?.convertToPdf,
    workContext: named => work.start(named),
  });
  // Whose work this is (lib/work-scope.cjs). Routes, the socket and MCP get the store and the reports as
  // the scope open now sees them; what runs keeps the real ones.
  const shownStore = work.store(store);
  const shownReports = work.reports(reports);
  // One for everything here that clones or checks out. Only a server that people share gives a profile a budget.
  const diskLimits =
    options.diskLimits ||
    createDiskLimits({
      budget: host.handOff ? profileBudget() : null,
      makeRoom: asked => copies.makeRoom(asked),
    });
  // One for all that uses the files of a workspace: a clone goes after its last scan and comes back when it is needed.
  const copies = createRepositoryCopies({
    store,
    diskLimits,
    restoreSource: (...asked) => sources.restore(...asked),
    lookup: options.integrations?.lookup,
    execFile: options.integrations?.execFile,
  });
  const scm = options.sourceManagers || createSourceManagers({ diskLimits });
  const activateSavedSource = createSavedSourceActivator(scm);
  const resolveSource = require('./lib/source-context.cjs').createSourceResolver({ scm, store });
  const runtime = createScopedRuntime(
    require('./lib/runtime-sandbox.cjs').createSandboxRuntime({
      live: options.runtimeScanner || createRuntimeScanner(),
      store,
      resolveSource,
      spawnImpl: options.integrations?.runtimeSpawn,
      diskLimits,
      copies,
    }),
    { work },
  );
  const history = createRuntimeHistory(runtime);
  const dashboards = createDashboardStore(store.directory);
  const trackerMetrics = createTrackerMetrics(store.directory);
  const scannerPolicies = require('./lib/scanner-policies.cjs').createScannerPolicies(
    store.directory,
  );
  const avitAggregate = createAvitAggregateStore(store.directory);
  const designInputs = createDesignInputs();
  const intelligence = createScopedIntelligence({
    directory: store.directory,
    work,
    organizationFor: () => shared?.organizationData() ?? null,
    copyOf: (id, repoPath) => copyIn(shownStore, id, repoPath),
  });
  let securityScanner;
  /** The open organization's connections (shared-library/organization-connections.cjs), or null. */
  const organizationRows = async asked => (shared ? shared.connections.rows(asked) : null);
  // A worker has no organizations: the web gateway knows whose it is, and comes for these questions.
  const questions = gateway ? createModelQuestions() : null;
  const organizationModel = questions
    ? createWorkerModel(questions)
    : createOrganizationModel(() => shared);
  const pipeline = createPipeline({
    sessions: store.sessions,
    reports,
    override: options.runProvider,
    integrations: options.integrations,
    designInputs,
    isSessionBusy: sessionId => securityScanner?.isBusy(sessionId) || false,
    work,
    ownTrackers: () => !work.current(),
    trackerConnections: asked => trackerConnections(asked),
    organizationModel,
    copies,
  });
  // Every review set, whatever its kind, every MCP scanner job and every model code scan take one pool of review
  // slots: the Workbench never runs more reviews than its slots.
  const reviewSlots = createReviewSlots();
  securityScanner = createSecurityScanner({
    store,
    scannerPolicies,
    integrations: options.integrations,
    isSessionBusy: sessionId => pipeline.isSessionBusy(sessionId),
    onScanComplete: (scan, session) =>
      intelligence.ledgerOf(scan.organization).ingest(ingestionFromScan(scan, session)),
    work,
    copies,
    organizationModel,
    reviewSlots,
    loopbackModels: host.capabilities.loopbackModels,
  });
  // An uploaded binary is never stored. The report of its analysis is saved, and its findings are posted
  // to the findings history, for the organization the analysis was started in (lib/binary-scan-filing.cjs).
  const binaryScans = createBinaryScans({
    integrations: options.integrations,
    work,
    filing: createBinaryScanFiling({
      store,
      reports,
      ledgerOf: organization => intelligence.ledgerOf(organization),
      // The name is known for the organization that is open; an analysis says it with its saved report.
      organizationName(organization) {
        const open = shared?.openOrganization();
        return open && open.id === organization?.org ? open.name : null;
      },
    }),
  });
  const conversations = createConversations({
    store: shownStore,
    reports: shownReports,
    runtime,
    override: options.runProvider,
    work,
    organizationModel,
    copies,
  });
  // Every review set, whatever its kind, and every MCP scanner job take the review slots above and one set of
  // record claims: a record is reviewed once. Every ServiceNow, Semgrep, fix-PR, DefectDojo and SonarQube write,
  // from a set or from a person, takes one update lane; a person's write (manualWrites) is also refused while a
  // set holds its record.
  const claims = options.claims || createClaims();
  const updateLane = options.updateLane || createUpdateLane();
  const manualWrites = createManualWrites({
    claims,
    lane: updateLane,
    work,
  });
  const scanImports = createScanImports({
    diskLimits,
    store,
    reports,
    override: options.runProvider,
    integrations: { ...options.integrations, resolveSource, sourceConnections: () => scm.list() },
    manualWrites,
    work,
    organizationModel,
    copies,
  });
  // Every saved report in this store, for the Findings page and Report library (the web gateway
  // serves those paths itself and pulls each profile's reports through /internal/library/*).
  const library = createLocalReportLibrary({
    store,
    reports,
    scanImports: { list: scanImports.listAll },
  });
  // What requests to a server someone typed go through: address-checked and pinned without a fetchImpl.
  const network = {
    fetchImpl: options.integrations?.fetchImpl,
    lookup: options.integrations?.lookup,
    allowPrivate: privateHostsAllowed(),
  };
  // The team's shared report library in a Supabase project (lib/shared-library), only when one is
  // configured: signed in, this Workbench publishes the member's reports there and /api/library/*
  // answers from it. It starts once the server listens (the default Workbench never does).
  const sharedConfig = sharedLibraryConfig();
  const shared =
    sharedConfig && !sharedConfig.error
      ? require('./lib/shared-library/index.cjs').createSharedLibrary({
          storageDir: store.directory,
          localLibrary: library,
          scanImports,
          integrations: options.integrations,
          network,
          config: sharedConfig,
        })
      : null;
  if (shared) {
    // Every saved, changed or deleted report goes through store.save: publish it (debounced).
    const save = store.save;
    store.save = (...args) => {
      const result = save(...args);
      shared.changed();
      return result;
    };
    server.once('listening', () => {
      shared.onOrganizationsChange(() => {
        work.stopEnded();
        sources.dropUnused();
        organizationModel.organizationChanged();
      });
      void shared.start().catch(() => {});
    });
  } else if (store.directory && !host.handOff) {
    // No team library this launch (no project, or settings that are not valid: a rollback release
    // carries none). Nobody shows as signed in, so a GitHub sign-in saved here is marked paused once
    // the server listens: when GitHub mode takes it up again, what was saved meanwhile is shared only
    // by that person's new answer, not their earlier one (lib/shared-library/session-file.cjs).
    server.once('listening', () => {
      try {
        pauseStoredGitHubSession(store.directory);
      } catch (error) {
        console.error(
          `Shared library: the saved GitHub sign-in could not be marked paused (${error?.code || 'error'}).`,
        );
      }
    });
  }
  const issueTrackers = require('./lib/ticket-ingestion.cjs');
  // The Integrations registry of this computer, which routes/management.cjs changes. Ask it only while a request
  // runs, never while this Workbench is made: the first question opens it (connection-registries.cjs).
  const registries = createConnectionRegistries();
  const ownConnections = () => registries.at(store.directory);
  // The source-control hand-off of each CLI run that reaches a repository (scm-handoff.cjs): a local
  // Workbench resolves its own Integrations rows for every run, minting Entra and GitHub App tokens in this
  // process; a profile worker uses the rows the gateway resolved and handed over (gateway-rows.cjs).
  const scmCredentials =
    options.integrations?.scmCredentials ||
    (async ({ work: started } = {}) => {
      if (gateway) return handoffFor(gateway.scm());
      const auth = activationAuth(network);
      const rows = await organizationRows({ kind: 'scm', purpose: 'checkout', work: started });
      // One that cannot be opened refuses the run: this computer's own sign-ins never take its place.
      if (rows) {
        const opened = await Promise.all(
          rows.map(async row => ({ isDefault: row.isDefault, ...(await row.open()) })),
        );
        return scmHandoff(opened, { resolve: row => activationInput(row, auth), only: true });
      }
      return scmHandoff(ownConnections().liveConnections(), {
        resolve: row => activationInput(row, auth),
      });
    });
  /** The Azure DevOps organizations scmCredentials() would serve, by name: it opens no secret. */
  const sourceOrganizations = async () => {
    if (gateway) return azureOrganizations(gateway.scm().map(row => ({ ...row, kind: 'scm' })));
    const rows = await organizationRows({ kind: 'scm' });
    if (rows) return azureOrganizations(rows) ?? [];
    return azureOrganizations(ownConnections().liveConnections());
  };
  const runIntegrations = { ...options.integrations, scmCredentials, sourceOrganizations };
  const scannerBatch = createScannerBatch({
    diskLimits,
    store,
    reports,
    override: options.runProvider,
    integrations: runIntegrations,
    reviewSlots,
    claims,
    updateLane,
    work,
    organizationModel,
  });
  const avitBatch = createAvitBatch({
    diskLimits,
    store,
    reports,
    override: options.runProvider,
    integrations: runIntegrations,
    reviewSlots,
    claims,
    updateLane,
    work,
    organizationModel,
  });
  // One registry: the sets that run at once, set names and retention count ServiceNow, DefectDojo and SonarQube sets together.
  const sets = createReviewSetRegistry({ slots: reviewSlots.limit, work });
  const avitRuns = createAvitRuns(avitBatch, { registry: sets, work });
  const scannerRuns = createScannerRuns(scannerBatch, { registry: sets });
  const reviews = require('./lib/mcp-reviews.cjs').createMcpReviews({
    pipeline,
    store: shownStore,
    scannerBatch,
    conversations,
  });
  const workspaces = require('./lib/workspaces.cjs').createWorkspaces({
    store: shownStore,
    diskLimits,
    integrations: options.integrations,
  });
  // A disconnected socket can leave an aborting provider operation in flight, and MCP jobs run reviews
  // and scanner reviews in the background. Keep the worker busy until those promises settle, in
  // addition to review sets and other background jobs that intentionally outlive a page.
  let socketOperations = 0;
  for (const [service, method] of [
    [pipeline, 'run'],
    [conversations, 'ask'],
    [scannerBatch, 'run'],
  ]) {
    const execute = service[method];
    service[method] = async (...args) => {
      socketOperations++;
      try {
        return await execute(...args);
      } finally {
        socketOperations--;
      }
    };
  }

  // A GitHub sign-in's start link and callback, which the system browser opens: it arrives from
  // GitHub and Supabase (a cross-site navigation) without the launch secret, so these two come before
  // the loopback guard and check their own Host and method (lib/routes/github-sign-in.cjs). They
  // answer only a GitHub sign-in that is waiting for them.
  registerGitHubSignInRoutes(app, {
    server,
    shared,
    timers: options.integrations?.sharedLibrary?.timers,
  });
  app.use(securityHeaders(server, { launch }));
  // The person's role in the open organization decides on every /api request and socket action.
  const access = createDesktopAccess({
    organization: () => shared?.openOrganization() ?? null,
    // With settings that are not valid, a sign-in with an organization open may be saved here. A
    // Workbench that does not listen (stdio) has none, and in a worker the gateway decides.
    scopeKnown: () =>
      shared ? shared.scopeKnown() : !(sharedConfig?.error && server.listening && !host.handOff),
    signedIn: options.requireSignIn === true ? () => shared?.signedIn() ?? false : null,
    capabilities: host.capabilities,
  });
  app.use(access.middleware);
  // Scan reports, design inputs and MCP support 25 MB uploads, and a binary 100 MB as the bytes it is;
  // other routes keep the 7 MB JSON limit.
  scanImportBodyParsers(app);
  binaryScanBodyParsers(app, { binaryScans, uploads });
  designInputBodyParsers(app);
  app.use('/api/mcp', express.json({ limit: require('./lib/mcp.cjs').MAX_REQUEST_BYTES }));
  app.use(express.json({ limit: BODY_LIMIT }));
  registerPageFiles(app, { webRoot: __dirname });

  // AWS SSO sign-in for connect forms that read a Parameter Store reference (secret-source.cjs). A
  // company sign-in's session reads them; otherwise the AWS CLI profile does.
  const awsLogin = require('./lib/aws-login.cjs').registerAwsLoginRoutes(
    app,
    options.integrations?.awsLogin || {},
  );
  const secretIntegrations = {
    ...options.integrations,
    readParameters: options.integrations?.readParameters || awsLogin.readParameters,
  };
  registerWorkspaceRoutes(app, {
    store: shownStore,
    reports: shownReports,
    build: buildInfo(),
    diskLimits,
    copies,
    integrations: secretIntegrations,
    terminal: host.capabilities.terminal,
  });
  // A sign-in signs Codex out, so it waits for every review, review set, agent job and model code scan in
  // this worker, not only a Codex child running now. Read at request time: some are registered below.
  const codexLogin = require('./lib/codex-login.cjs').registerCodexLoginRoutes(app, {
    ...options.integrations?.codexLogin,
    terminal: host.capabilities.terminal,
    reviewsActive: () =>
      sets.active ||
      socketOperations > 0 ||
      mcpActivity.active > 0 ||
      sidekick.active ||
      securityScanner.modelScans > 0 ||
      runtime.active === true,
  });
  registerModelPreferenceRoutes(app, { store });
  registerOrganizationModelRoutes(app, { organizationModel });
  registerUiPreferenceRoutes(app, { store });
  // The local Integrations rows the source service connects from, or null while they are unknown: the registry
  // cannot be opened, or this is a profile worker, whose rows stay with the gateway. Only an array lets the
  // source service disconnect the session of a row that is gone.
  const managedSources = () => {
    if (gateway) return null;
    try {
      return ownConnections().liveConnections();
    } catch {
      return null;
    }
  };
  const sources = createSourceService({
    store: shownStore,
    scm,
    activateSavedSource,
    integrations: { managedSources, ...options.integrations },
    ownSources: () => !work.current(),
    openOrganization: () => work.current()?.org ?? null,
    organizationSources: async () =>
      (await organizationRows({ kind: 'scm', purpose: 'source' })) ?? [],
    // For a clone that is fetched again, whose source is not connected now.
    savedInputs: async ({ provider, work: started }) => {
      if (gateway) return handedInputs(gateway.scm(), provider);
      const rows =
        (await organizationRows({ kind: 'scm', purpose: 'checkout', work: started })) ??
        ownConnections().liveConnections();
      return checkoutInputs(rows, provider, activationAuth(network));
    },
    organizationName: id =>
      shared?.status().organization?.list.find(item => item.id === id)?.name ?? null,
  });
  registerSourceRoutes(app, { sources });
  registerRuntimeRoutes(app, { runtime, history });
  // Ticket triage and Metrics use the encrypted Integrations connections. A profile worker cannot
  // read its organization's registry, which the gateway keeps: before each request that may need a
  // tracker, the gateway hands the worker the rows triage and Metrics use (gateway-rows.cjs). A legacy
  // tracker-<id>.json is still read when there is no row.
  const trackerConnections = async ({ provider, work: started } = {}) => {
    if (gateway) return gateway.trackers();
    const asked = { kind: 'tracker', provider, purpose: 'tickets', work: started };
    const rows = await organizationRows(asked);
    if (rows) return rows;
    return ownConnections().state.connections;
  };
  registerInsightRoutes(app, {
    conversations,
    loopbackModels: host.capabilities.loopbackModels,
  });
  registerOrganizationMetricsRoutes(app, {
    organizationFor: () => shared?.organizationData() ?? null,
  });
  registerMetricsRoutes(app, {
    store: shownStore,
    history,
    dashboards,
    trackerMetrics,
    avitAggregate,
    integrations: options.integrations,
    trackerConnections,
  });
  registerTriageRoutes(app, {
    diskLimits,
    reports: shownReports,
    scannerPolicies,
    integrations: options.integrations,
    manualWrites,
    organizationModel,
    work,
    copies,
  });
  const sidekick = registerSidekickRoutes(app, {
    integrations: runIntegrations,
    manualWrites,
    work,
  });
  registerScanImportRoutes(app, { scanImports });
  issueTrackers.registerIssueTrackerRoutes(app, {
    scanImports,
    integrations: options.integrations,
    connections: trackerConnections,
    ...(gateway ? { choices: async () => gateway.choices() } : {}),
  });
  registerDesignInputRoutes(app, { designInputs });
  registerScannerRoutes(app, { scannerBatch, scannerRuns, integrations: secretIntegrations });
  registerSecurityScannerRoutes(app, { securityScanner });
  registerBinaryScanRoutes(app, { binaryScans });
  const twoShellFleet = require('./lib/two-shell-fleet.cjs').createTwoShellFleet({
    diskLimits,
    sources,
    store,
    pipeline,
    integrations: options.integrations,
    work,
    organizationModel,
  });
  require('./lib/routes/two-shell.cjs').registerTwoShellRoutes(app, { twoShellFleet });
  registerFindingIntelligenceRoutes(app, { intelligence, store: shownStore });
  registerWorkingCopyRoutes(app, {
    copies:
      shared &&
      createWorkingCopies({
        store: shownStore,
        reports: shownReports,
        library: shared.library,
        work,
        diskLimits,
      }),
  });
  registerOrganizationDecisionRoutes(app, {
    organizationFor: () => shared?.organizationData() ?? null,
  });
  registerLibraryRoutes(app, { library: shared?.library || library });
  registerSharedStatusRoutes(app, { shared, configError: sharedConfig?.error });
  registerSharedLibraryRoutes(app, { shared });
  registerSharedOrganizationRoutes(app, { shared });
  registerSharedMemberRoutes(app, { shared });
  registerSharedGithubAccessRoutes(app, { shared });
  const mcpActivity = { active: 0 };
  const mcpDependencies = {
    access,
    store: shownStore,
    intelligence,
    reports: shownReports,
    scm,
    securityScanner,
    workspaces,
    reviews,
    sources,
    mcpActivity,
    scanImports,
    designInputs,
    runtime,
    history,
    conversations,
    scannerBatch,
    avitRuns,
    twoShellFleet,
    integrations: options.integrations,
    trackerConnections,
    terminal: host.capabilities.terminal,
    copies,
  };
  app.get('/api/mcp', mcpAccess.prove);
  require('./lib/mcp.cjs').registerMcpRoutes(app, mcpDependencies);

  // On the web the gateway answers this before a request reaches a profile worker.
  app.get('/api/access', access.answer);
  if (shared)
    registerOrganizationIntegrationRoutes(app, {
      configuration: shared.configuration,
      localConnections: async () => ownConnections().listConnections().length,
      activateSource: sources.activateShared,
      network,
    });
  registerManagementRoutes(app, {
    registries,
    directory: store.directory,
    reports: shownReports,
    binaryScans,
    integrations: secretIntegrations,
    activateSource: (_req, input, activation) => activateSavedSource(input, activation),
  });

  // What a person who may only view could not have started: the gateway stops it when a role ends
  // (lib/gateway/live-sessions.cjs). Reading keeps a worker busy too, but is no such work.
  const working = () =>
    changingRequestCount() > 0 ||
    codexLogin.active ||
    mcpActivity.active > 0 ||
    socketOperations > 0 ||
    sets.active ||
    avitRuns.retrying !== null ||
    scanImports.active ||
    twoShellFleet.active ||
    [...store.sessions.keys()].some(id => securityScanner.isBusy(id)) ||
    binaryScans.isBusy ||
    sidekick.active ||
    runtime.active === true;
  // Only a worker has these, and only the gateway holds the credential that they need.
  if (gateway) {
    registerWorkerRoutes(app, {
      rows: gateway,
      reports,
      binaryScans,
      activateSavedSource,
      fetchImpl: options.integrations?.fetchImpl,
      activity: () => ({
        busy: working() || activeRequestCount() > 0 || wss.clients.size > 0,
        working: working(),
      }),
    });
    registerInternalLibraryRoutes(app, { library });
    registerModelQuestionRoutes(app, { questions });
  }

  // `npm start` only: the page exchanges the one-time token of its launch link for the secret (the
  // one request the launch guard lets through without it), and a tab that has the secret asks for a
  // new launch link for another tab.
  app.post('/api/launch', (req, res) => {
    if (!launch.tokensEnabled) return res.status(404).json({ error: 'Unknown API route' });
    const secret = launch.redeemToken(req.get(LAUNCH_TOKEN_HEADER));
    if (!secret) return res.status(403).json(TOKEN_USED);
    res.json({ secret });
  });
  app.post('/api/launch/link', (req, res) => {
    if (!launch.tokensEnabled) return res.status(404).json({ error: 'Unknown API route' });
    res.json({ link: launchLink() });
  });

  // Every other API path, and what is left of /internal (all of it outside a worker), in any case: routing
  // is case-sensitive, so /API/x reaches no route above and must not fall through to the page shell either.
  app.use((req, res, next) => {
    const lower = req.path.toLowerCase();
    if (lower === '/api' || lower.startsWith('/api/'))
      return res.status(404).json({ error: 'Unknown API route' });
    if (lower === '/internal' || lower.startsWith('/internal/'))
      return res.status(404).json({ error: 'Not found' });
    return next();
  });
  registerPageShell(app, { webRoot: __dirname });
  app.use((error, req, res, _next) =>
    res.status(error.status || 500).json({
      error:
        error.status === 413
          ? req.path.toLowerCase().startsWith('/api/mcp')
            ? 'MCP request exceeds the 36 MiB limit'
            : 'Request exceeds the 7 MB limit'
          : 'Request could not be processed',
    }),
  );

  server.once('listening', () => {
    void avitBatch.retryCleanup();
    copies.start();
  });
  const wss = attachSocket(server, {
    pipeline,
    conversations,
    avitRuns,
    scannerRuns,
    launch,
    access,
    sessions: shownStore.sessions,
    copies,
  });
  // Scan-import progress goes to every open Workbench connection; polling GET /api/scan-import/:id works too.
  const unsubscribe = scanImports.subscribe((event, job) => {
    if (!work.owns(job)) return;
    for (const socket of wss.clients)
      if (socket.readyState === 1) socket.send(JSON.stringify(event));
  });

  /** A new one-time launch link to this listening Workbench (`npm start`). */
  function launchLink() {
    return `http://127.0.0.1:${server.address().port}/#launch=${launch.issueToken()}`;
  }
  let launchTokens = null;
  /**
   * `npm start`, before listen: every request then needs the per-launch secret (made here, in memory
   * only) and the page gets it by exchanging a one-time launch link's token. After listen the secret
   * is written to <store>/launch-secret (0600) for scripts, and the port to <store>/launch-port (on
   * Windows, for a store outside the user's profile, in a folder there: lib/private-folder.cjs);
   * close() removes both. A data folder that other accounts may be able to open is named then too.
   * Returns { link(), removeSecretFile() }: link() issues a new one-time launch link, and
   * removeSecretFile() is for an exit that never reaches close().
   */
  function enableLaunchTokens() {
    if (launchTokens) return launchTokens;
    launch.enableTokens();
    const folder = secretFolder(store.directory);
    const onListening = () => {
      try {
        if (store.directory && !folder) throw new Error('No folder is private');
        launch.writeSecretFile(folder, { port: server.address().port });
        if (folder !== store.directory)
          console.log(
            `Threatlint Workbench: the launch secret for scripts is in ${folder}, because ${store.directory} is outside your Windows profile or reached by a link.`,
          );
      } catch {
        console.error(
          'Threatlint Workbench: the launch secret file could not be written, so scripts cannot reach this Workbench.',
        );
      }
      sayOpenFolders([store.directory, threatlintHome()]);
    };
    if (server.listening) onListening();
    else server.once('listening', onListening);
    launchTokens = Object.freeze({
      link: launchLink,
      removeSecretFile: () => launch.removeSecretFile(folder),
    });
    return launchTokens;
  }

  /**
   * The desktop app and `npm start`, once they listen: a stdio MCP server of the same user passes its
   * calls to this Workbench (lib/mcp-access.cjs). close() ends it, as does the answered function, for
   * an exit that never reaches close(). A Workbench that keeps nothing on disk has no such server.
   */
  function enableStdioMcp() {
    if (!store.directory) return () => {};
    try {
      mcpAccess.open({
        directory: store.directory,
        home: threatlintHome(),
        port: server.address().port,
        signIn: options.requireSignIn === true,
      });
    } catch {
      console.error(
        'Threatlint Workbench: its MCP files could not be written, so AI tools connected through stdio cannot reach it.',
      );
    }
    return mcpAccess.close;
  }

  async function close() {
    // First, so that no copy is removed because its work is stopped here.
    const copiesClosing = copies.close();
    launchTokens?.removeSecretFile();
    mcpAccess.close();
    questions?.close();
    awsLogin.close();
    codexLogin.close();
    pipeline.abortAll();
    diskLimits.close();
    // Every set of every kind, and a kept review's ServiceNow update retry (avit-runs.cjs).
    const setsClosing = Promise.all([sets.close(), avitRuns.closeRetries()]);
    unsubscribe();
    await Promise.all([
      copiesClosing,
      setsClosing,
      shared?.close(),
      reviews.close(),
      pipeline.close(),
      scanImports.close(),
      securityScanner.close(),
      binaryScans.close(),
      twoShellFleet.close(),
    ]);
    await runtime.close?.();
    for (const socket of wss.clients) socket.terminate();
    await new Promise(resolve => wss.close(resolve));
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
  return {
    app,
    server,
    wss,
    store,
    close,
    scanImports,
    securityScanner,
    binaryScans,
    intelligence,
    // Read-only view of every review set (ServiceNow, DefectDojo, SonarQube), e.g. for a desktop prompt before
    // quitting with sets running.
    reviewSets: Object.freeze({
      list: () => sets.list(),
      get activeCount() {
        return sets.activeCount;
      },
    }),
    generateReport: reports.save,
    createMcpServer: () => require('./lib/mcp.cjs').createMcpServer(mcpDependencies),
    enableLaunchTokens,
    enableStdioMcp,
    // Whether anything it started goes on, for the stdio MCP server (lib/mcp-stdio.cjs).
    working,
  };
}

const workbench = createWorkbench();
if (require.main === module) {
  const port = Number(process.env.PORT || DEFAULT_PORT);
  // Before listen, so no request is ever served without the per-launch secret.
  const launchTokens = workbench.enableLaunchTokens();
  // A crash or process.exit still removes <store>/launch-secret (close() does it otherwise).
  let stopStdioMcp = () => {};
  process.once('exit', () => {
    launchTokens.removeSecretFile();
    stopStdioMcp();
  });
  let stopLinks = () => {};
  workbench.server.listen(port, '127.0.0.1', () => {
    // The one-time launch link: it works once, so a copy in scrollback or history is no use later.
    stopLinks = announceLaunchLinks({ link: launchTokens.link });
    stopStdioMcp = workbench.enableStdioMcp();
    console.log('Reports and saved integrations remain local. Model keys are session-only.');
    // The one sealing pass of a start (seal-at-start.cjs): secrets an older build saved in plaintext are
    // sealed, the CLI's own files by `threatlint setup --seal-secrets` in the background. The process that
    // starts the Workbench runs it after listen, never createWorkbench, so a Workbench a test builds starts
    // no CLI. Never fatal.
    void sealSecretsAtStart().cli;
  });
  // close() removes <store>/launch-secret first, synchronously, so the file goes even if the rest of
  // the stop waits; a second signal of another kind joins the stop already under way.
  let stopping = null;
  const stop = () => {
    stopLinks();
    stopping ??= workbench.close().then(() => process.exit(0));
    return stopping;
  };
  stopOnSignals(stop);
}

module.exports = {
  ...workbench,
  createWorkbench,
  buildUserMessage,
  validateAttachment,
  localRequest,
};
