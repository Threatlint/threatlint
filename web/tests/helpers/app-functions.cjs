'use strict';

/**
 * Every function of the app, for the parity test (tests/parity.test.cjs): one line for each, by whose data
 * it is about: the open organization's, the person's, or the computer's.
 *
 *   name METHOD /address[?query] [{"body"}] [:parameter=record] [shows=record] [web=...] [listed]
 *     [refusedWhileSuspended]
 *
 * - The address is the same in both apps unless web= says another one for the web app. web=none and
 *   desktop=none: the app has no such route yet. When it gets one, its address goes here.
 * - The request changes nothing: a read, or a change that the function's own validation refuses, mostly for
 *   an empty body, an id that is not there or a revision that is not the latest. A function that starts a
 *   program of the computer gets one that does nothing. A change that nothing refuses is only listed: the
 *   test looks for its route, does not ask, and does not see what is behind it. A new line needs the same
 *   thought.
 * - A record is one that the test has made: organization, member, github (the GitHub organization that is
 *   linked), report, with its finding, heading and totals, connection (a model service) or source (a source
 *   server, turned off). In the query and the body it is written :record. A parameter without one is x,
 *   nobody's id.
 * - shows= is the record that the function must know: a read shows it in its answer, and a change refuses
 *   something else than an id that is not there. A function of an organization's data has it, unless the
 *   organization has no such data yet.
 * - refusedWhileSuspended: the function does not go on in a suspended organization. The web app says so before
 *   it reads the request; the desktop app reads it first, so it says what is wrong with this one, and
 *   work-scope-surfaces.test.cjs has one that is right for each of these functions.
 * - The model services of an organization have lines of their own beside its other connections: the web app
 *   has routes for them, while at the desktop's address it has a registry of its own.
 *
 * TRANSPORT are the routes that are no function: how a browser or an AI tool gets in, which each app does its
 * own way. On the web /auth and /internal belong to it; they are no /api routes.
 */
const FUNCTIONS = {
  organization: `
    organization-status GET /api/shared-library shows=organization
    refresh-organizations POST /api/shared-library/organizations/refresh {} shows=organization
    create-organization POST /api/shared-library/organizations/create {}
    accept-organization POST /api/shared-library/organizations/accept {}
    decline-organization POST /api/shared-library/organizations/decline {}
    open-organization POST /api/shared-library/organizations/open {}
    close-organization POST /api/shared-library/organizations/not-now listed
    leave-organization POST /api/shared-library/organizations/leave {}
    delete-organization POST /api/shared-library/organizations/delete {"organization":":organization"}
    members GET /api/shared-library/members?organization=:organization shows=member
    find-member POST /api/shared-library/members/find {"organization":":organization"}
    add-member POST /api/shared-library/members/add {"organization":":organization"}
    invite-member POST /api/shared-library/members/invite {"organization":":organization"}
    revoke-invitation POST /api/shared-library/members/revoke {"organization":":organization"}
    change-role POST /api/shared-library/members/role {"organization":":organization"}
    confirm-member POST /api/shared-library/members/confirm {"organization":":organization"}
    remove-member POST /api/shared-library/members/remove {"organization":":organization"}
    github-access GET /api/shared-library/github-access?organization=:organization shows=github
    connect-github POST /api/shared-library/github-access/connect {}
    change-github-role POST /api/shared-library/github-access/role {"organization":":organization"}
    disconnect-github POST /api/shared-library/github-access/disconnect {}
    share-reports POST /api/shared-library/consent {}
    publish-reports POST /api/shared-library/sync {}
    organization-changes GET /api/organization/changes shows=organization
    decisions GET /api/organization/decisions shows=report
    report-decisions GET /api/organization/decisions/:report :report=report shows=report
    working-copy-state GET /api/working-copies/:report :report=report shows=organization
    make-working-copy POST /api/working-copies/:report :report=report {}
    library-reports GET /api/library/reports shows=report
    library-findings GET /api/library/findings shows=report
    library-totals GET /api/library/facets shows=totals
    library-report GET /api/library/reports/:id :id=report shows=report
    download-library-report GET /api/library/reports/:id/:format :id=report :format=md shows=heading
    delete-library-report DELETE /api/library/reports/:id :id=report shows=report
    metrics-sources GET /api/metrics/sources shows=organization
    metrics-overview GET /api/metrics/overview shows=organization
    metrics-query POST /api/metrics/query {} shows=organization
    metrics-export GET /api/metrics/export shows=finding
    metrics-trackers GET /api/metrics/trackers shows=organization
    trackers GET /api/trackers shows=organization
    dashboards GET /api/dashboards
    create-dashboard POST /api/dashboards {}
    change-dashboard PUT /api/dashboards/:id {}
    delete-dashboard DELETE /api/dashboards/:id
    tracker-summary GET /api/trackers/servicenow-avit/aggregate
    count-tracker-findings POST /api/trackers/servicenow-avit/aggregate {"filters":{"x":"x"}}
    sync-tracker POST /api/trackers/:id/sync {}
    model-services GET /api/management/connections shows=connection web=/api/shared-library/connections
    model-service-history GET /api/management/connections/:id/history :id=connection shows=connection web=/api/shared-library/connections/:id/history
    save-model-service POST /api/management/connections?organization=:organization {"id":":connection","provider":"claude","kind":"model","name":"Model","model":"marked-model"} shows=connection web=/api/shared-library/connections
    connect-model-service POST /api/management/connections/connect?organization=:organization {"id":":connection","provider":"claude","kind":"model","name":"Model","model":"marked-model"} shows=connection web=/api/shared-library/connections/connect
    default-model-service POST /api/management/connections/:id/default :id=connection {} shows=connection web=/api/shared-library/connections/:id/default
    remove-model-service DELETE /api/management/connections/:id :id=connection shows=connection web=/api/shared-library/connections/:id
    connections GET /api/management/connections shows=source
    connection-history GET /api/management/connections/:id/history :id=source shows=source web=/api/shared-library/connections/:id/history
    save-connection POST /api/management/connections?organization=:organization {"id":":source","provider":"github","kind":"scm","name":"Source"} shows=source
    connect-connection POST /api/management/connections/connect?organization=:organization {"id":":source","provider":"github","kind":"scm","name":"Source"} shows=source
    default-connection POST /api/management/connections/:id/default :id=source {} shows=source
    remove-connection DELETE /api/management/connections/:id :id=source shows=source
    test-connection POST /api/management/connections/:id/test :id=source {} shows=source
    activate-connection POST /api/management/connections/:id/activate :id=source {} shows=source
    organization-model GET /api/organization-model shows=connection
    choose-organization-model POST /api/management/connections/organization-model?organization=:organization {"integration":null,"from":0} web=/api/shared-library/connections/organization-model
    organization-models POST /api/management/connections/models?organization=:organization {} web=/api/shared-library/connections/models
    allow-web-model POST /api/management/connections/web-model?organization=:organization {"allowed":true,"from":0} web=/api/shared-library/connections/web-model
    end-web-model POST /api/management/connections/web-model?organization=:organization {"organization":":organization","allowed":false} web=/api/shared-library/organizations/web-model/stop
    ticket-sources GET /api/management/issue-sources
    tickets GET /api/management/findings
    pull-tickets POST /api/management/findings/pull {}
    import-tickets POST /api/management/findings/import {}
    create-ticket POST /api/management/findings/create {}
    create-ticket-from-binary-scan POST /api/management/findings/create-from-binary-scan {}
    sync-tickets POST /api/management/findings/sync {"connectionId":"x"}
    close-ticket POST /api/management/findings/:id/close {}
    connection-audit GET /api/management/audit
  `,
  person: `
    access GET /api/access
    configuration GET /api/config
    setup-status GET /api/setup/status
    agents GET /api/agents
    skills GET /api/skills
    help GET /api/help
    example-review GET /api/examples/fp-review
    example-runtime-scan GET /api/examples/runtime
    model-preferences GET /api/model-preferences
    change-model-preferences PUT /api/model-preferences {}
    ui-preferences GET /api/ui-preferences
    change-ui-preferences PUT /api/ui-preferences {}
    models POST /api/models {}
    codex-sign-in GET /api/codex/login
    start-codex-sign-in POST /api/codex/login listed
    cancel-codex-sign-in DELETE /api/codex/login
    semgrep-engine GET /api/semgrep/engine
    semgrep-settings GET /api/semgrep/settings
    change-semgrep-settings POST /api/semgrep/settings {"token":"x"}
    servicenow-settings GET /api/servicenow/settings
    change-servicenow-settings POST /api/servicenow/settings {"instance":"x"}
    workspaces GET /api/sessions
    workspace GET /api/session/:id
    clone-repository POST /api/session/clone {}
    delete-workspace-files DELETE /api/session/:id/files
    workspace-reports GET /api/session/:id/reports
    delete-report DELETE /api/session/:id/reports/:reportId
    report GET /api/report/:sessionId/:agentId/:ts/:fmt
    report-summary GET /api/report/:sessionId/:agentId/:ts/onepager
    conversations GET /api/conversations
    conversation GET /api/conversations/:id
    delete-conversation DELETE /api/conversations/:id
    upload-design-inputs POST /api/design-inputs {}
    remove-design-inputs DELETE /api/design-inputs/:id
    source-providers GET /api/scm/providers
    sources GET /api/scm/connections
    connect-source POST /api/scm/connections {}
    reconnect-source POST /api/scm/reconnect {}
    disconnect-source DELETE /api/scm/connections/:id
    repositories GET /api/scm/connections/:id/repositories
    branches GET /api/scm/connections/:id/branches
    checkout-repository POST /api/scm/checkout {}
    scans GET /api/security-scanner/scans
    start-scan POST /api/security-scanner/scans {"organization":":organization"}
    scan GET /api/security-scanner/scans/:id
    cancel-scan POST /api/security-scanner/scans/:id/cancel {}
    propose-fix POST /api/security-scanner/scans/:id/fixes {}
    apply-fix POST /api/security-scanner/fixes/:id/apply {}
    binary-scans GET /api/binary-scans
    start-binary-scan POST /api/binary-scans {} refusedWhileSuspended
    binary-scan GET /api/binary-scans/:id
    cancel-binary-scan POST /api/binary-scans/:id/cancel {}
    retry-binary-scan POST /api/binary-scans/:id/retry {} refusedWhileSuspended
    remove-binary-scan DELETE /api/binary-scans/:id
    export-binary-scan GET /api/binary-scans/:id/export
    shell-scans GET /api/detect-xshell/scans
    start-shell-scan POST /api/detect-xshell/scans {"organization":":organization"}
    shell-scan GET /api/detect-xshell/scans/:id
    cancel-shell-scan POST /api/detect-xshell/scans/:id/cancel {}
    shell-scan-report GET /api/detect-xshell/scans/:id/report
    shell-scans-old-address GET /api/detect-2shell/scans
    start-shell-scan-old-address POST /api/detect-2shell/scans {"organization":":organization"}
    shell-scan-old-address GET /api/detect-2shell/scans/:id
    cancel-shell-scan-old-address POST /api/detect-2shell/scans/:id/cancel {}
    shell-scan-report-old-address GET /api/detect-2shell/scans/:id/report
    runtime-scans GET /api/runtime/scans
    start-runtime-scan POST /api/runtime/scans {"organization":":organization"}
    runtime-scan GET /api/runtime/scans/:id
    cancel-runtime-scan POST /api/runtime/scans/:id/cancel {}
    export-runtime-scan GET /api/runtime/scans/:id/export
    imports GET /api/scan-import
    import-report POST /api/scan-import {} refusedWhileSuspended
    import GET /api/scan-import/:id
    cancel-import POST /api/scan-import/:id/cancel {}
    attach-import POST /api/scan-import/:id/upload {}
    post-import-to-servicenow POST /api/scan-import/:id/servicenow {}
    post-import-to-scanner POST /api/scan-import/:id/scanner {}
    issue-tracker GET /api/issue-trackers/:id/settings
    remove-issue-tracker-settings DELETE /api/issue-trackers/:id/settings
    triage-tickets POST /api/issue-trackers/:id/triage {} refusedWhileSuspended
    scanners GET /api/scanners
    scanner-settings GET /api/scanners/:tool/settings
    change-scanner-settings POST /api/scanners/:tool/settings {}
    post-scanner-review POST /api/scanners/:tool/resolve {} refusedWhileSuspended
    scanner-tuning GET /api/triage/scanner-tuning
    tune-scanner POST /api/triage/scanner-tuning {}
    attach-review POST /api/servicenow/attach-review {} refusedWhileSuspended
    close-false-positive POST /api/servicenow/close-false-positive {} refusedWhileSuspended
    semgrep-matches POST /api/semgrep/false-positive/matches {}
    ignore-semgrep-matches POST /api/semgrep/false-positive/ignore {} refusedWhileSuspended
    metrics-preferences GET /api/metrics/preferences
    change-metrics-preferences POST /api/metrics/preferences {"sources":["x"]}
    metrics-schema GET /api/metrics/schema
    tracker-items POST /api/trackers/servicenow-avit/items {"offset":-1}
    tracker-values GET /api/trackers/servicenow-avit/context-values
    ledger GET /api/intelligence/overview
    finding GET /api/intelligence/findings/:id
    sync-ledger POST /api/intelligence/sync {}
    ingest-findings POST /api/intelligence/ingestions {}
    review-finding POST /api/intelligence/findings/:id/reviews {} refusedWhileSuspended
    resolve-findings POST /api/intelligence/findings/resolve {} refusedWhileSuspended
    correlate-findings POST /api/intelligence/composites {}
    composite GET /api/intelligence/composites/:id
    preview-composite POST /api/intelligence/composites/:id/servicenow-preview {}
    preview-developer-risk POST /api/intelligence/developer-risk-preview {}
    sidekick-organizations GET /api/sidekick/orgs
    loadouts GET /api/sidekick/loadouts
    save-loadout POST /api/sidekick/loadouts {}
    delete-loadout DELETE /api/sidekick/loadouts/:name
    portfolio-reports GET /api/sidekick/runs
    portfolio-rows GET /api/sidekick/runs/:id/rows
    portfolio-workbook GET /api/sidekick/runs/:id/workbook
    delete-portfolio-report DELETE /api/sidekick/runs/:id
    trends GET /api/sidekick/trends
    sidekick-actions GET /api/sidekick/actions
    purge-sidekick-actions POST /api/sidekick/actions/purge {}
    owner GET /api/sidekick/owner refusedWhileSuspended
    clear-owners POST /api/sidekick/owner-cache/clear {}
    stale-branches POST /api/sidekick/branches {} refusedWhileSuspended
    import-portfolio POST /api/sidekick/import {}
    search-tickets POST /api/sidekick/avit/search {}
    start-sidekick-job POST /api/sidekick/jobs {} refusedWhileSuspended
    sidekick-job GET /api/sidekick/jobs/:id
    cancel-sidekick-job POST /api/sidekick/jobs/:id/cancel {}
  `,
  computer: `
    folders GET /api/fs/browse?path=x
    open-folder POST /api/session/local {}
    local-models GET /api/lmstudio/models
    browser-sign-in POST /api/runtime/auth/browser/start {}
    finish-browser-sign-in POST /api/runtime/auth/browser/:id/finish {}
    aws-sign-in GET /api/aws/login
    start-aws-sign-in POST /api/aws/login {"browser":"x"}
    cancel-aws-sign-in DELETE /api/aws/login
    aws-profiles GET /api/aws/profiles
    set-up-aws POST /api/aws/setup {}
    command-line-settings GET /api/management/connections/import/:source
    import-command-line-settings POST /api/management/connections/import/:source {}
  `,
};

const TRANSPORT = `
  POST /api/launch
  POST /api/launch/link
  GET /api/mcp
  POST /api/mcp
  DELETE /api/mcp
  POST /api/shared-library/code
  POST /api/shared-library/verify
  POST /api/shared-library/sign-in
  POST /api/shared-library/sign-in/open
  POST /api/shared-library/sign-in/cancel
  POST /api/shared-library/sign-in/confirm
  POST /api/shared-library/sign-out
  POST /api/shared-library/welcome
  POST /api/shared-library/dismiss
`;

const linesOf = text =>
  text
    .trim()
    .split('\n')
    .map(line => line.trim());

/** One line of FUNCTIONS as { name, whose, desktop, web, query, body, parameters, shows, isAsked, isRefusedWhileSuspended }. */
function parsed(whose, line) {
  const [name, method, address, ...options] = line.split(' ');
  const [route, query = ''] = address.split('?');
  const body = options.find(option => option.startsWith('{'));
  const marks = ['listed', 'refusedWhileSuspended'];
  const rest = options.filter(option => option !== body && !marks.includes(option));
  const named = Object.fromEntries(rest.map(option => option.split('=')));
  const { desktop = route, web = route, shows = null, ...parameters } = named;
  const at = place => (place === 'none' ? null : `${method} ${place}`);
  return {
    ...{ name, whose, desktop: at(desktop), web: at(web), query, shows, parameters },
    ...{ body: body && JSON.parse(body), isAsked: !options.includes('listed') },
    isRefusedWhileSuspended: options.includes('refusedWhileSuspended'),
  };
}

module.exports = {
  APP_FUNCTIONS: Object.entries(FUNCTIONS).flatMap(([whose, text]) =>
    linesOf(text).map(line => parsed(whose, line)),
  ),
  TRANSPORT: linesOf(TRANSPORT),
};
