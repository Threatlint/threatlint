'use strict';

/**
 * The files of the Workbench page: its scripts, styles, pictures and videos, the libraries that it loads
 * from /vendor/, and index.html for every other address. The Workbench (server.js) serves them on the
 * person's computer. In the web app the gateway serves them (web-server.cjs), never a person's worker: what
 * a worker sent as a script or a page would act as that person.
 *
 *   registerPageFiles(app, { webRoot })   the files, before the API routes
 *   registerPageShell(app, { webRoot })   index.html, after them. A path of the API gets no page
 *
 * webRoot is the install's web/ folder.
 */
const path = require('node:path');
const express = require('express');

// Express 5 (send@1) applies dotfiles 'ignore' to the whole absolute path; these files are fixed paths
// inside the install, which may itself sit under a dot directory (for example ~/.local).
const SEND_FILE = { dotfiles: 'allow' };

function registerPageFiles(app, { webRoot }) {
  app.get('/vendor/marked.js', (_req, res) =>
    res.sendFile(path.join(webRoot, 'node_modules/marked/lib/marked.umd.js'), SEND_FILE),
  );
  app.get('/vendor/purify.js', (_req, res) =>
    res.sendFile(path.join(webRoot, 'node_modules/dompurify/dist/purify.min.js'), SEND_FILE),
  );
  // Swagger UI, for the API explorer (public/api-explorer.html).
  for (const [route, file] of [
    ['/vendor/swagger-ui.js', 'swagger-ui-bundle.js'],
    ['/vendor/swagger-ui.css', 'swagger-ui.css'],
  ])
    app.use(route, express.static(path.join(webRoot, 'node_modules/swagger-ui-dist', file)));
  app.use(express.static(path.join(webRoot, 'public')));
}

function registerPageShell(app, { webRoot }) {
  // Express 5 (path-to-regexp 8): a wildcard must be named; the braces make it match "/" too.
  app.get('/{*spa}', (req, res, next) => {
    // In any case, as every reader of the path takes it.
    if (/^\/api(?:\/|$)/i.test(req.path)) return next();
    return res.sendFile(path.join(webRoot, 'public/index.html'), SEND_FILE);
  });
}

module.exports = { registerPageFiles, registerPageShell };
