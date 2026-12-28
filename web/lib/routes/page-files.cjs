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
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');

/** The libraries that the page loads, each under one fixed address. Swagger UI is for api-explorer.html. */
const VENDOR_FILES = Object.freeze({
  '/vendor/marked.js': 'marked/lib/marked.umd.js',
  '/vendor/purify.js': 'dompurify/dist/purify.min.js',
  '/vendor/swagger-ui.js': 'swagger-ui-dist/swagger-ui-bundle.js',
  '/vendor/swagger-ui.css': 'swagger-ui-dist/swagger-ui.css',
});

function registerPageFiles(app, { webRoot }) {
  for (const [route, file] of Object.entries(VENDOR_FILES))
    app.use(route, express.static(path.join(webRoot, 'node_modules', file)));
  app.use(express.static(path.join(webRoot, 'public')));
}

function registerPageShell(app, { webRoot }) {
  // Read once: every address without a file of its own gets it, so none of them reads the disk.
  const page = fs.readFileSync(path.join(webRoot, 'public/index.html'), 'utf8');
  // Express 5 (path-to-regexp 8): a wildcard must be named; the braces make it match "/" too.
  app.get('/{*spa}', (req, res, next) => {
    // In any case, as every reader of the path takes it.
    if (/^\/api(?:\/|$)/i.test(req.path)) return next();
    if (!res.get('Cache-Control')) res.set('Cache-Control', 'public, max-age=0');
    return res.type('html').send(page);
  });
}

module.exports = { registerPageFiles, registerPageShell };
