'use strict';

/**
 * Supabase Storage's signed addresses, for the two projects of the tests (supabase-pg.cjs and
 * supabase-orgs-library-fake.cjs), which keep the objects:
 *
 *   signedStorage({ now, isService, has, upload, download })
 *       -> answer(method, url, headers, bytes): a Response, or null for any other request of Storage
 *     isService(headers)   whether the request has the project's secret key: nobody else signs here
 *     has(name)            whether the object is there
 *     upload(name, headers, bytes), download(name)   what Storage does for whoever has the address. An
 *                          upload replaces the object when x-upsert says so, and has no owner
 *
 *   POST /object/upload/sign/<bucket>/<name> (x-upsert) -> { url, token }, good for two hours
 *   PUT  <url>                                          uploads there
 *   POST /object/sign/<bucket> { expiresIn, paths } -> [{ path, signedURL, error }]
 *   GET  <signedURL>                                    downloads it
 *
 * An address is relative to /storage/v1 and is one file's. Whether a project does the same, above all that
 * such an upload has no owner, is a check of the owner in deploy/supabase/README.md.
 */
const crypto = require('node:crypto');

const PREFIX = '/storage/v1/object/';
const SIGNED = /^(upload\/)?sign\/([^/]+)(?:\/(.+))?$/;
const UPLOAD_MS = 2 * 60 * 60 * 1000;

const refusal = (statusCode, code, message) =>
  Response.json({ statusCode, code, error: code, message }, { status: 400 });

function signedStorage({ now, isService, has, upload, download }) {
  /** token -> { path, until, upsert } */
  const given = new Map();
  function sign(path, ms, upsert = false) {
    const token = crypto.randomBytes(24).toString('base64url');
    given.set(token, { path, until: now() + ms, upsert });
    return { url: `/object/${path}?token=${token}`, token };
  }

  return async function answer(method, url, headers, bytes) {
    if (!url.pathname.startsWith(PREFIX)) return null;
    const path = decodeURIComponent(url.pathname.slice(PREFIX.length));
    const [, isUpload, bucket, name] = SIGNED.exec(path) ?? [];
    if (!bucket) return null;
    if (method === 'PUT' || method === 'GET') {
      const known = given.get(url.searchParams.get('token'));
      if (known?.path !== path || known.until <= now() || Boolean(isUpload) !== (method === 'PUT'))
        return refusal('400', 'InvalidJWT', 'jwt expired or not of this address');
      if (method === 'GET') return download(name);
      headers.set('x-upsert', String(known.upsert));
      return upload(name, headers, bytes);
    }
    if (!isService(headers))
      return refusal('403', 'AccessDenied', 'new row violates row-level security policy');
    if (isUpload) {
      const upsert = headers.get('x-upsert') === 'true';
      if (!upsert && (await has(name)))
        return refusal('409', 'Duplicate', 'The resource already exists');
      return Response.json(sign(path, UPLOAD_MS, upsert));
    }
    const { expiresIn, paths } = JSON.parse(bytes);
    const rows = paths.map(async each =>
      (await has(each))
        ? {
            path: each,
            signedURL: sign(`sign/${bucket}/${each}`, expiresIn * 1000).url,
            error: null,
          }
        : {
            path: each,
            signedURL: null,
            error: 'Either the object does not exist or you do not have access to it',
          },
    );
    return Response.json(await Promise.all(rows));
  };
}

module.exports = { signedStorage };
