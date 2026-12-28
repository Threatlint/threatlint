/**
 * How an Edge Function calls the database as service_role: with the project's secret key, which Supabase
 * gives every function in its environment.
 *
 *   serviceHeaders(secretKeys, serviceRoleKey) -> the headers of the request. secretKeys is
 *   SUPABASE_SECRET_KEYS, and serviceRoleKey the older SUPABASE_SERVICE_ROLE_KEY. It throws without a
 *   usable key, and the error does not hold what was given.
 */
const JWT = /^[\w-]+\.[\w-]+\.[\w-]+$/;
const SECRET_KEY = /^sb_secret_[\w-]+$/;

/** The headers that carry the project's secret key: a key of the new form is no token. */
export function serviceHeaders(secretKeys, serviceRoleKey) {
  let key = serviceRoleKey.trim();
  try {
    const keys = JSON.parse(secretKeys);
    key = keys.default ?? Object.values(keys)[0] ?? key;
  } catch {
    // A project without the new keys has the older one.
  }
  if (SECRET_KEY.test(key)) return { apikey: key };
  if (JWT.test(key)) return { apikey: key, Authorization: `Bearer ${key}` };
  throw new Error('no key');
}
