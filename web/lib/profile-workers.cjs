'use strict';

// A Workbench has process-global CLI credentials and caches. Never multiplex users inside it.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const { fork, spawn, execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { withProgramSearch } = require('./program-search.cjs');
const { createLimiter, environmentLimit, mapBounded } = require('./concurrency.cjs');
const { createProfileNetworks } = require('./profile-networks.cjs');
const { createTurns } = require('./turns.cjs');
const execFileAsync = promisify(execFile);
const ENTRY = path.join(__dirname, '../profile-worker.cjs');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const IDLE_TIMEOUT_MS = 15 * 60_000;
const BEFORE_RETIRE_TIMEOUT_MS = 30_000;
/** How many workers a sweep retires, and how many leftovers a recovery removes, side by side. */
const AT_ONCE = 8;
/**
 * How many Workbenches start side by side: about one for each processor, so that a start has the processor time it
 * needs within its limit, however many people come at once. Never fewer than a few, as one that hangs keeps its place
 * until it is given up, and never very many, as Docker makes their networks one after another.
 */
const STARTS_AT_ONCE = Math.min(16, Math.max(4, os.availableParallelism()));
/** The time limit of one Docker command. */
const DOCKER_MS = 15_000;
const PROFILE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// Operator limits a worker reads when it starts, with the largest value it accepts for each: review sets at once
// (ServiceNow, DefectDojo and SonarQube together), the review slots they share, and the GB of disk a profile may use
// (disk-limits.cjs). Plain integers, never credentials.
// A worker refuses to start with a value out of range, so the gateway checks them itself when it starts.
const WORKER_TUNING = Object.freeze({
  THREATLINT_REVIEW_SETS: 8,
  THREATLINT_REVIEW_SLOTS: 16,
  THREATLINT_PROFILE_DISK_GB: 1000,
});

/**
 * The operator limits every worker gets, checked by the rule a worker applies: a value it would refuse throws here,
 * naming the variable, so a typo stops the gateway instead of every user's Workbench. Unset or empty ones are left
 * out, and a worker keeps its hosted defaults. The operator's permission to reach private networks
 * (privateHostsAllowed in pinned-https.cjs) goes with them, and only as the exact value that grants it.
 */
function workerTuning(parent = process.env) {
  const tuning = {};
  for (const [key, maximum] of Object.entries(WORKER_TUNING))
    if (parent[key]) tuning[key] = String(environmentLimit(key, undefined, maximum, parent));
  if (parent.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS === '1')
    tuning.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS = '1';
  return tuning;
}

/** The memory of one profile's container in whole GB: THREATLINT_PROFILE_MEMORY_GB, 2 when unset or empty. */
function profileMemory(parent = process.env) {
  const key = 'THREATLINT_PROFILE_MEMORY_GB';
  return parent[key] ? environmentLimit(key, undefined, 16, parent, 2) : 2;
}

/** The failure of a start whose worker may still run: whoever keeps it calls cleanup() until that succeeds. */
const pendingCleanup = (error, cleanup) => Object.assign(error, { cleanup });

/** What a person is told whose Workbench cannot start now, through no fault of its own. */
const notStarted = (code, message, extra) =>
  Object.assign(new Error(message), { status: 503, code, ...extra });

async function removeContainer(name, run = execFileAsync) {
  try {
    await run('docker', ['rm', '--force', name], { windowsHide: true, timeout: DOCKER_MS });
  } catch {
    // A failed Docker connection is not proof that the container has stopped.
    const inventory = await run(
      'docker',
      ['container', 'ls', '--all', '--filter', `name=^/${name}$`, '--format', '{{.Names}}'],
      { windowsHide: true, timeout: DOCKER_MS },
    );
    if (inventory.stdout.trim()) throw new Error('Profile container could not be stopped');
  }
}

/**
 * Removes the containers and networks that a gateway which ended without a stop left behind, however many. Each
 * command has its own time limit, and the first that fails ends the recovery: the next request tries again.
 */
async function recoverNamespace(namespace, run = execFileAsync) {
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(namespace)) throw new Error('Invalid profile namespace');
  const boundedRun = (command, args) =>
    run(command, args, { windowsHide: true, timeout: DOCKER_MS, maxBuffer: 16 * 1024 * 1024 });
  const removeAll = (names, remove) => mapBounded(names, remove, { concurrency: AT_ONCE });
  const prefix = `threatlint-${namespace}-`;
  const owned = value => value.startsWith(prefix) && PROFILE_ID.test(value.slice(prefix.length));
  const inventory = await boundedRun('docker', [
    'container',
    'ls',
    '--all',
    '--filter',
    `name=^/${prefix}`,
    '--format',
    '{{.Names}}',
  ]);
  const names = inventory.stdout.trim().split(/\r?\n/).filter(owned);
  await removeAll(names, name => removeContainer(name, boundedRun));
  const networkInventory = await boundedRun('docker', [
    'network',
    'ls',
    '--filter',
    `name=^${prefix}`,
    '--format',
    '{{.Name}}',
  ]);
  const networks = networkInventory.stdout
    .trim()
    .split(/\r?\n/)
    .filter(value => value.endsWith('-net') && owned(value.slice(0, -4)));
  await removeAll(networks, network => boundedRun('docker', ['network', 'rm', network]));
  // Home volumes are deliberately never enumerated or removed during crash recovery.
}

function probeWorkerActivity(worker) {
  return new Promise(resolve => {
    let settled = false,
      timer;
    const done = value => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const request = http.get(
      {
        hostname: '127.0.0.1',
        port: worker.port,
        path: '/internal/activity',
        headers: { Host: `127.0.0.1:${worker.workerPort}`, 'x-threatlint-worker': worker.token },
      },
      response => {
        if (response.statusCode !== 200) {
          done(null);
          request.destroy();
          return;
        }
        let body = '';
        response.on('data', chunk => {
          body += chunk;
          if (body.length > 4096) {
            done(null);
            request.destroy();
          }
        });
        response.on('end', () => {
          try {
            const value = JSON.parse(body);
            done(typeof value?.busy === 'boolean' ? value : null);
          } catch {
            done(null);
          }
        });
        response.on('error', () => done(null));
      },
    );
    request.on('error', () => done(null));
    timer = setTimeout(() => {
      done(null);
      request.destroy();
    }, 2000);
  });
}

// What a profile worker accepts in THREATLINT_SNOW_ISST_TABLE (servicenow-attachments.cjs): a
// concrete table name, never the task parent table.
const ISST_TABLE = /^[a-z][a-z0-9_]{1,79}$/;
const MAX_ALLOWED_HOSTS = 100;

/**
 * The host names of a THREATLINT_SNOW_ALLOWED_HOSTS value that a worker could match: it compares each
 * comma-separated entry, trimmed and in lower case, with the host of an instance URL
 * (servicenow-credentials.cjs), so only an entry that is such a host as written is kept, at most
 * MAX_ALLOWED_HOSTS of them. An entry with a scheme, port, path, credentials or another character no
 * host has could never match, and is dropped.
 */
function allowedHosts(value) {
  if (typeof value !== 'string') return [];
  const hosts = new Set();
  for (const item of value.split(',')) {
    const host = item.trim().toLowerCase();
    if (!host || host.length > 253) continue;
    try {
      if (new URL(`https://${host}/`).hostname === host) hosts.add(host);
    } catch {
      // Not a host: dropped.
    }
  }
  return [...hosts].slice(0, MAX_ALLOWED_HOSTS);
}

/**
 * The ServiceNow settings of the gateway's environment that its profile workers receive, so the
 * server administrator sets them once, on the gateway: THREATLINT_SNOW_ISST_TABLE when it names a
 * table the worker accepts, and THREATLINT_SNOW_ALLOWED_HOSTS with its valid host names only. An
 * invalid value is dropped rather than passed on. Nothing else is forwarded: ServiceNow credentials
 * belong to each profile's own settings.
 */
function forwardedServiceNowSettings(parent = process.env) {
  const settings = {};
  const table =
    typeof parent.THREATLINT_SNOW_ISST_TABLE === 'string'
      ? parent.THREATLINT_SNOW_ISST_TABLE.trim()
      : '';
  if (ISST_TABLE.test(table) && table !== 'task') settings.THREATLINT_SNOW_ISST_TABLE = table;
  const hosts = allowedHosts(parent.THREATLINT_SNOW_ALLOWED_HOSTS);
  if (hosts.length) settings.THREATLINT_SNOW_ALLOWED_HOSTS = hosts.join(',');
  return settings;
}

function profileEnvironment(directory, parent = process.env) {
  // Do not copy API tokens, inherited CLI logins, proxy credentials, or NODE_OPTIONS. Of the
  // ServiceNow settings, only the validated table and host names are passed on.
  const env = forwardedServiceNowSettings(parent);
  for (const key of [
    'PATH',
    'Path',
    'SystemRoot',
    'SYSTEMROOT',
    'WINDIR',
    'COMSPEC',
    'PATHEXT',
    'ProgramFiles',
    'ProgramFiles(x86)',
    'LANG',
  ]) {
    if (parent[key]) env[key] = parent[key];
  }
  return withProgramSearch({
    ...env,
    ...workerTuning(parent),
    HOME: directory,
    USERPROFILE: directory,
    APPDATA: path.join(directory, 'AppData/Roaming'),
    LOCALAPPDATA: path.join(directory, 'AppData/Local'),
    XDG_CONFIG_HOME: path.join(directory, '.config'),
    XDG_DATA_HOME: path.join(directory, '.local/share'),
    XDG_CACHE_HOME: path.join(directory, '.cache'),
    THREATLINT_HOME: path.join(directory, '.threatlint'),
    THREATLINT_STATE_DIR: path.join(directory, '.threatlint/workbench'),
    CODEX_HOME: path.join(directory, '.codex'),
    CLAUDE_CONFIG_DIR: path.join(directory, '.claude'),
    GH_CONFIG_DIR: path.join(directory, '.config/gh'),
    AWS_CONFIG_FILE: path.join(directory, '.aws/config'),
    AWS_SHARED_CREDENTIALS_FILE: path.join(directory, '.aws/credentials'),
    TEMP: path.join(directory, 'tmp'),
    TMP: path.join(directory, 'tmp'),
    TMPDIR: path.join(directory, 'tmp'),
    PYTHON_KEYRING_BACKEND: 'keyring.backends.null.Keyring',
    AWS_EC2_METADATA_DISABLED: 'true',
    GIT_CONFIG_NOSYSTEM: '1',
    THREATLINT_PROFILE_WORKER: '1',
    PORT: '0',
  });
}

/**
 * The `docker run` arguments of a profile container. Every --env names its value, so nothing is
 * copied from the gateway's environment unseen; of its ServiceNow settings, only those
 * forwardedServiceNowSettings validates are passed on, and of its operator limits, those workerTuning
 * checks (a value a worker would refuse throws, naming it). The gateway's environment is the second
 * argument, or the parent option, or process.env.
 *
 * --memory-swap is the same as --memory, so the container gets no swap: a profile that needs more fails alone and
 * does not slow the whole server down on its disk. Threads count towards --pids-limit. When the memory of the whole
 * server runs out, --oom-score-adj has the system end a program of a profile, and not the gateway or its database.
 */
function containerArguments(
  { name, network, volume, image, parent: parentOption = process.env },
  parent = parentOption,
) {
  const forwarded = Object.entries({
    ...forwardedServiceNowSettings(parent),
    ...workerTuning(parent),
  }).flatMap(([variable, value]) => ['--env', `${variable}=${value}`]);
  const memory = `${profileMemory(parent)}g`;
  return [
    'run',
    '--rm',
    '--interactive',
    '--name',
    name,
    '--network',
    network,
    '--publish',
    '127.0.0.1::3000',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt',
    'no-new-privileges',
    '--pids-limit',
    '512',
    '--memory',
    memory,
    '--memory-swap',
    memory,
    '--oom-score-adj',
    '500',
    '--cpus',
    '2',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=512m,mode=1777',
    '--mount',
    `type=volume,source=${volume},target=/home/threatlint`,
    '--env',
    'THREATLINT_WORKER_STDIN=1',
    '--env',
    'THREATLINT_PROFILE_WORKER=1',
    '--env',
    'THREATLINT_WORKER_HOST=0.0.0.0',
    '--env',
    'PORT=3000',
    '--env',
    'HOME=/home/threatlint',
    '--env',
    'USERPROFILE=/home/threatlint',
    '--env',
    'THREATLINT_HOME=/home/threatlint/.threatlint',
    '--env',
    'THREATLINT_STATE_DIR=/home/threatlint/.threatlint/workbench',
    '--env',
    'AWS_EC2_METADATA_DISABLED=true',
    '--env',
    'PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring',
    ...forwarded,
    image,
  ];
}

/**
 * The workers of everybody who is signed in: one for each profile, started by its first request. There is no limit
 * on how many run at once; the operator sizes the server for the people who work at the same time. A worker that
 * nobody used for idleTimeoutMs and that has nothing to do is retired.
 *
 * STARTS_AT_ONCE of them start at a time. Whoever comes then waits in line, for as long as it takes, and the time
 * limit of a start begins with its turn: many people who come at once get their Workbench later, and none is
 * refused. A place is free again once its worker is ready, or has failed or been stopped. Nobody whose worker runs
 * waits. When Docker leaves a command without an answer, everybody in line is told to try again: each would only
 * find out the same, one after another.
 */
function createProfileWorkers({
  directory,
  mode = 'docker',
  image = 'threatlint-profile:local',
  namespace = crypto
    .createHash('sha256')
    .update(path.resolve(directory))
    .digest('hex')
    .slice(0, 12),
  idleTimeoutMs = IDLE_TIMEOUT_MS,
  sweepIntervalMs = 60_000,
  now = Date.now,
  startWorker,
  activityProbe = probeWorkerActivity,
  recoverRuntime,
  // Called with whose worker started, and the worker: what the gateway asks of it from then on.
  onReady,
  beforeRetire,
  beforeRetireTimeoutMs = BEFORE_RETIRE_TIMEOUT_MS,
  // false: a process-mode worker skips the CLI part of its start's sealing pass (a test's gateway, whose
  // workers must start no Python; profile-worker.cjs reads THREATLINT_WORKER_SEAL_CLI).
  sealCli = true,
}) {
  if (!['docker', 'process'].includes(mode)) throw new Error('Unknown profile worker mode');
  // A limit every worker would refuse stops the gateway now, with its name, not each user's Workbench later.
  workerTuning();
  profileMemory();
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(namespace)) throw new Error('Invalid profile namespace');
  if (
    !Number.isSafeInteger(idleTimeoutMs) ||
    idleTimeoutMs < 1000 ||
    !Number.isSafeInteger(sweepIntervalMs) ||
    sweepIntervalMs < 0
  )
    throw new Error('Invalid profile idle timeout');
  if (
    typeof now !== 'function' ||
    typeof activityProbe !== 'function' ||
    (startWorker !== undefined && typeof startWorker !== 'function') ||
    (recoverRuntime !== undefined && typeof recoverRuntime !== 'function') ||
    [onReady, beforeRetire].some(hook => hook !== undefined && typeof hook !== 'function')
  )
    throw new Error('Invalid profile runtime adapter');
  if (!Number.isSafeInteger(beforeRetireTimeoutMs) || beforeRetireTimeoutMs < 1)
    throw new Error('Invalid profile retirement timeout');
  const workers = new Map();
  const networks = createProfileNetworks({ run: docker, now });
  const inLine = createLimiter(STARTS_AT_ONCE, Infinity);
  /** Settles when close() begins, so a beforeRetire hook in flight never holds the shutdown. */
  let markClosed;
  const whenClosed = new Promise(resolve => {
    markClosed = resolve;
  });
  let closed = false,
    recovery = null,
    sweeping = null,
    closing = null;

  // Admission, retirement and stops of one profile take turns. No new lease can arrive between a worker's
  // activity check and its teardown; background jobs report busy in the worker. Another profile's turn is
  // never waited for, however many there are.
  // Nothing slower than an activity probe or a teardown runs in a turn (never beforeRetire, nor a
  // worker's start: stopProfile() waits for one outside it).
  const takeTurn = createTurns();
  const managerClosed = () =>
    notStarted('profile_workers_closed', 'Threatlint is closed for a restart. Try again shortly.', {
      retryAfter: 5,
    });
  /** The person's last worker may still run, and no second one may use their home beside it. */
  const notCleanedUp = () =>
    notStarted(
      'profile_not_cleaned_up',
      'Your last Workbench could not be cleaned up yet. Try again shortly.',
      { retryAfter: 30 },
    );

  /**
   * execFile() for the commands of a start, which Docker answers at once. One that is given up is an outage, and the
   * starts in line fail with it. Not for the end of a container: that may take its time while Docker is well.
   */
  async function docker(command, args, options) {
    try {
      return await execFileAsync(command, args, options);
    } catch (error) {
      if (!error?.killed) throw error;
      const outage = notStarted(
        'profile_runtime_silent',
        'The server could not start your Workbench, because its container service does not answer. Try again in a minute.',
        { retryAfter: 60, killed: true, stderr: error.stderr },
      );
      for (const { state, start } of workers.values()) if (state === 'waiting') start.abort(outage);
      throw outage;
    }
  }

  /** What an earlier gateway left is removed once, before the first worker starts. A failure is tried again. */
  function recover() {
    recovery ??= (async () => {
      if (recoverRuntime) await recoverRuntime();
      else if (!startWorker && mode === 'docker') await recoverNamespace(namespace, docker);
    })().catch(error => {
      recovery = null;
      throw error;
    });
    return recovery;
  }

  /** Stable names allow crash recovery before another writer mounts the same home volume. */
  const containerOf = id => `threatlint-${namespace}-${id}`;
  /** Removes the networks that starts and stops left behind, but not of a profile that runs or starts again. */
  async function removeLeftNetworks() {
    const remove = name => {
      const id = name.slice(containerOf('').length, -'-net'.length);
      return takeTurn(id, async () => {
        if (!closed && !workers.has(id)) await networks.remove(name);
      });
    };
    await mapBounded(networks.left(), remove, { concurrency: AT_ONCE });
  }

  /** signal ends a start that nobody wants any more: what it made is removed, and it fails with the reason. */
  async function startRuntime(user, signal) {
    if (!PROFILE_ID.test(user.id)) throw new Error('Invalid profile ID');
    const token = crypto.randomBytes(32).toString('hex');
    if (mode === 'process') {
      const home = path.join(directory, 'profiles', user.id);
      for (const sub of ['', 'tmp', 'workspace', '.config', '.threatlint', '.codex'])
        fs.mkdirSync(path.join(home, sub), { recursive: true, mode: 0o700 });
      const child = fork(ENTRY, [], {
        env: {
          ...profileEnvironment(home),
          THREATLINT_WORKER_TOKEN: token,
          ...(sealCli ? {} : { THREATLINT_WORKER_SEAL_CLI: '0' }),
        },
        cwd: home,
        silent: true,
        windowsHide: true,
        execArgv: [],
      });
      // Do not print worker output: it can contain repository or integration details.
      child.stdout.resume();
      child.stderr.resume();
      const stop = async () => {
        const exited = () => child.exitCode !== null || child.signalCode !== null;
        const waitForExit = timeout =>
          new Promise(resolve => {
            if (exited()) {
              resolve(true);
              return;
            }
            const done = () => {
              clearTimeout(timer);
              child.removeListener('exit', done);
              resolve(true);
            };
            const timer = setTimeout(() => {
              child.removeListener('exit', done);
              resolve(exited());
            }, timeout);
            child.once('exit', done);
          });
        if (exited()) return;
        try {
          child.send?.({ action: 'close' }, () => {});
        } catch {
          /* force termination below */
        }
        if (await waitForExit(3000)) return;
        if (!child.kill() && !exited()) throw new Error('Profile process could not be stopped');
        if (!(await waitForExit(2000)))
          throw new Error('Profile process termination could not be confirmed');
      };
      try {
        const port = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('Profile startup timed out')), 30_000);
          const done = (error, value) => {
            clearTimeout(timer);
            error ? reject(error) : resolve(value);
          };
          signal.addEventListener('abort', () => done(signal.reason), { once: true });
          child.once('error', () => done(new Error('Profile could not start')));
          child.once('exit', () => done(new Error('Profile exited')));
          child.once('message', message =>
            message.type === 'ready'
              ? done(null, message.port)
              : done(new Error('Profile could not start')),
          );
        });
        return {
          port,
          workerPort: port,
          token,
          stop,
          alive: () => child.exitCode === null && child.signalCode === null,
        };
      } catch (error) {
        try {
          await stop();
        } catch {
          throw pendingCleanup(error, stop);
        }
        throw error;
      }
    }

    // Each profile also gets its own bridge: workers cannot bypass the gateway over a shared network.
    const name = containerOf(user.id);
    const network = `${name}-net`;
    const volume = name;
    let child;
    const stop = async () => {
      await removeContainer(name);
      child?.kill();
      await networks.remove(network);
    };
    const clear = () =>
      docker('docker', ['rm', '--force', name], {
        windowsHide: true,
        timeout: DOCKER_MS,
      }).catch(error => {
        if (error.killed) throw error;
      });
    // Before the try: without an answer nothing of this start is there, and nothing needs its cleanup.
    await clear();
    try {
      await networks.create(network);
      // The cleanup of the server uses the name of a profile that does not run, and may have begun meanwhile.
      await clear();
      signal.throwIfAborted();
      child = spawn('docker', containerArguments({ name, network, volume, image }), {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
      let exited = false;
      child.on('error', () => {
        exited = true;
      });
      child.on('exit', () => {
        exited = true;
      });
      child.stdout.resume();
      child.stderr.resume();
      child.stdin.on('error', () => {});
      // The per-launch gateway secret travels through stdin, never a command argument or saved file.
      child.stdin.write(JSON.stringify({ token }) + '\n');
      for (let attempt = 0; attempt < 60; attempt++) {
        if (exited)
          throw new Error('Profile container exited; build the configured profile image first');
        const result = await docker('docker', ['port', name, '3000/tcp'], {
          windowsHide: true,
          timeout: DOCKER_MS,
        }).catch(error => {
          if (error.killed) throw error;
          return null;
        });
        const port = Number(/127\.0\.0\.1:(\d+)/.exec(result?.stdout || '')?.[1]);
        if (port) {
          const ready = await new Promise(resolve => {
            // Node's fetch can normalize Host to the mapped host port; the worker validates its internal port.
            const request = http.get(
              {
                hostname: '127.0.0.1',
                port,
                path: '/api/agents',
                headers: { Host: '127.0.0.1:3000', 'x-threatlint-worker': token },
              },
              response => {
                response.resume();
                resolve(response.statusCode === 200);
              },
            );
            request.on('error', () => resolve(false));
            request.setTimeout(1000, () => request.destroy());
          });
          if (ready) return { port, workerPort: 3000, token, stop, alive: () => !exited };
        }
        await delay(500);
        signal.throwIfAborted();
      }
      throw new Error('Profile container startup timed out');
    } catch (error) {
      try {
        await stop();
      } catch {
        // The profile keeps its entry when startup failed but its container may still exist.
        throw pendingCleanup(error, stop);
      }
      throw error;
    }
  }

  async function retire(entry) {
    const kept = entry.state === 'cleanup' ? 'cleanup' : 'ready';
    entry.state = 'draining';
    try {
      await entry.worker.stop();
    } catch {
      entry.state = kept;
      return false;
    }
    if (workers.get(entry.id) === entry) workers.delete(entry.id);
    return true;
  }
  /**
   * Gives beforeRetire (the report library's last sync) the idle worker it is about to retire, for at
   * most beforeRetireTimeoutMs. The hook reports its own failures; retirement never waits longer.
   * Never called in a turn: the member's own admission would wait for the sync.
   */
  async function runBeforeRetire(entry) {
    let timer;
    try {
      await Promise.race([
        Promise.resolve().then(() => beforeRetire(entry.user || { id: entry.id }, entry.worker)),
        whenClosed,
        new Promise(resolve => {
          // Not unref'd: the sweep awaits this bound (finally clears it), so the process waits for it.
          timer = setTimeout(resolve, beforeRetireTimeoutMs);
        }),
      ]);
    } catch {
      /* the hook logs its own failure; the worker is retired regardless */
    } finally {
      clearTimeout(timer);
    }
  }
  /** Whether a running worker says that nothing runs in it. A missing or malformed answer fails closed. */
  async function isIdle({ worker }) {
    try {
      return (await activityProbe(worker))?.busy === false;
    } catch {
      return false;
    }
  }
  /** Whether a sweep may retire entry: a failed startup, or a worker that nobody used for idleTimeoutMs. */
  function isDue(entry) {
    // A worker stopProfile() is stopping is its to tear down.
    if (closed || entry.stopping || entry.leases !== 0 || workers.get(entry.id) !== entry)
      return false;
    return (
      entry.state === 'cleanup' ||
      (entry.state === 'ready' && now() - entry.lastUsed >= idleTimeoutMs)
    );
  }
  /**
   * Retires one worker for the idle sweep; false when it stays. A failed startup or an exited worker needs
   * no check. A running one is claimed first (state 'retiring'): it takes no sync lease and is not listed as
   * running, and its member's next acquire() or get() cancels the claim. An idle one gets its beforeRetire
   * outside the turn, and is asked once more in the turn that tears it down.
   */
  async function retireIfDue(entry) {
    if (!isDue(entry)) return false;
    if (entry.state === 'cleanup' || !entry.worker.alive())
      return takeTurn(entry.id, () => isDue(entry) && retire(entry));
    const { lastUsed } = entry;
    entry.state = 'retiring';
    /** The claim stands while its worker stays retiring, unleased and unused since. */
    const holds = () =>
      !closed &&
      entry.state === 'retiring' &&
      workers.get(entry.id) === entry &&
      entry.leases === 0 &&
      entry.lastUsed === lastUsed;
    try {
      if (!(await isIdle(entry)) || !holds()) return false;
      if (beforeRetire) await runBeforeRetire(entry);
      return await takeTurn(
        entry.id,
        async () => holds() && (await isIdle(entry)) && holds() && retire(entry),
      );
    } finally {
      if (entry.state === 'retiring') entry.state = 'ready';
    }
  }
  async function sweepIdle() {
    const retired = await mapBounded([...workers.values()], retireIfDue, { concurrency: AT_ONCE });
    await removeLeftNetworks();
    return retired.filter(Boolean).length;
  }
  /** Tells onReady whose worker has started. Its failure is its own: the worker is there all the same. */
  function sayReady({ user, worker }) {
    try {
      onReady?.(user, worker);
    } catch {
      /* the hook reports its own failures */
    }
  }
  async function reserve(user, leased) {
    if (closed) throw managerClosed();
    if (!PROFILE_ID.test(user?.id || '')) throw new Error('Invalid profile ID');
    const admitted = await takeTurn(user.id, async () => {
      if (closed) throw managerClosed();
      await recover();
      if (closed) throw managerClosed();
      let entry = workers.get(user.id);
      // stopProfile() is stopping it: neither reused nor started a second time (see below).
      if (entry?.stopping) return { stopping: entry.stopping };
      // The member is back: an idle sweep's claim on their worker is cancelled (retireIfDue()).
      if (entry?.state === 'retiring') entry.state = 'ready';
      if (entry?.state === 'cleanup' || (entry?.state === 'ready' && !entry.worker.alive())) {
        if (!(await retire(entry))) throw notCleanedUp();
        if (closed) throw managerClosed();
        entry = null;
      }
      if (!entry) {
        entry = {
          id: user.id,
          // 'waiting' in line, 'starting', then 'ready' or 'cleanup'; 'retiring' and 'draining' at its end.
          state: 'waiting',
          start: new AbortController(),
          leases: 0,
          lastUsed: now(),
          worker: null,
          ready: null,
          user: null,
          stopping: null,
        };
        workers.set(user.id, entry);
        const { signal } = entry.start;
        const start = () => {
          entry.state = 'starting';
          return (startWorker || startRuntime)(user, signal);
        };
        entry.ready = inLine(start, { signal }).then(
          worker => {
            entry.worker = worker;
            entry.state = 'ready';
            sayReady(entry);
            return worker;
          },
          error => {
            if (typeof error?.cleanup === 'function') {
              entry.state = 'cleanup';
              entry.worker = { stop: error.cleanup };
            } else if (workers.get(user.id) === entry) workers.delete(user.id);
            // The line itself only says that a start was cancelled, and not why.
            throw error?.name === 'AbortError' && signal.aborted ? signal.reason : error;
          },
        );
        entry.ready.catch(() => {});
      }
      if (leased) entry.leases++;
      entry.lastUsed = now();
      entry.user = profileSnapshot(user);
      return { entry };
    });
    if (admitted.stopping) {
      // The request waits for that stop outside the turn, then asks again: the member gets a fresh worker
      // once the old one is gone, or the old one, kept in service, when it could not be stopped. A stop
      // never rejects and has cleared its mark by then, so every retry follows a stop that ended.
      await admitted.stopping;
      return reserve(user, leased);
    }
    const { entry } = admitted;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      if (leased) entry.leases--;
      entry.lastUsed = now();
    };
    try {
      const worker = await entry.ready;
      if (closed) throw managerClosed();
      return { worker, release };
    } catch (error) {
      release();
      throw error;
    }
  }
  async function acquire(user) {
    return reserve(user, true);
  }
  // Compatibility for callers that only inspect a worker. Proxied requests must use acquire().
  async function get(user) {
    return (await reserve(user, false)).worker;
  }
  /**
   * A lease on userId's worker only when it is already running and ready: never starts, waits for or
   * recovers one, and returns null otherwise, also while an idle sweep retires it (its beforeRetire
   * sync is the last one) or stopProfile() stops it. The lease keeps the worker from being retired,
   * but neither it nor its release counts as use, so a background sync never postpones idle
   * retirement.
   * user is the profile the worker was last acquired for (the gateway's session user).
   * @returns {{ worker: object, user: object, release(): void } | null}
   */
  function leaseIfReady(userId) {
    if (closed) return null;
    const entry = workers.get(userId);
    if (!entry || entry.state !== 'ready' || entry.stopping || !entry.worker?.alive()) return null;
    entry.leases++;
    let released = false;
    return {
      worker: entry.worker,
      user: entry.user || { id: entry.id },
      release: () => {
        if (released) return;
        released = true;
        entry.leases--;
      },
    };
  }
  /** The profile ids whose workers are running and ready now. */
  function runningIds() {
    if (closed) return [];
    return [...workers.values()]
      .filter(entry => entry.state === 'ready' && !entry.stopping && entry.worker?.alive())
      .map(entry => entry.id);
  }
  /**
   * Whether work runs in one profile's worker that a member who may only view could not have started
   * (/internal/activity). A worker that does not say is taken for one without.
   */
  async function isWorking(id) {
    const entry = workers.get(id);
    if (!entry?.worker) return false;
    return (await activityProbe(entry.worker))?.working === true;
  }
  /**
   * Stops one profile's worker now, busy or not, and with it every review set, import and job running there: for a
   * company member whose access was removed or no longer includes review, whose work must not run on with the
   * company's saved connections. The idle sweep never stops a busy worker, so nothing else would. True when it stopped;
   * a later request of a profile that can still sign in starts a fresh worker.
   *
   * A worker still starting is told to give its start up, and one that waits in line leaves the line. The turn
   * only marks it stopping: no request reuses it or starts a second one beside it, no idle sweep takes it over,
   * and the member's next request waits for the stop. Its start is awaited outside the turn, and another turn is
   * taken for the teardown alone.
   */
  function stopProfile(id) {
    if (closed) return Promise.resolve(false);
    return takeTurn(id, async () => {
      const entry = workers.get(id);
      if (!entry) return { stopped: false };
      // Already being stopped: that stop answers.
      if (entry.stopping) return { stopping: entry.stopping };
      // Leased (a library sync) or claimed by an idle sweep (its beforeRetire sync) alike, it stops now:
      // the sweep's claim no longer holds once the entry is gone, and a lease's release is harmless.
      if (!['waiting', 'starting'].includes(entry.state)) return { stopped: await retire(entry) };
      entry.start.abort(
        notStarted(
          'profile_stopped',
          'Your Workbench was stopped before it was ready. Reload this page.',
        ),
      );
      entry.stopping = entry.ready
        .catch(() => {
          /* a start that failed can still need its cleanup */
        })
        .then(() =>
          takeTurn(id, async () => {
            try {
              // A start that failed with nothing to clean up has already left; close() may
              // have stopped it too.
              return workers.get(id) === entry && entry.worker ? await retire(entry) : false;
            } finally {
              entry.stopping = null;
            }
          }),
        )
        .catch(() => false);
      // Not returned itself: the turn would last until the stop ends.
      return { stopping: entry.stopping };
    }).then(result => result.stopping ?? result.stopped);
  }
  function sweep() {
    if (closed) return Promise.resolve(0);
    if (!sweeping)
      sweeping = sweepIdle().finally(() => {
        sweeping = null;
      });
    return sweeping;
  }
  const timer = sweepIntervalMs
    ? setInterval(() => {
        sweep().catch(() => {});
      }, sweepIntervalMs)
    : null;
  timer?.unref();
  function close() {
    if (closing) return closing;
    closed = true;
    markClosed();
    // Whoever waits in line fails now, and a start that has its turn as soon as it can.
    for (const { start } of workers.values()) start.abort(managerClosed());
    if (timer) clearInterval(timer);
    closing = (async () => {
      // A recovery that still runs removes containers by their names, which the next gateway uses again.
      await recovery?.catch(() => {});
      await Promise.allSettled(
        [...workers.values()].map(entry =>
          takeTurn(entry.id, async () => {
            // A rejected startup can still require cleanup.
            await entry.ready.catch(() => {});
            if (workers.get(entry.id) === entry) await entry.worker?.stop();
          }),
        ),
      );
      workers.clear();
    })();
    return closing;
  }
  return { get, acquire, leaseIfReady, runningIds, isWorking, sweep, stopProfile, close };
}

/** A frozen copy of the gateway's session user for a worker entry: id, name and company only. */
function profileSnapshot(user) {
  return Object.freeze({
    id: user.id,
    ...(typeof user.displayName === 'string' ? { displayName: user.displayName } : {}),
    ...(user.company ? { company: Object.freeze({ ...user.company }) } : {}),
  });
}

module.exports = {
  createProfileWorkers,
  profileEnvironment,
  containerArguments,
  forwardedServiceNowSettings,
  workerTuning,
  probeWorkerActivity,
  recoverNamespace,
  IDLE_TIMEOUT_MS,
  BEFORE_RETIRE_TIMEOUT_MS,
};
