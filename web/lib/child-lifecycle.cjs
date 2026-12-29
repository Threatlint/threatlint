'use strict';

const path = require('node:path');
const { spawn } = require('node:child_process');

/** Supervise one native CLI. Termination is a request; only close confirms its resources are released. */
/**
 * Calls onExpire after `ms` of time the computer was awake. Time asleep is not counted: on wake, a gap between ticks
 * far longer than the tick is treated as sleep, so a laptop waking from sleep does not instantly expire every limit.
 * Returns a function that cancels it.
 */
function awakeTimer(ms, onExpire, { now = Date.now } = {}) {
  const tick = Math.max(10, Math.min(5000, Math.floor(ms / 10)));
  let elapsed = 0,
    last = now();
  const interval = setInterval(() => {
    const current = now();
    const gap = current - last;
    last = current;
    elapsed += gap > tick * 6 ? tick : gap; // A long gap is sleep: count one tick, not the time asleep.
    if (elapsed >= ms) {
      clearInterval(interval);
      onExpire();
    }
  }, tick);
  interval.unref?.();
  return () => clearInterval(interval);
}

function superviseChild(
  child,
  { signal, timeoutMs, timeoutMessage, startMessage, onClose, resolve, reject, killGraceMs = 5000 },
) {
  let settled = false,
    closed = false,
    stopping = null,
    killTimer = null;
  // timeoutMessage may be a function, so the message can include output gathered while the child ran.
  const limit = () =>
    awakeTimer(timeoutMs, () =>
      stop(new Error(typeof timeoutMessage === 'function' ? timeoutMessage() : timeoutMessage)),
    );
  const timer = { clear: limit() };
  const abort = () => stop(Object.assign(new Error('Run cancelled'), { name: 'AbortError' }));

  function finish(error, value) {
    if (settled) return;
    settled = true;
    timer.clear();
    clearTimeout(killTimer);
    signal?.removeEventListener('abort', abort);
    if (error) reject(error);
    else resolve(value);
  }

  function stop(error) {
    if (settled || stopping) return;
    stopping = error;
    timer.clear();
    if (closed) {
      finish(error);
      return;
    }
    try {
      child.kill('SIGTERM');
    } catch {
      /* Still wait for exit and attempt the bounded escalation below. */
    }
    if (settled) return; // Test doubles and some hosts can emit close synchronously from kill.
    killTimer = setTimeout(() => {
      if (!closed) {
        try {
          child.kill('SIGKILL');
        } catch {
          /* A failed signal is not proof of exit. */
        }
      }
    }, killGraceMs);
  }

  child.once('error', () => {
    const error = new Error(startMessage);
    if (!child.pid) {
      // Spawn failed, so there is no process to drain; notStarted tells callers the command never ran.
      error.notStarted = true;
      finish(error);
    } else stop(error);
  });
  child.once('close', code => {
    closed = true;
    if (stopping) child.killRest?.();
    if (settled) return;
    if (stopping) {
      finish(stopping);
      return;
    }
    try {
      onClose(code, finish);
    } catch {
      finish(new Error('Native model provider returned an invalid final response'));
    }
  });
  signal?.addEventListener('abort', abort, { once: true });
  // Callers check before spawning. This catches an abort during a custom spawn implementation.
  if (signal?.aborted) queueMicrotask(abort);
  return {
    stop,
    /** The child waits for something else: that time is not counted, and the signal still stops it. */
    pause() {
      timer.clear();
    },
    /** The child goes on with its whole time limit again, and the signal no longer stops it; false when it ended. */
    proceed() {
      if (settled || stopping) return false;
      signal?.removeEventListener('abort', abort);
      timer.clear();
      timer.clear = limit();
      return true;
    },
    get settled() {
      return settled;
    },
    get stopping() {
      return !!stopping;
    },
  };
}

/**
 * Makes child.kill end the child's whole process tree: its process group on POSIX (the child must be
 * spawned detached), taskkill /T /F on Windows, falling back to the child's own kill. Call it only for
 * a child the real spawn started; a child from an injected spawnImpl is a stand-in that is ended
 * through its own kill(), so its made-up process id never reaches process.kill or taskkill. taskkill
 * is started with `spawn`, the caller's own spawn (the one that started the child).
 * It also gives the child killRest(), which superviseChild calls once a stopped child has closed: on POSIX it ends
 * what ignored the first signal, which a child that is gone can no longer be asked to do. (taskkill /F lets nothing
 * ignore it.)
 */
function withTreeKill(child, { env = process.env, spawn: start = spawn } = {}) {
  const originalKill = child.kill.bind(child);
  child.kill = signal => {
    try {
      if (child.pid && process.platform !== 'win32') {
        process.kill(-child.pid, signal);
        return true;
      }
      if (child.pid && process.platform === 'win32') {
        start(
          path.win32.join(env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'),
          ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, stdio: 'ignore' },
        ).on('error', () => originalKill(signal));
        return true;
      }
    } catch {
      /* exited */
    }
    return originalKill(signal);
  };
  child.killRest = () => {
    if (!child.pid || process.platform === 'win32') return;
    try {
      // Throws when the group has nobody left. While it has, no other process or group can get its id.
      process.kill(-child.pid, 0);
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      /* ended */
    }
  };
  return child;
}

/**
 * execFile for a program that starts others, as git does: it resolves with { stdout, stderr } or rejects with an
 * error that has code, stdout and stderr, but only once the program has closed, and a stop (signal, timeout, more
 * than maxBuffer characters of output) ends its whole process tree. With encoding 'latin1' each character of stdout
 * is one byte of what the program wrote. input is what the program reads, if anything.
 */
function execFileTree(
  file,
  args,
  { signal, timeout, maxBuffer, encoding = 'utf8', input, ...options },
) {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const child = withTreeKill(
      spawn(file, args, {
        ...options,
        stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
      }),
    );
    if (child.stdin) {
      child.stdin.on('error', () => {}); // The program ended before it had read all: its code says why.
      child.stdin.end(input);
    }
    const output = { stdout: '', stderr: '' };
    let code;
    child.once('error', error => {
      code = error.code;
    });
    const lifecycle = superviseChild(child, {
      signal,
      timeoutMs: timeout,
      timeoutMessage: `${file} exceeded its time limit`,
      startMessage: `${file} could not start`,
      resolve,
      reject: error => reject(Object.assign(error, { code }, output)),
      onClose: (exitCode, finish) => {
        code = exitCode;
        if (exitCode === 0) finish(null, output);
        else finish(new Error(`${file} failed`));
      },
    });
    for (const name of ['stdout', 'stderr'])
      child[name]?.setEncoding(encoding).on('data', chunk => {
        output[name] += chunk;
        if (output[name].length > maxBuffer)
          lifecycle.stop(new Error(`${file} wrote too much output`));
      });
  });
}

module.exports = { superviseChild, awakeTimer, withTreeKill, execFileTree };
