'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { PassThrough, Writable } = require('node:stream');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const childProcess = require('node:child_process');
const {
  superviseChild,
  awakeTimer,
  withTreeKill,
  execFileTree,
} = require('../lib/child-lifecycle.cjs');
const { runCodex } = require('../lib/codex.cjs');
const { runClaudeCode } = require('../lib/claude-code.cjs');
const avit = require('../lib/python-cli.cjs');
const { temporaryDirectory, withEnvironment } = require('./helpers/fs-env.cjs');
const tick = () => new Promise(resolve => setImmediate(resolve));

function child() {
  const process = new EventEmitter();
  Object.assign(process, {
    pid: 12345,
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    signals: [],
  });
  process.kill = signal => {
    process.signals.push(signal);
    return true;
  };
  return process;
}

for (const [name, run] of [
  ['Codex', runCodex],
  ['Claude Code', runClaudeCode],
]) {
  test(`${name} cancellation retains inputs and waits for confirmed child close`, async () => {
    const process = child(),
      controller = new AbortController();
    let resource,
      settled = false;
    const pending = run({
      systemPrompt: 'fixture',
      userMessage: 'fixture',
      repoPath: os.tmpdir(),
      codexPath: '/fake/codex',
      claudePath: '/fake/claude',
      signal: controller.signal,
      images: [{ name: 'fixture.png', data: Buffer.from('synthetic fixture').toString('base64') }],
      spawnImpl: (_file, args) => {
        resource = args[args.indexOf(name === 'Codex' ? '--image' : '--system-prompt-file') + 1];
        return process;
      },
    });
    const checked = assert.rejects(pending, /cancelled/).then(() => {
      settled = true;
    });
    controller.abort();
    await tick();
    assert.deepEqual(process.signals, ['SIGTERM']);
    assert.equal(settled, false);
    assert.ok(fs.existsSync(resource));
    process.emit('close', null);
    await checked;
    assert.equal(fs.existsSync(resource), false);
  });
}

test('Python scanner subprocess cancellation waits for close before cleanup can run', async t => {
  t.mock.method(avit, 'python', () => '/fake/python');
  const process = child(),
    controller = new AbortController();
  let settled = false;
  const pending = avit.runCli(['dojo', 'checkout', 'DOJO-1'], {
    signal: controller.signal,
    spawnImpl: () => process,
  });
  const checked = assert.rejects(pending, /cancelled/).then(() => {
    settled = true;
  });
  controller.abort();
  await tick();
  assert.equal(settled, false);
  process.emit('close', null);
  await checked;
});

test('Python subprocess output is told as it is printed, all of it so far each time', async t => {
  t.mock.method(avit, 'python', () => '/fake/python');
  const process = child(),
    told = [];
  const pending = avit.runCli(['run'], {
    onStdout: printed => told.push(printed),
    spawnImpl: () => process,
  });
  for (const part of ['  Revie', 'wing SAST\n']) {
    process.stdout.write(part);
    await tick();
  }
  process.emit('close', 0);
  assert.equal((await pending).stdout, '  Reviewing SAST\n');
  assert.deepEqual(told, ['  Revie', '  Reviewing SAST\n']);
});

/** A command run with a turn: it reads, and `take()` gives it its turn; written() is what it got on standard input. */
function readingCommand(t, options = {}) {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
  t.mock.method(avit, 'python', () => '/fake/python');
  const process = child(),
    stop = new AbortController(),
    turns = [];
  const ended = avit.runCli(['sctask', 'close'], {
    signal: stop.signal,
    timeoutMs: 1000,
    spawnImpl: () => process,
    turn: update => new Promise((resolve, reject) => turns.push({ update, resolve, reject })),
    ...options,
  });
  const print = async text => {
    process.stdout.write(text);
    await tick();
  };
  return { process, stop, turns, ended, print, written: () => process.stdin.read()?.toString() };
}

test('Given a command that reads and then waits, when its turn comes, then only then it is told to go on, the wait is not counted, and Stop no longer ends it', async t => {
  const { process, stop, turns, ended, print, written } = readingCommand(t);
  await print(`${avit.TURN_LINE} soon\nAVIT1\n${avit.TURN_LINE.slice(0, 20)}`);
  assert.equal(turns.length, 0);
  await print(`${avit.TURN_LINE.slice(20)}\r\n`);
  assert.equal(turns.length, 1);
  awake(t, 60_000, 100);
  assert.deepEqual([process.signals, written()], [[], undefined]);
  let held = true;
  const update = turns[0].update().then(() => (held = false));
  assert.equal(written(), '\n');
  stop.abort();
  awake(t, 900, 100);
  await tick();
  assert.deepEqual([process.signals, held], [[], true]);
  process.emit('close', 0);
  assert.equal((await ended).code, 0);
  await update;
  assert.equal(turns.length, 1);
});

for (const { when, act, error } of [
  { when: 'it is stopped while it waits', act: ({ stop }) => stop.abort(), error: /cancelled/ },
  {
    when: 'its turn is refused',
    act: ({ turns }) => turns[0].reject(new Error('no lane')),
    error: /no lane/,
  },
  {
    when: 'its update takes longer than the limit',
    act: ({ turns }, t) => {
      void turns[0].update();
      awake(t, 1000, 100);
    },
    error: /exceeded its time limit/,
  },
])
  test(`Given a command that waits for its turn, when ${when}, then it is ended`, async t => {
    const command = readingCommand(t);
    await command.print(`${avit.TURN_LINE}\n`);
    const checked = assert.rejects(command.ended, error);
    act(command, t);
    await tick();
    assert.deepEqual(command.process.signals, ['SIGTERM']);
    command.process.emit('close', null);
    await checked;
  });

test('timeout escalates TERM to KILL but does not claim exit until close', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
  const process = child();
  let settled = false;
  const pending = new Promise((resolve, reject) =>
    superviseChild(process, {
      timeoutMs: 10,
      killGraceMs: 5,
      timeoutMessage: 'fixture timeout',
      startMessage: 'fixture start error',
      resolve,
      reject,
      onClose: (_code, finish) => finish(null, 'done'),
    }),
  );
  const checked = assert.rejects(pending, /fixture timeout/).then(() => {
    settled = true;
  });
  t.mock.timers.tick(10);
  assert.deepEqual(process.signals, ['SIGTERM']);
  t.mock.timers.tick(5);
  assert.deepEqual(process.signals, ['SIGTERM', 'SIGKILL']);
  await Promise.resolve();
  assert.equal(settled, false);
  process.emit('close', null);
  await checked;
});

test('spawn failure without a pid rejects promptly and removes timers', async () => {
  const process = child();
  delete process.pid;
  const pending = new Promise((resolve, reject) =>
    superviseChild(process, {
      timeoutMs: 10000,
      timeoutMessage: 'timeout',
      startMessage: 'fixture failed to start',
      resolve,
      reject,
      onClose: () => assert.fail('no child'),
    }),
  );
  process.emit('error', new Error('credentials must not be echoed'));
  await assert.rejects(pending, error => {
    assert.match(error.message, /fixture failed to start/);
    // The command never ran, so nothing it would have changed was changed.
    assert.equal(error.notStarted, true);
    return true;
  });
});

test('an error after the child started is not marked as never started', async () => {
  const process = child();
  const pending = new Promise((resolve, reject) =>
    superviseChild(process, {
      timeoutMs: 10000,
      killGraceMs: 1,
      timeoutMessage: 'timeout',
      startMessage: 'fixture failed after start',
      resolve,
      reject,
      onClose: (_code, finish) => finish(null, 'done'),
    }),
  );
  process.emit('error', new Error('pipe broke'));
  process.emit('close', null);
  await assert.rejects(pending, error => {
    assert.match(error.message, /fixture failed after start/);
    assert.equal(error.notStarted, undefined);
    return true;
  });
});

// Advances mocked time the way real time passes: one interval tick at a time.
function awake(t, ms, step) {
  for (let done = 0; done < ms; done += step) t.mock.timers.tick(step);
}

test('time asleep does not count toward a limit, so waking does not expire it', t => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: 1_000_000 });
  let expired = 0;
  awakeTimer(60_000, () => {
    expired++;
  }); // ticks every 5 s
  awake(t, 30_000, 5_000); // 30 s awake
  t.mock.timers.setTime(Date.now() + 3_600_000); // the laptop sleeps for an hour
  t.mock.timers.tick(5_000); // first tick after waking
  assert.equal(expired, 0, 'the hour asleep was not counted');
  awake(t, 25_000, 5_000); // 30 more seconds awake reach the 60 s limit
  assert.equal(expired, 1);
});

test('an awake limit still expires on time', t => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: 1_000_000 });
  let expired = 0;
  const cancel = awakeTimer(1_000, () => {
    expired++;
  }); // ticks every 100 ms
  awake(t, 900, 100);
  assert.equal(expired, 0);
  awake(t, 100, 100);
  assert.equal(expired, 1);
  cancel();
});

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

test('Given a POSIX child with a tree kill, when it is killed, then its process group is signalled, and when that fails its own kill runs', t => {
  const process_ = child();
  withTreeKill(process_);
  const kill = t.mock.method(process, 'kill', () => true);
  onPlatform('linux', () => process_.kill('SIGTERM'));
  assert.deepEqual(kill.mock.calls[0].arguments, [-12345, 'SIGTERM']);
  assert.deepEqual(process_.signals, []);
  kill.mock.mockImplementation(() => {
    throw Object.assign(new Error('no such process'), { code: 'ESRCH' });
  });
  onPlatform('linux', () => process_.kill('SIGKILL'));
  assert.deepEqual(process_.signals, ['SIGKILL']);
});

/** python-cli.cjs and child-lifecycle.cjs loaded anew over a spawn that starts nothing; starts lists its calls. */
function overFakeSpawn(t) {
  const files = ['../lib/child-lifecycle.cjs', '../lib/python-cli.cjs'].map(file =>
    require.resolve(file),
  );
  const loaded = files.map(file => require.cache[file]);
  const forget = () => files.forEach(file => delete require.cache[file]);
  t.after(() => files.forEach((file, index) => (require.cache[file] = loaded[index])));
  const starts = [];
  t.mock.method(childProcess, 'spawn', (file, args, options) => {
    const started = child();
    starts.push({ file, args, options, child: started });
    return started;
  });
  forget();
  return { starts, ...require('../lib/child-lifecycle.cjs'), ...require('../lib/python-cli.cjs') };
}

for (const platform of ['linux', 'win32'])
  for (const name of ['runCli', 'execFileTree'])
    test(`Given ${name} on ${platform}, when it is stopped, then all that the program started ends with it, also what ignored the first signal, and only then does it reject`, async t => {
      withEnvironment(t, { THREATLINT_PYTHON: '/fake/python', SystemRoot: 'C:\\Windows' });
      const { starts, runCli, execFileTree } = overFakeSpawn(t);
      const kill = t.mock.method(process, 'kill', () => true);
      const stop = new AbortController();
      let settled = false;
      const ended = onPlatform(platform, () =>
        name === 'runCli'
          ? runCli(['avit', 'checkout'], { signal: stop.signal })
          : execFileTree('git', ['clone'], { signal: stop.signal, timeout: 1000, maxBuffer: 10 }),
      );
      const checked = assert.rejects(ended, { name: 'AbortError' }).then(() => (settled = true));
      assert.equal(starts[0].options.detached, platform !== 'win32');
      onPlatform(platform, () => stop.abort());
      await tick();
      assert.equal(settled, false);
      onPlatform(platform, () => starts[0].child.emit('close', null));
      await checked;
      const signals = kill.mock.calls.map(call => call.arguments);
      if (platform === 'win32') {
        assert.deepEqual(signals, []);
        assert.match(starts[1].file, /System32\\taskkill\.exe$/);
        assert.deepEqual(starts[1].args, ['/PID', '12345', '/T', '/F']);
      } else
        assert.deepEqual(signals, [
          [-12345, 'SIGTERM'],
          [-12345, 0],
          [-12345, 'SIGKILL'],
        ]);
    });

test('Given a program that ends by itself, when execFileTree runs it, then its input, output, exit code and limits are as execFile has them, and nothing is signalled', async t => {
  const kill = t.mock.method(process, 'kill', () => assert.fail('a normal end was signalled'));
  const run = (code, options) =>
    execFileTree(process.execPath, ['-e', code], {
      ...{ env: process.env, windowsHide: true, timeout: 30_000, maxBuffer: 1000, ...options },
    });
  assert.deepEqual(await run('console.log("out"); console.error("err")'), {
    stdout: 'out\n',
    stderr: 'err\n',
  });
  await assert.rejects(run('console.error("fatal: no"); process.exit(128)'), {
    code: 128,
    stderr: 'fatal: no\n',
  });
  const echo = 'process.stdin.pipe(process.stdout)';
  assert.equal((await run(echo, { input: 'in\n' })).stdout, 'in\n');
  const large = 'x'.repeat(2 ** 22);
  assert.equal((await run('process.exit()', { input: large })).stdout, '', 'it read nothing');
  assert.equal(kill.mock.callCount(), 0);
});

test(
  'Given a real program that started another, when it is stopped, then both are gone',
  {
    skip:
      process.platform === 'win32' &&
      'ending a tree on Windows takes taskkill, which tests never run',
  },
  async t => {
    const folder = temporaryDirectory(t, 'threatlint-tree-');
    const file = path.join(folder, 'pid');
    const inner = `require('fs').writeFileSync(${JSON.stringify(file)}, String(process.pid)); setInterval(() => {}, 1000)`;
    const outer = `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(inner)}], { stdio: 'ignore' }); setInterval(() => {}, 1000)`;
    const stop = new AbortController();
    const running = execFileTree(process.execPath, ['-e', outer], {
      ...{ env: process.env, signal: stop.signal, timeout: 30_000, maxBuffer: 1000 },
    });
    const checked = assert.rejects(running, { name: 'AbortError' });
    const wait = async check => {
      for (let tries = 0; !check(); tries++) {
        assert.ok(tries < 1000, 'the programs did not reach the expected state');
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    };
    await wait(() => fs.existsSync(file) && fs.readFileSync(file, 'utf8'));
    const pid = Number(fs.readFileSync(file, 'utf8'));
    stop.abort();
    await checked;
    await wait(() => {
      try {
        process.kill(pid, 0);
        return false;
      } catch {
        return true;
      }
    });
    // The second look at the group may come before the system has taken the ended program away: the guard of the
    // tests refuses that SIGKILL, since the group's leader has exited.
    globalThis[Symbol.for('threatlint.tests.no-child-process')]?.takeRefusals();
  },
);

test('Given a child with no process id, when its tree kill runs, then only its own kill is used', t => {
  const process_ = child();
  process_.pid = undefined;
  withTreeKill(process_);
  const kill = t.mock.method(process, 'kill', () => assert.fail('process.kill was called'));
  process_.kill('SIGTERM');
  assert.equal(kill.mock.callCount(), 0);
  assert.deepEqual(process_.signals, ['SIGTERM']);
});

/** A command over a stand-in child whose standard input is `stdin`; `given` are the options of runCli. */
function commandReading(t, stdin, given) {
  t.mock.method(avit, 'python', () => '/fake/python');
  const process = Object.assign(child(), { stdin });
  const ended = avit.runCli(['binary-scan', 'scan', '--stdin'], {
    spawnImpl: () => process,
    ...given,
  });
  return { process, ended };
}
/** Standard input of a command that has closed it: every write fails as a closed pipe does. */
const closedPipe = () =>
  new Writable({
    write: (_chunk, _encoding, done) =>
      done(Object.assign(new Error('write EPIPE'), { code: 'EPIPE' })),
  });
const SAID_WHY = '{"error": "The binary exceeds the 100 MB limit."}\n';

for (const [what, input, written] of [
  ['bytes that are no text', Buffer.from([0, 255, 10, 13, 0x7f, 0x45, 0x4c, 0x46]), 'same'],
  ['no bytes', Buffer.alloc(0), null],
  ['text', 'test-token-made-up', Buffer.from('test-token-made-up\n')],
])
  test(`Given ${what} as the input of a command, when it runs, then a Buffer arrives as the very bytes it is, with nothing added, and text with its newline`, async t => {
    const { process, ended } = commandReading(t, new PassThrough(), { input });
    await tick();
    const got = process.stdin.read();
    // The same object: neither copied nor turned into text on the way.
    if (written === 'same') assert.equal(got, input);
    else assert.deepEqual(got, written);
    assert.equal(process.stdin.writableEnded, true);
    process.emit('close', 0);
    assert.equal((await ended).code, 0);
  });

test('Given a command that closes its input before all the bytes are written, when it then ends, then nothing is thrown and its own exit code and error are the answer', async t => {
  const { process, ended } = commandReading(t, closedPipe(), { input: Buffer.alloc(1024, 7) });
  await tick();
  assert.deepEqual(process.signals, [], 'it is not stopped: it says why as it ends');
  process.stderr.write(SAID_WHY);
  await tick();
  process.emit('close', 1);
  assert.deepEqual(await ended, { code: 1, stdout: '', stderr: SAID_WHY });
});

test('Given a command that closes its input while text is written, when the write fails, then it is stopped as before', async t => {
  const { process, ended } = commandReading(t, closedPipe(), { input: 'test-token-made-up' });
  const checked = assert.rejects(ended, /could not receive its input/);
  await tick();
  assert.deepEqual(process.signals, ['SIGTERM']);
  process.emit('close', null);
  await checked;
});

test('Given a command that is cancelled while its bytes are still being written, when it has closed, then it rejects as cancelled and the failed write is not an error of the Workbench', async t => {
  // A pipe that is full: the write never completes.
  const stdin = new Writable({ write() {} });
  const stop = new AbortController();
  const { process, ended } = commandReading(t, stdin, {
    input: Buffer.alloc(1024, 7),
    signal: stop.signal,
  });
  const checked = assert.rejects(ended, { name: 'AbortError' });
  await tick();
  stop.abort();
  await tick();
  assert.deepEqual(process.signals, ['SIGTERM']);
  // As when the command ends with bytes unread: its end of the pipe goes, and the write fails.
  stdin.destroy(Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }));
  await tick();
  process.emit('close', null);
  await checked;
});

for (const stream of ['stdout', 'stderr'])
  test(`Given a command with a bound on what it may print, when it prints more on ${stream}, then it is stopped and what follows is not kept`, async t => {
    const told = [];
    const { process, ended } = commandReading(t, new PassThrough(), {
      maxOutput: 8,
      onStdout: printed => told.push(printed),
    });
    const checked = assert.rejects(ended, /printed too much output/);
    for (const part of ['12345678', 'x', 'y'.repeat(64)]) {
      process[stream].write(part);
      await tick();
    }
    assert.deepEqual(process.signals, ['SIGTERM']);
    // Within the bound it is told as always; the part that passed it and all after it are not.
    assert.deepEqual(told, stream === 'stdout' ? ['12345678'] : []);
    process.emit('close', null);
    await checked;
  });
