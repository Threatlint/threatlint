'use strict';

/**
 * Feature: every profile's container gets a Docker network of its own, however many people work at once
 * (lib/profile-networks.cjs). Docker is a fake here that keeps the networks it has; how the worker manager uses
 * them is tested in server-core-stores-invariants.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createProfileNetworks } = require('../lib/profile-networks.cjs');
const { mapBounded } = require('../lib/concurrency.cjs');

const USED_UP = {
  'an older Docker':
    'Error response from daemon: could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network',
  'a newer Docker':
    'Error response from daemon: all predefined address pools have been fully subnetted',
};
const TAKEN = {
  'the address pool':
    'Error response from daemon: invalid pool request: Pool overlaps with other one on this address space',
  'the bridge':
    'Error response from daemon: cannot create network b1 (br-b1): conflicts with network a1 (br-a1): networks have overlapping IPv4',
};
const refused = stderr => Object.assign(new Error('Command failed: docker'), { stderr });
const MINUTE = 60_000;
/** As many as profile-workers.cjs starts side by side at most. */
const AT_ONCE = 16;

/**
 * A Docker whose default pools have room for `room` networks. taken: subnets that others have. With lateMs its
 * caller gives every new network up, and Docker makes it that much later all the same.
 */
function docker({
  room = 0,
  taken = [],
  usedUp = USED_UP['a newer Docker'],
  said,
  lateMs = 0,
} = {}) {
  const networks = new Map();
  const asked = [];
  let time = 0;
  async function run(command, args, { timeout }) {
    assert.equal(command, 'docker');
    assert.ok(timeout > 0);
    assert.equal(args[0], 'network');
    const name = args.at(-1);
    if (args[1] === 'rm') {
      await null;
      if (!networks.delete(name))
        throw refused(`Error response from daemon: network ${name} not found`);
      return;
    }
    assert.equal(args[1], 'create');
    const subnet = args[2] === '--subnet' ? args[3] : null;
    assert.equal(args.length, subnet ? 5 : 3, 'nothing else about the network differs');
    asked.push(subnet);
    await null;
    if (lateMs) {
      setTimeout(() => networks.set(name, subnet), lateMs);
      throw Object.assign(refused(''), { killed: true });
    }
    if (!subnet && [...networks.values()].filter(value => !value).length >= room)
      throw refused(usedUp);
    if (subnet && (taken.includes(subnet) || [...networks.values()].includes(subnet)))
      throw refused(said ?? TAKEN['the address pool']);
    networks.set(name, subnet);
  }
  return { run, networks, asked, now: () => time, advance: ms => (time += ms) };
}
const alone = () => ({});

describe('Feature: a network for every profile', () => {
  for (const [name, usedUp] of Object.entries(USED_UP))
    it(`Scenario: Given ${name} with room for 30 networks, when 300 profiles start, a few at a time, then the first 30 are made as before and every other one has a subnet of its own`, async () => {
      const { run, networks, asked } = docker({ room: 30, usedUp });
      const { create } = createProfileNetworks({ run, interfaces: alone, first: 0 });
      const names = Array.from({ length: 300 }, (_, index) => `p${index}`);
      await mapBounded(names, create, { concurrency: AT_ONCE });
      const subnets = [...networks.values()].filter(Boolean);
      assert.deepEqual([networks.size, subnets.length], [300, 270]);
      assert.equal(new Set(subnets).size, 270);
      assert.equal(new Set(asked).size, 271, 'no subnet was tried twice');
      assert.ok(asked.length <= 300 + AT_ONCE, 'and the used-up pools are not asked again by each');
      for (const subnet of subnets) assert.match(subnet, /^10\.208\.\d+\.\d+\/28$/);
      assert.deepEqual(subnets.slice(0, 2), ['10.208.0.0/28', '10.208.0.16/28']);
      assert.ok(subnets.includes('10.208.1.0/28'));
    });

  for (const [who, said] of Object.entries(TAKEN))
    it(`Scenario: Given ${who} refuses a subnet that another network has, when a profile starts, then the next one is tried, and at most 20`, async () => {
      const blocks = Array.from(
        { length: 25 },
        (_, index) => `10.208.${Math.floor(index / 16)}.${(index % 16) * 16}/28`,
      );
      const { run, networks, asked } = docker({ taken: blocks, said });
      const { create } = createProfileNetworks({ run, interfaces: alone, first: 0 });
      await assert.rejects(create('p1'), /no free network/);
      assert.deepEqual(asked, [null, ...blocks.slice(0, 20)]);
      await create('p2');
      assert.deepEqual([...networks], [['p2', '10.208.1.144/28']], 'the next start goes on there');
      assert.equal(asked[21], null, 'and asked the pools first, as no subnet was to be had');
    });

  it('Scenario: Given a server that is in some of the subnets itself, when a profile starts, then those are not even tried, and in all of them the start fails', async () => {
    const interfaces = address => () => ({
      eth0: [
        { family: 'IPv6', address: 'fe80::1', netmask: 'ffff:ffff:ffff:ffff::' },
        { family: 'IPv4', ...address },
      ],
    });
    const own = { address: '10.208.3.7', netmask: '255.255.252.0' };
    const { run, asked } = docker();
    await createProfileNetworks({ run, interfaces: interfaces(own), first: 0 }).create('p1');
    assert.deepEqual(asked, [null, '10.208.4.0/28']);
    const wide = { address: '10.1.2.3', netmask: '255.0.0.0' };
    const { create } = createProfileNetworks({ run: docker().run, interfaces: interfaces(wide) });
    await assert.rejects(create('p1'), /in every network/);
  });

  it('Scenario: Given the last subnet of the range, when two profiles start, then the second goes on with the first one, and the used-up pools are asked again after a minute', async () => {
    const { run, asked, now, advance } = docker();
    const { create } = createProfileNetworks({ run, now, interfaces: alone, first: 2 ** 16 - 1 });
    await create('p1');
    advance(MINUTE - 1);
    await create('p2');
    assert.deepEqual(asked, [null, '10.223.255.240/28', '10.208.0.0/28']);
    advance(1);
    await create('p3');
    assert.deepEqual(asked.slice(3), [null, '10.208.0.16/28']);
  });

  it('Scenario: Given a command that is given up, when Docker makes the network all the same, then it is named after a minute until it is gone', async () => {
    const { run, networks, now, advance } = docker({ lateMs: 30 });
    const { create, remove, left } = createProfileNetworks({ run, now, interfaces: alone });
    await assert.rejects(create('p1'), { killed: true });
    await remove('p1');
    assert.deepEqual([networks.size, left()], [0, []], 'it is not there yet');
    await new Promise(resolve => setTimeout(resolve, 60));
    assert.equal(networks.size, 1);
    advance(MINUTE);
    assert.deepEqual(left(), ['p1']);
    await remove('p1');
    assert.deepEqual([networks.size, left()], [0, []]);
  });

  it('Scenario: Given a network that Docker does not remove, when a minute is over, then it is named again until Docker says that it is not there', async () => {
    let said = 'Cannot connect to the Docker daemon';
    let time = 0;
    const run = () => Promise.reject(refused(said));
    const { remove, left } = createProfileNetworks({ run, now: () => time });
    await remove('p1');
    assert.deepEqual(left(), []);
    time += MINUTE;
    assert.deepEqual(left(), ['p1']);
    said = 'Error response from daemon: network p1 not found';
    await remove('p1');
    assert.deepEqual(left(), []);
  });

  it('Scenario: Given Docker fails for another reason, when a profile starts, then that is the failure, and no subnet is tried', async () => {
    const { run, asked } = docker({ usedUp: 'Cannot connect to the Docker daemon' });
    const { create } = createProfileNetworks({ run, interfaces: alone, first: 0 });
    await assert.rejects(create('p1'), { stderr: 'Cannot connect to the Docker daemon' });
    assert.deepEqual(asked, [null]);
  });
});
