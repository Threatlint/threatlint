'use strict';

/**
 * The Docker network of each profile's container. Every container has one of its own, so no worker reaches another
 * one past the gateway.
 *
 *   createProfileNetworks({ run, now, interfaces, first }) -> {
 *     create(name)    makes the network. What an earlier start left under the name goes first
 *     remove(name)    it never rejects: what it could not remove is in left()
 *     left()          the names of networks that may still be there, though nobody wanted them for a minute. The
 *                     caller removes them once more, unless it uses the name again }
 *     run          execFile() as a promise
 *     interfaces   os.networkInterfaces(): the networks that this server is in
 *     first        the number of the subnet to begin with. By chance, so that a second gateway on this server does
 *                  not begin among the ones that the first has
 *
 * Docker makes one network after another, and the time limit of a command goes on while it waits in there. So the
 * caller lets only a few starts at a time come here (STARTS_AT_ONCE in profile-workers.cjs). A command that was
 * given up may still make its network afterwards, which is what left() is for.
 *
 * Docker gives a new network the addresses of its default pools, and those end at about 30 networks. From then on
 * a network gets a subnet of its own from RANGE, the smallest that is of use, so that the pools do not limit how
 * many people work at once. Nothing else about the network differs. A subnet that this server is in already, or
 * that Docker refuses because another network has it, is passed over. Two starts at the same time never try the
 * same one.
 */
const crypto = require('node:crypto');
const os = require('node:os');

/** 10.208.0.0/12: 65536 subnets of 16 addresses, outside Docker's default pools (172.17 to 172.31 and 192.168). */
const RANGE = Object.freeze({ first: addressNumber('10.208.0.0'), subnets: 2 ** 16 });
const SUBNET_SIZE = 16;
/** How many subnets Docker is asked for before the start of a profile fails. */
const ATTEMPTS = 20;
const TIMEOUT_MS = 15_000;
/** After Docker said that its pools are used up, they are not asked for this long. */
const POOLS_PAUSE_MS = 60_000;
/** After this long Docker is through with a command that was given up. */
const SETTLED_MS = 60_000;
/** What Docker says, in its older and its newer releases. */
const POOLS_USED_UP = /non-overlapping IPv4 address pool|address pools have been fully subnetted/i;
const SUBNET_TAKEN = /pool overlaps with other one|networks have overlapping IPv4/i;
const NOT_THERE = /network \S+ not found|no such network/i;

function addressNumber(address) {
  return address.split('.').reduce((number, part) => number * 256 + Number(part), 0);
}
const addressText = number =>
  [2 ** 24, 2 ** 16, 2 ** 8, 1].map(unit => Math.floor(number / unit) % 256).join('.');

/** The first and the last address of each IPv4 network that this server is in. */
function ownNetworks(interfaces) {
  return Object.values(interfaces())
    .flat()
    .filter(({ family }) => family === 'IPv4')
    .map(({ address, netmask }) => {
      const mask = addressNumber(netmask);
      const first = (addressNumber(address) & mask) >>> 0;
      return { first, last: first + (2 ** 32 - 1 - mask) };
    });
}

function createProfileNetworks({
  run,
  now = Date.now,
  interfaces = os.networkInterfaces,
  first: begin = crypto.randomInt(RANGE.subnets),
}) {
  let next = begin;
  let poolsPausedUntil = -Infinity;
  /** By name, when a command was given up or failed that leaves open whether the network is there. */
  const unsure = new Map();
  const network = (...args) =>
    run('docker', ['network', ...args], { windowsHide: true, timeout: TIMEOUT_MS });

  /** The next subnet that this server is not in. Its turn has passed for every other start. */
  function takeSubnet() {
    const own = ownNetworks(interfaces);
    for (let passed = 0; passed < RANGE.subnets; passed++) {
      const first = RANGE.first + (next++ % RANGE.subnets) * SUBNET_SIZE;
      const last = first + SUBNET_SIZE - 1;
      if (!own.some(network => network.first <= last && first <= network.last))
        return `${addressText(first)}/28`;
    }
    throw new Error('This server is in every network that a profile could get');
  }

  /** Runs `docker network create`. False when Docker refuses for that reason; any other failure rejects. */
  async function isCreated(name, reason, options = []) {
    try {
      await network('create', ...options, name);
      unsure.delete(name);
      return true;
    } catch (error) {
      if (error?.killed) unsure.set(name, now());
      if (reason.test(String(error?.stderr))) return false;
      throw error;
    }
  }

  async function create(name) {
    await remove(name);
    if (now() >= poolsPausedUntil) {
      if (await isCreated(name, POOLS_USED_UP)) return;
      poolsPausedUntil = now() + POOLS_PAUSE_MS;
    }
    for (let attempt = 0; attempt < ATTEMPTS; attempt++)
      if (await isCreated(name, SUBNET_TAKEN, ['--subnet', takeSubnet()])) return;
    poolsPausedUntil = -Infinity;
    throw new Error('Docker has no free network for this profile');
  }

  const isSettled = name => now() - unsure.get(name) >= SETTLED_MS;
  async function remove(name) {
    try {
      await network('rm', name);
      unsure.delete(name);
    } catch (error) {
      if (!NOT_THERE.test(String(error?.stderr))) unsure.set(name, now());
      // Docker may still be making it, so that it is not there says little at first.
      else if (isSettled(name)) unsure.delete(name);
    }
  }
  const left = () => [...unsure.keys()].filter(isSettled);

  return { create, remove, left };
}

module.exports = { createProfileNetworks };
