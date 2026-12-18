/** Linux cgroup-v2 resource and disposal boundary for Tier 2. No process is
 * spawned here and no fallback to per-process-only limits is provided. */

import { existsSync, mkdtempSync, readFileSync, rmdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const CGROUP_ROOT = '/sys/fs/cgroup';
const TERMINATION_TIMEOUT_MS = 5000;

/**
 * @typedef {Object} LinuxCgroup
 * @property {string} path
 * @property {number} memoryBytes
 */

/**
 * @param {string} path
 * @returns {string}
 */
function read(path) {
  return readFileSync(path, 'utf8').trim();
}

/**
 * @param {string} name
 * @param {string} contents
 */
function requireControllers(name, contents) {
  const enabled = new Set(contents.split(/\s+/).filter(Boolean));
  for (const required of ['cpu', 'memory']) {
    if (!enabled.has(required)) {
      throw new Error(`cgroup v2 ${required} controller is unavailable in ${name}`);
    }
  }
}

/**
 * Create and configure one hard tree-wide resource boundary. Attachment to
 * `cgroup.procs` must happen before the guest `exec`, by the launch shell.
 *
 * @param {number} memoryBytes
 * @param {number} cpuSeconds
 * @param {number} timeoutMs
 * @returns {LinuxCgroup}
 */
export function createLinuxCgroup(memoryBytes, cpuSeconds, timeoutMs) {
  if (!Number.isSafeInteger(memoryBytes) || memoryBytes < 1) {
    throw new Error('cgroup memory budget must be a positive safe integer');
  }
  if (
    !Number.isSafeInteger(cpuSeconds) ||
    cpuSeconds < 1 ||
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 1
  ) {
    throw new Error('cgroup CPU and wall budgets must be positive safe integers');
  }
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
    throw new Error('cgroup-v2 Tier 2 evidence currently requires the recorded root supervisor');
  }
  requireControllers('controllers', read(join(CGROUP_ROOT, 'cgroup.controllers')));
  const subtree = join(CGROUP_ROOT, 'cgroup.subtree_control');
  const current = read(subtree);
  for (const controller of ['cpu', 'memory']) {
    if (!current.split(/\s+/).includes(controller)) {
      writeFileSync(subtree, `+${controller}`);
    }
  }
  requireControllers('subtree_control', read(subtree));
  const path = mkdtempSync(join(CGROUP_ROOT, 'tono-tier2-'));
  try {
    writeFileSync(join(path, 'memory.max'), String(memoryBytes));
    // Bound aggregate CPU to the approved fraction of one CPU for the wall
    // window: cpu.max = quota period, with a 100ms period.
    const quota = Math.max(
      1,
      Math.min(100000, Math.floor((100000 * cpuSeconds * 1000) / timeoutMs)),
    );
    writeFileSync(join(path, 'cpu.max'), `${quota} 100000`);
    if (!existsSync(join(path, 'cgroup.kill'))) {
      throw new Error('cgroup.kill is required for bounded tree disposal');
    }
    return { path, memoryBytes };
  } catch (error) {
    rmdirSync(path);
    throw error;
  }
}

/**
 * @param {string} path
 * @returns {number}
 */
export function linuxCgroupProcessCount(path) {
  const text = read(join(path, 'cgroup.procs'));
  return text.length === 0 ? 0 : text.split(/\s+/).filter(Boolean).length;
}

/**
 * @param {string} path
 * @returns {number[]}
 */
export function linuxCgroupProcessIds(path) {
  const text = read(join(path, 'cgroup.procs'));
  return text.length === 0 ? [] : text.split(/\s+/).filter(Boolean).map(Number);
}

/**
 * @param {string} path
 */
export function linuxCgroupMemoryCurrent(path) {
  return Number(read(join(path, 'memory.current')));
}

/**
 * @typedef {Object} LinuxCgroupCpuStat
 * @property {number} usageUsec total CPU time consumed by the tree
 * @property {number} userUsec
 * @property {number} systemUsec
 * @property {number} nrPeriods throttling windows accounted by the kernel
 * @property {number} nrThrottled windows in which the tree was throttled
 * @property {number} throttledUsec total time the tree was throttled
 */

/**
 * Read the cpu.stat accounting file. The values are cumulative for the
 * cgroup's lifetime, so a fresh per-launch cgroup yields per-launch deltas.
 *
 * @param {string} path
 * @returns {LinuxCgroupCpuStat}
 */
export function linuxCgroupCpuStat(path) {
  const raw = read(join(path, 'cpu.stat'));
  /** @type {Record<string, number>} */
  const values = {};
  for (const line of raw.split('\n')) {
    const match = /^([a-z_]+)\s+(\d+)$/.exec(line.trim());
    if (match) {
      values[match[1]] = Number(match[2]);
    }
  }
  return {
    usageUsec: values.usage_usec ?? 0,
    userUsec: values.user_usec ?? 0,
    systemUsec: values.system_usec ?? 0,
    nrPeriods: values.nr_periods ?? 0,
    nrThrottled: values.nr_throttled ?? 0,
    throttledUsec: values.throttled_usec ?? 0,
  };
}

/**
 * @param {string} path
 */
export function killLinuxCgroup(path) {
  writeFileSync(join(path, 'cgroup.kill'), '1');
}

/**
 * Kill the whole tree and require both an empty cgroup and successful removal.
 * Failure is propagated and can never be converted into disposal evidence.
 *
 * @param {string} path
 */
export async function disposeLinuxCgroup(path) {
  killLinuxCgroup(path);
  const deadline = Date.now() + TERMINATION_TIMEOUT_MS;
  for (;;) {
    if (linuxCgroupProcessCount(path) === 0) {
      rmdirSync(path);
      return;
    }
    if (Date.now() >= deadline) {
      throw new Error('cgroup process tree did not empty within the termination deadline');
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}
