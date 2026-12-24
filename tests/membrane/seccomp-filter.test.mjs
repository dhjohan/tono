import assert from 'node:assert/strict';
import test from 'node:test';

import {
  AUDIT_ARCH_X86_64,
  SECCOMP_RET_ALLOW,
  SECCOMP_RET_ERRNO_EPERM,
  SECCOMP_RET_ERRNO_ENOSYS,
  buildLinuxSeccompFilter,
} from '../../src/membrane/tier2/seccomp-filter.mjs';

/**
 * Evaluate the small classic-BPF subset emitted by the filter.
 *
 * @param {Buffer} bytes
 * @param {number} syscall
 * @param {number} arg0Low
 * @param {number} architecture
 */
function evaluate(bytes, syscall, arg0Low = 0, architecture = AUDIT_ARCH_X86_64) {
  const instructions = Array.from({ length: bytes.length / 8 }, (_, index) => ({
    code: bytes.readUInt16LE(index * 8),
    jt: bytes.readUInt8(index * 8 + 2),
    jf: bytes.readUInt8(index * 8 + 3),
    k: bytes.readUInt32LE(index * 8 + 4),
  }));
  const LOAD_ARCH = 0x20;
  const JUMP = 0x15;
  const AND = 0x54;
  const RETURN = 0x06;
  let accumulator = 0;
  let pc = 0;
  while (pc < instructions.length) {
    const instruction = instructions[pc];
    if (instruction.code === LOAD_ARCH) {
      accumulator = instruction.k === 4 ? architecture : instruction.k === 0 ? syscall : arg0Low;
      pc += 1;
      continue;
    }
    if (instruction.code === JUMP) {
      pc += accumulator === instruction.k ? instruction.jt + 1 : instruction.jf + 1;
      continue;
    }
    if (instruction.code === AND) {
      accumulator = (accumulator & instruction.k) >>> 0;
      pc += 1;
      continue;
    }
    if (instruction.code === RETURN) {
      return instruction.k;
    }
    throw new Error(`unsupported test instruction 0x${instruction.code.toString(16)}`);
  }
  throw new Error('filter did not return');
}

test('clone rejects every namespace flag while ordinary process and thread clones remain allowed', () => {
  const filter = buildLinuxSeccompFilter();
  assert.equal(evaluate(filter, 56, 0), SECCOMP_RET_ALLOW);
  assert.equal(evaluate(filter, 56, 0x00000100 | 0x00000200), SECCOMP_RET_ALLOW);
  for (const flag of [
    0x00020000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000, 0x7e020000,
  ]) {
    assert.equal(evaluate(filter, 56, flag), SECCOMP_RET_ERRNO_EPERM);
  }
});

test('clone3, socket creation, other architectures, and custom clone3 allowlists deny', () => {
  const filter = buildLinuxSeccompFilter();
  assert.equal(evaluate(filter, 435), SECCOMP_RET_ERRNO_ENOSYS);
  assert.equal(evaluate(filter, 41), SECCOMP_RET_ERRNO_EPERM);
  assert.equal(evaluate(filter, 290), SECCOMP_RET_ALLOW);
  assert.equal(evaluate(filter, 291), SECCOMP_RET_ALLOW);
  assert.equal(evaluate(filter, 56, 0, 0), SECCOMP_RET_ERRNO_EPERM);
  assert.throws(() => buildLinuxSeccompFilter([435]), /clone3 cannot be allowlisted/);
  assert.equal(evaluate(buildLinuxSeccompFilter([]), 56), SECCOMP_RET_ERRNO_EPERM);
  assert.equal(evaluate(buildLinuxSeccompFilter([]), 435), SECCOMP_RET_ERRNO_ENOSYS);
});
