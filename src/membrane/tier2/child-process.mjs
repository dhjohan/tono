/**
 * Shared spawn/close observation for the Tier 2 launchers. Both launchers must
 * publish `tier2_process_started` only after the OS confirms the child
 * spawned, and must never leave a `close`/`error` event unobserved.
 */

/**
 * @param {import('node:child_process').ChildProcess} child
 * @returns {Promise<void>} resolves once the OS confirms the spawn;
 *   rejects if the child errors before spawning or closes first
 */
export function waitForChildSpawn(child) {
  return new Promise((resolve, reject) => {
    /** @param {Error} error */
    const onError = (error) => {
      cleanup();
      reject(error);
    };
    const onSpawn = () => {
      cleanup();
      resolve();
    };
    const onClose = () => {
      cleanup();
      reject(new Error('Tier 2 child closed before the spawn was confirmed'));
    };
    const cleanup = () => {
      child.off('error', onError);
      child.off('spawn', onSpawn);
      child.off('close', onClose);
    };
    child.once('error', onError);
    child.once('spawn', onSpawn);
    child.once('close', onClose);
  });
}

/**
 * Wait for the child to fully close, bounded so a wedged process cannot stall
 * disposal forever. Never rejects: this is only a best-effort reap before the
 * caller propagates the original error. Polls as well as listening so an
 * already-emitted close cannot be missed.
 *
 * @param {import('node:child_process').ChildProcess} child
 * @param {number} timeoutMs
 * @returns {Promise<void>}
 */
export function waitForChildClose(child, timeoutMs) {
  return new Promise((resolve) => {
    const deadline = Date.now() + timeoutMs;
    /** @type {NodeJS.Timeout | undefined} */
    let poll;
    const done = () => {
      if (poll !== undefined) {
        clearTimeout(poll);
      }
      clearTimeout(deadlineTimer);
      child.off('close', done);
      child.off('error', done);
      resolve();
    };
    const check = () => {
      if (child.exitCode !== null || child.signalCode !== null) {
        done();
        return;
      }
      if (Date.now() >= deadline) {
        done();
        return;
      }
      poll = setTimeout(check, 5);
    };
    const deadlineTimer = setTimeout(done, timeoutMs + 50);
    child.once('close', done);
    child.once('error', done);
    check();
  });
}
