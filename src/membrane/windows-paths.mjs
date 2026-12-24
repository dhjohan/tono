/**
 * Shared Windows path-segment hazards for the membrane path validators.
 *
 * A segment whose base name (the part before the first dot) is a reserved DOS
 * device name is not a usable file on Windows, regardless of extension or
 * case: `CON`, `con.txt`, `COM1.log`. Callers either reject the segment or
 * fail closed. This module classifies; it never reads or writes the disk.
 */

export const WINDOWS_DEVICE_PATTERN = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

/**
 * @param {string} segment one path segment (no separators)
 * @returns {boolean}
 */
export function isWindowsDeviceSegment(segment) {
  return WINDOWS_DEVICE_PATTERN.test(segment);
}
