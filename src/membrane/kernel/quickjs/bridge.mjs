/**
 * Fixed-size SharedArrayBuffer transport used by the QuickJS worker backend.
 *
 * Layout (all offsets are bytes):
 *
 * ```text
 * 0                  Int32 control[4]
 *                    [0] request state: 1 = request pending, 0 = response ready
 *                    [1] request byte length
 *                    [2] response byte length
 *                    [3] reserved
 * 16                 request bytes, MAX_KERNEL_PAYLOAD_BYTES
 * 16 + MAX           response bytes, MAX_KERNEL_PAYLOAD_BYTES
 * ```
 *
 * The worker posts only a notification that a request is pending. Payload bytes travel
 * through this shared buffer, never through a transferable host object or function.
 */

import { MAX_KERNEL_PAYLOAD_BYTES } from '../diagnostics.mjs';

export const BRIDGE_CONTROL_BYTES = 16;
export const BRIDGE_REQUEST_STATE_INDEX = 0;
export const BRIDGE_REQUEST_LENGTH_INDEX = 1;
export const BRIDGE_RESPONSE_LENGTH_INDEX = 2;
export const BRIDGE_REQUEST_OFFSET = BRIDGE_CONTROL_BYTES;
export const BRIDGE_RESPONSE_OFFSET = BRIDGE_REQUEST_OFFSET + MAX_KERNEL_PAYLOAD_BYTES;
export const BRIDGE_BYTE_LENGTH = BRIDGE_RESPONSE_OFFSET + MAX_KERNEL_PAYLOAD_BYTES;
export const BRIDGE_PENDING = 1;
export const BRIDGE_RESPONSE_READY = 0;
