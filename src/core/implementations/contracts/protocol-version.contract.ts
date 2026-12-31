/**
 * Supported wire-protocol versions.
 *
 * This type lives in core so implementation contracts do not depend on
 * protocol modules. The legacy protocol path re-exports it for compatibility.
 */
export type ProtocolVersion = 1 | 2 | 3;
