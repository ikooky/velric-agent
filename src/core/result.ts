/** A value that survives JSON serialization. */
export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

/** Result type for operations that can fail with a structured error. */
export type Result<T, E = ToolError> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };


/** A structured, actionable tool failure. */
export interface ToolError {
  readonly code: string;
  readonly message: string;
  readonly details?: Record<string, JsonValue>;
  readonly remediation?: string;
}

export const toolError = (
  code: string,
  message: string,
  extras: { details?: Record<string, JsonValue>; remediation?: string } = {},
): ToolError => ({ code, message, ...extras });


/** A caller-side argument error (bad literal, malformed record). The CLI layer renders it as the
 *  usage line + exit 2; libraries below the CLI throw it instead of process.exit so `finally`
 *  blocks (root locks) still run. */
export class UsageError extends Error {
  readonly usage: string;
  constructor(usage: string, message: string) { super(message); this.name = "UsageError"; this.usage = usage; }
}
