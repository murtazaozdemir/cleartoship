/** Wire-level helpers for the MCP server (`mcp.ts`): encoding a message and splitting input into lines. */

/**
 * One protocol message as a line of text. U+2028 and U+2029 are escaped (some
 * clients split lines on them), and a number JSON cannot carry (NaN, Infinity)
 * is an error here rather than a quiet `null` on the wire.
 */
export function encodeMessage(message: Record<string, unknown>): string {
  let bad = false;
  const text = JSON.stringify({ jsonrpc: '2.0', ...message }, (_key, value) => {
    if (typeof value === 'number' && !Number.isFinite(value)) bad = true;
    return value;
  });
  if (bad) throw new Error('a reply held a number JSON cannot carry (NaN or Infinity)');
  return text.replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
}

export const validId = (id: unknown): id is string | number => typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id));
export const idKey = (id: unknown): string => `${typeof id}:${String(id)}`;

/**
 * Splits a stream of text into lines. A line longer than `max` is not kept: it
 * is reported once through `onTooLong` and skipped to its newline, so one huge
 * message cannot be held in memory.
 */
export class LineReader {
  private buf = '';
  private skipping = false;
  constructor(
    private readonly max: number,
    private readonly onLine: (line: string) => void,
    private readonly onTooLong: () => void,
  ) {}

  push(chunk: string): void {
    this.buf += chunk;
    let nl: number;
    while ((nl = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, nl).replace(/\r$/, '');
      this.buf = this.buf.slice(nl + 1);
      if (this.skipping) this.skipping = false;
      else if (line.length > this.max) this.onTooLong();
      else this.onLine(line);
    }
    if (this.buf.length > this.max) {
      if (!this.skipping) this.onTooLong();
      this.skipping = true;
      this.buf = '';
    }
  }

  /** The input ended: a last line with no newline is still a line. */
  flush(): void {
    if (this.buf.trim() && !this.skipping) this.onLine(this.buf.replace(/\r$/, ''));
    this.buf = '';
  }
}
