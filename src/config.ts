// Parse a numeric wrangler var, falling back to a default when unset or invalid.
export function numVar(value: string | undefined, fallback: number): number {
  if (value === undefined || value === "") return fallback;
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function log(event: string, fields: Record<string, unknown> = {}): void {
  console.log(JSON.stringify({ event, ...fields }));
}

export function logError(event: string, err: unknown, fields: Record<string, unknown> = {}): void {
  console.error(
    JSON.stringify({
      event,
      error: err instanceof Error ? err.message : String(err),
      ...fields,
    }),
  );
}
