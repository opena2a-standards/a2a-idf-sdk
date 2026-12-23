// Timestamps of the conformance-suite structures: `YYYY-MM-DDTHH:MM:SSZ`,
// always UTC and always to the second. The fixed form makes lexicographic
// comparison chronological comparison, so two timestamps compare as strings.

const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export function isTimestamp(v: unknown): v is string {
  return typeof v === "string" && TIMESTAMP.test(v);
}

/** Unix seconds in the form above, to compare with a signed timestamp. */
export function timestampOf(unixSeconds: number): string {
  return new Date(Math.floor(unixSeconds) * 1000).toISOString().slice(0, 19) + "Z";
}
