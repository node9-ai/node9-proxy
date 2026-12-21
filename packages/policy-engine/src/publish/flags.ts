// packages/policy-engine/src/publish/flags.ts
// Flags and operands as gh's option parser (pflag) splits them, for the
// readers of publishing calls (creates.ts, uploads.ts).

export interface Flag {
  name: string;
  /** Null: not readable. Undefined: a flag with no value. */
  value?: string | null;
}

/** The flags of `gh api` that take a value. */
export const API_VALUE_LETTERS: ReadonlySet<string> = new Set([...'XfFHqtp']);
export const API_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--method',
  '--raw-field',
  '--field',
  '--header',
  '--input',
  '--jq',
  '--template',
  '--cache',
  '--preview',
  '--hostname',
]);

export function readFlags(
  args: (string | null)[],
  valueLetters: ReadonlySet<string>,
  longTakesValue: (name: string) => boolean
): { flags: Flag[]; operands: (string | null)[] } {
  const flags: Flag[] = [];
  const operands: (string | null)[] = [];
  for (let i = 0; i < args.length; i++) {
    const w = args[i];
    if (w === null || !w.startsWith('-') || w === '-') {
      operands.push(w);
      continue;
    }
    if (w === '--') {
      operands.push(...args.slice(i + 1));
      break;
    }
    if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      if (eq > 0) flags.push({ name: w.slice(0, eq), value: w.slice(eq + 1) });
      else if (longTakesValue(w)) flags.push({ name: w, value: args[++i] ?? null });
      else flags.push({ name: w });
      continue;
    }
    // A cluster of short flags: `-dw`, `-Ro/n`, `-R=o/n`, `-dR o/n`.
    for (let k = 1; k < w.length; k++) {
      const name = `-${w[k]}`;
      if (!valueLetters.has(w[k])) {
        flags.push({ name });
        continue;
      }
      const rest = w.slice(k + 1).replace(/^=/, '');
      flags.push({ name, value: k + 1 < w.length ? rest : (args[++i] ?? null) });
      break;
    }
  }
  return { flags, operands };
}
