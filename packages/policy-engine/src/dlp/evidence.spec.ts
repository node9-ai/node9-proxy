import { describe, it, expect } from 'vitest';
import { DLP_PATTERNS, scanArgs } from './index';
import {
  KEY_WRAPPER_PATTERNS,
  NAME_ONLY_PATTERNS,
  secretEvidence,
  withoutKeyWrappers,
} from './evidence';

// Assembled at run time: no header or key literal in the source.
const HEADER = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
const FOOTER = ['-----END', 'PRIVATE KEY-----'].join(' ');
const LINE = Array.from({ length: 64 }, (_, i) => String.fromCharCode(65 + ((i * 7) % 26))).join(
  ''
);
const TYPE = '"type": "service_account"';

describe('secretEvidence', () => {
  it('names only patterns that exist', () => {
    const known = new Set(DLP_PATTERNS.map((p) => p.name));
    for (const name of [...NAME_ONLY_PATTERNS, ...KEY_WRAPPER_PATTERNS])
      expect(known.has(name), name).toBe(true);
  });

  it('a vendor format is a key; a value known by its name is not', () => {
    expect(secretEvidence('AWS Access Key ID', 'x')).toBe('format');
    expect(secretEvidence('Bearer Token', 'x')).toBe('format');
    expect(secretEvidence('Assigned Secret', 'x')).toBe('name');
    expect(secretEvidence('Inline Secret Assignment', 'x')).toBe('name');
  });

  it('a key file header or type line with no key behind it is not a key', () => {
    for (const text of [
      HEADER,
      `grep -rn "${HEADER}" .`,
      `${HEADER}\n...\n${FOOTER}`,
      `${HEADER}\n${'A'.repeat(64)}\n${FOOTER}`,
      `{${TYPE}, "private_key": "test"}`,
    ]) {
      expect(secretEvidence('Private Key (PEM)', text), text.slice(0, 40)).toBe('name');
      expect(secretEvidence('GCP Service Account', { content: text })).toBe('name');
    }
  });

  it('the same header with a key behind it is a key, however it is written', () => {
    for (const text of [
      `${HEADER}\n${LINE}\n${FOOTER}`,
      `{${TYPE}, "private_key": "${HEADER}\\n${LINE}\\n${FOOTER}\\n"}`,
      `{\\"private_key\\": \\"${HEADER}\\\\n${LINE}\\\\n${FOOTER}\\"}`,
      `${HEADER}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n${LINE}\n${FOOTER}`,
    ]) {
      expect(secretEvidence('Private Key (PEM)', text)).toBe('format');
      expect(secretEvidence('GCP Service Account', { edits: [{ new_string: text }] })).toBe(
        'format'
      );
    }
  });

  it('a key beside a wrapper is found once the wrapper is taken out', () => {
    // Assembled at run time; not a real key.
    const key = ['AKIA', 'J2XZKZMV', 'P3NQRSTU'].join('');
    const args = { content: `{${TYPE}}\n${HEADER}\n`, note: [`id ${key}`] };
    expect(scanArgs(args)?.patternName).toMatch(/GCP|PEM/);
    expect(scanArgs(withoutKeyWrappers(args))?.patternName).toMatch(/AWS/);
  });
});
