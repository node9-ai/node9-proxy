// What public registry answers say about a package name that is not on the registry
// (missing-package-check-cap-and-wording-design.md, gap 2). Stubbed fetch; synthetic names.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  isPythonStdlibName,
  pypiRefusesAsStdlib,
  pythonStdlibNames,
  probeSimilar,
  pypiSimilarFromIndex,
  pypiUltranormalize,
  separatorVariants,
} from '../similar-name';

const REG = 'http://registry.test';
const PYPI = 'http://pypi.test';
let saved: Record<string, string | undefined>;
let calls: { url: string; method: string }[];
let existing: Set<string>;
let indexBody: (() => Response) | null;

beforeEach(() => {
  saved = {
    NODE9_TESTING: process.env.NODE9_TESTING,
    NODE9_NPM_REGISTRY_URL: process.env.NODE9_NPM_REGISTRY_URL,
    NODE9_PYPI_URL: process.env.NODE9_PYPI_URL,
  };
  process.env.NODE9_TESTING = '1';
  process.env.NODE9_NPM_REGISTRY_URL = REG;
  process.env.NODE9_PYPI_URL = PYPI;
  calls = [];
  existing = new Set();
  indexBody = null;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    const u = String(url);
    calls.push({ url: u, method: init?.method ?? 'GET' });
    if (u === `${PYPI}/simple/`) return indexBody ? indexBody() : new Response('', { status: 404 });
    return new Response(null, { status: existing.has(u) ? 200 : 404 });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

/** The index as PyPI serves it, cut into chunks at awkward places. */
function index(names: string[], chunk = 37): Response {
  const text = JSON.stringify({
    meta: { '_last-serial': 1, 'api-version': '1.4' },
    projects: names.map((name, i) => ({ '_last-serial': i, name })),
  });
  const bytes = new TextEncoder().encode(text);
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      for (let i = 0; i < bytes.length; i += chunk) c.enqueue(bytes.slice(i, i + chunk));
      c.close();
    },
  });
  return new Response(stream, { status: 200 });
}

describe('pypiUltranormalize: the name PyPI compares before it accepts a new project', () => {
  it('removes separators, folds look-alike letters and lowercases', () => {
    // warehouse: lower(replace(replace(replace(name, [._-], ''), [lLiI], '1'), [oO], '0'))
    expect(pypiUltranormalize('N9_Canary.Twin-x')).toBe('n9canarytw1nx');
    expect(pypiUltranormalize('n9-canary-tool')).toBe(pypiUltranormalize('n9canarytooI'));
    expect(pypiUltranormalize('n9-canary-o')).toBe(pypiUltranormalize('n9.canary_0'));
    expect(pypiUltranormalize('n9-canary-a')).not.toBe(pypiUltranormalize('n9-canary-b'));
  });
});

describe('isPythonStdlibName', () => {
  it('knows standard library modules, in any spelling PyPI treats as the same', () => {
    for (const n of ['sqlite3', 'json', 'os', 'tkinter', 'SQLite3', 'py_compile', 'py-compile'])
      expect(isPythonStdlibName(n)).toBe(true);
    for (const n of ['n9-canary', 'requests', 'sqlite4', 'jsonx'])
      expect(isPythonStdlibName(n)).toBe(false);
  });
});

describe('separatorVariants: the names one separator away', () => {
  it('a name with no separator: one hyphen at each place', () => {
    expect(separatorVariants('npm', 'n9ab')).toEqual(['n-9ab', 'n9-ab', 'n9a-b']);
  });

  it('a name with separators: each one removed, all removed, then one more added', () => {
    const v = separatorVariants('npm', 'n9-ca-tw');
    expect(v.slice(0, 3)).toEqual(['n9ca-tw', 'n9-catw', 'n9catw']);
    expect(v).toContain('n9-c-a-tw');
    expect(v).not.toContain('n9-ca-tw');
    expect(new Set(v).size).toBe(v.length);
  });

  it('PyPI: a variant that is the same project under PyPI normalization is not a variant', () => {
    // `a_b`, `a.b` and `a-b` are one project on PyPI: the registry already said it is absent.
    const v = separatorVariants('PyPI', 'n9_ca');
    expect(v).not.toContain('n9-ca');
    expect(v).toContain('n9ca');
  });

  it('is bounded, and a scoped npm name has none', () => {
    expect(separatorVariants('npm', 'x'.repeat(200)).length).toBeLessThanOrEqual(40);
    expect(separatorVariants('npm', '@n9scope/n9tool')).toEqual([]);
  });
});

describe('probeSimilar: guessed variants, asked with HEAD', () => {
  it('npm: finds the existing name one hyphen away', async () => {
    existing.add(`${REG}/n9-canarytwin`);
    expect(await probeSimilar('npm', 'n9canarytwin')).toBe('n9-canarytwin');
    expect(calls.every((c) => c.method === 'HEAD')).toBe(true);
  });

  it('PyPI: finds the existing name with the separator removed', async () => {
    existing.add(`${PYPI}/pypi/n9canarytwin/json`);
    expect(await probeSimilar('PyPI', 'n9-canarytwin')).toBe('n9canarytwin');
  });

  it('nothing found: null, after a bounded number of requests', async () => {
    expect(await probeSimilar('npm', 'n9canarynothing' + 'x'.repeat(80))).toBeNull();
    expect(calls.length).toBeLessThanOrEqual(40);
  });

  it('a limit on probes is kept', async () => {
    expect(await probeSimilar('npm', 'n9canarynothing', { maxProbes: 4 })).toBeNull();
    expect(calls).toHaveLength(4);
  });

  it('a registry that fails is "not found", never a throw', async () => {
    vi.stubGlobal('fetch', async () => {
      throw new Error('socket hang up');
    });
    expect(await probeSimilar('npm', 'n9canarytwin')).toBeNull();
  });

  it('a scoped npm name is not probed', async () => {
    expect(await probeSimilar('npm', '@n9scope/n9tool')).toBeNull();
    expect(calls).toEqual([]);
  });
});

describe('pypiSimilarFromIndex: the full project list, read once', () => {
  it('finds a project with the same ultranormalized name, and says null for a name with none', async () => {
    indexBody = () => index(['aaa', 'n9-canary-twin', 'N9.Canary_Tool', 'zzz']);
    const got = await pypiSimilarFromIndex(['n9canarytwin', 'n9-canary-tooI', 'n9-canary-alone']);
    expect(got).not.toBeNull();
    expect(got!.get('n9canarytwin')).toBe('n9-canary-twin');
    expect(got!.get('n9-canary-tooI')).toBe('N9.Canary_Tool');
    expect(got!.get('n9-canary-alone')).toBeNull();
    expect(calls.filter((c) => c.url === `${PYPI}/simple/`)).toHaveLength(1);
  });

  it('a name split across chunks is still read whole', async () => {
    for (const chunk of [1, 2, 3, 5, 8, 64, 4096]) {
      indexBody = () => index(['n9-canary-first', 'n9-canary-twin', 'n9-canary-last'], chunk);
      const got = await pypiSimilarFromIndex(['n9canarytwin', 'n9canarylast', 'n9canaryfirst']);
      expect([...got!.values()]).toEqual(['n9-canary-twin', 'n9-canary-last', 'n9-canary-first']);
    }
  });

  it('a list that cannot be read, or is cut short, answers null: nothing is known', async () => {
    indexBody = () => new Response('boom', { status: 500 });
    expect(await pypiSimilarFromIndex(['n9canarytwin'])).toBeNull();
    indexBody = () => new Response('{"meta":{},"projects":[{"name":"n9-canary-tw', { status: 200 });
    expect(await pypiSimilarFromIndex(['n9canarytwin'])).toBeNull();
    indexBody = () => new Response('<html>not the list</html>', { status: 200 });
    expect(await pypiSimilarFromIndex(['n9canarytwin'])).toBeNull();
  });

  it('asks nothing when there is no name to look for', async () => {
    expect((await pypiSimilarFromIndex([]))!.size).toBe(0);
    expect(calls).toEqual([]);
  });
});

describe('pypiSimilarFromIndex: a name the list holds itself', () => {
  it('is reported as registered, not as a similar project and not as free', async () => {
    indexBody = () => index(['n9-canary-aaa', 'N9_Canary.Norelease', 'n9-canary-zzz']);
    const registered = new Set<string>();
    const got = await pypiSimilarFromIndex(['n9-canary-norelease', 'n9-canary-alone'], {
      registered,
    });
    expect(got!.get('n9-canary-norelease')).toBeNull();
    expect([...registered]).toEqual(['n9-canary-norelease']);
  });
});

describe('separatorVariants: only a plain registry name is ever put in a URL', () => {
  it('a name with a character no registry name has gets no variants', () => {
    for (const n of ['n9?x=1', 'n9#frag', '../n9', 'n9 canary', '-n9', ''])
      expect([n, separatorVariants('npm', n), separatorVariants('PyPI', n)]).toEqual([n, [], []]);
  });
});

describe('pypiRefusesAsStdlib: every name PyPI refuses as a standard library module', () => {
  it('a Python 2 module, a private module and a submodule are refused', () => {
    for (const n of ['urllib2', 'cPickle', 'StringIO', '_thread', 'os.path', 'xml.etree'])
      expect([n, pypiRefusesAsStdlib(n)]).toEqual([n, true]);
  });
  it('an ordinary name is not, and neither is one that only starts like a module', () => {
    for (const n of ['n9-canary-tool', 'json-n9-canary', 'os-n9', 'requests'])
      expect([n, pypiRefusesAsStdlib(n)]).toEqual([n, false]);
  });
  it("holds every name of today's standard library", () => {
    // "PyPI does not allow a project by that name" is said of each of these names.
    expect(pythonStdlibNames().length).toBeGreaterThan(200);
    expect(pythonStdlibNames().filter((n) => !pypiRefusesAsStdlib(n))).toEqual([]);
    for (const n of ['sqlite3', 'json', 'tkinter', 'asyncio', 'tomllib', 'distutils', 'imp'])
      expect([n, isPythonStdlibName(n)]).toEqual([n, true]);
  });
});
