import { describe, it, expect, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { collectAiTools, aiHostOf, MAX_TOOLS } from '../ai-tools';
import { AI_TOOLS, AI_CHAT_HOSTS, type CatalogTool } from '../ai-tools-catalog';
import { AGENT_ID } from '../agent-ids';
import { collectAddonsAndMcpIndex } from '../collect';

const homes: string[] = [];
afterEach(() => {
  for (const h of homes.splice(0)) fs.rmSync(h, { recursive: true, force: true });
});

function home(): string {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'n9-aitools-'));
  homes.push(h);
  return h;
}

function write(file: string, text = ''): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

/** A program on PATH, as an installer leaves it: executable. */
function exe(file: string): void {
  write(file, '#!/bin/sh\n');
  fs.chmodSync(file, 0o755);
}

/** A catalog of made-up tools, so the collector's tests do not move when the
 *  real catalog does. The ids have the real shapes. */
const KNOWN_EXT = 'abcdefghijklmnopabcdefghijklmnop';
const CATALOG: CatalogTool[] = [
  {
    id: 'chatty-desktop',
    name: 'Chatty',
    vendor: 'Chatty Inc',
    kind: 'app',
    macApps: ['Chatty.app'],
    winPackages: ['ChattyInc.Chatty_'],
    winDirs: ['Chatty'],
    desktopFiles: ['com.chatty.Chatty', 'chatty'],
  },
  { id: 'coder-cli', name: 'Coder CLI', kind: 'agent', bins: ['coder-ai'] },
  { id: 'llama-runner', name: 'Llama Runner', kind: 'models', models: 'ollama', bins: ['ollama'] },
  { id: 'model-studio', name: 'Model Studio', kind: 'models', models: 'lmstudio' },
  {
    id: 'side-agent',
    name: 'Side Agent',
    kind: 'agent',
    editorExtensions: ['sidecorp.side-agent'],
  },
  {
    id: 'browse-helper',
    name: 'Browse Helper',
    kind: 'extension',
    chromeExtensions: [KNOWN_EXT],
    firefoxExtensions: ['helper@browse.example'],
  },
];

const opts = (root: string) => ({ root, catalog: CATALOG });

/** A Chromium extension folder as the browser lays it out. */
function chromeExt(
  browserDir: string,
  profile: string,
  id: string,
  version: string,
  manifest: Record<string, unknown>,
  messages?: Record<string, unknown>
): void {
  const dir = path.join(browserDir, profile, 'Extensions', id, version);
  write(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
  if (messages) {
    const locale = String(manifest.default_locale ?? 'en');
    write(path.join(dir, '_locales', locale, 'messages.json'), JSON.stringify(messages));
  }
}

const id32 = (c: string) => c.repeat(32);

/** Tests that act out a POSIX machine with this host's paths: on a Windows
 *  host the paths hold a drive colon (the POSIX PATH separator), the mode
 *  bits do not exist and O_NOFOLLOW is not available. The Windows layout has
 *  its own tests. */
const onPosix = process.platform === 'win32' ? it.skip : it;

describe('collectAiTools: desktop apps', () => {
  it('finds a Linux launcher, also a snap one and a flatpak one, once', () => {
    const h = home();
    const root = path.join(h, 'sysroot');
    write(path.join(root, 'usr/share/applications/com.chatty.Chatty.desktop'));
    write(path.join(root, 'var/lib/snapd/desktop/applications/chatty_chatty.desktop'));
    write(path.join(h, '.local/share/applications/unrelated.desktop'));
    const { tools } = collectAiTools(h, {}, 'linux', opts(root));
    expect(tools).toEqual([
      {
        id: 'chatty-desktop',
        kind: 'app',
        name: 'Chatty',
        vendor: 'Chatty Inc',
        where: ['desktop'],
      },
    ]);
  });

  it('does not take a launcher whose name only starts like a known one', () => {
    const h = home();
    const root = path.join(h, 'sysroot');
    write(path.join(root, 'usr/share/applications/chattyfriend.desktop'));
    expect(collectAiTools(h, {}, 'linux', opts(root)).tools).toEqual([]);
  });

  it('finds a macOS bundle in /Applications or ~/Applications', () => {
    const h = home();
    const root = path.join(h, 'sysroot');
    fs.mkdirSync(path.join(root, 'Applications', 'Chatty.app'), { recursive: true });
    expect(collectAiTools(h, {}, 'darwin', opts(root)).tools.map((t) => t.id)).toEqual([
      'chatty-desktop',
    ]);
    const h2 = home();
    fs.mkdirSync(path.join(h2, 'Applications', 'Chatty.app'), { recursive: true });
    expect(
      collectAiTools(h2, {}, 'darwin', opts(path.join(h2, 'sysroot'))).tools.map((t) => t.id)
    ).toEqual(['chatty-desktop']);
  });

  it('finds a Windows Store package by its family prefix, and a plain install by its folder', () => {
    const h = home();
    const local = path.join(h, 'AppData', 'Local');
    fs.mkdirSync(path.join(local, 'Packages', 'ChattyInc.Chatty_8wekyb3d8bbwe'), {
      recursive: true,
    });
    expect(
      collectAiTools(h, { LOCALAPPDATA: local }, 'win32', opts('')).tools.map((t) => t.id)
    ).toEqual(['chatty-desktop']);

    const h2 = home();
    const local2 = path.join(h2, 'AppData', 'Local');
    fs.mkdirSync(path.join(local2, 'Programs', 'chatty'), { recursive: true });
    expect(
      collectAiTools(h2, { LOCALAPPDATA: local2 }, 'win32', opts('')).tools.map((t) => t.id)
    ).toEqual(['chatty-desktop']);
  });
});

describe('collectAiTools: command-line tools and local models', () => {
  onPosix('finds a binary in a PATH folder and in ~/.local/bin, which a service PATH lacks', () => {
    const h = home();
    const bin = path.join(h, 'tools');
    exe(path.join(bin, 'coder-ai'));
    const viaPath = collectAiTools(h, { PATH: `/nonexistent:${bin}` }, 'linux', opts(h));
    expect(viaPath.tools).toEqual([
      { id: 'coder-cli', kind: 'agent', name: 'Coder CLI', where: ['path'] },
    ]);

    const h2 = home();
    exe(path.join(h2, '.local', 'bin', 'coder-ai'));
    expect(
      collectAiTools(h2, { PATH: '/usr/bin' }, 'linux', opts(h2)).tools.map((t) => t.id)
    ).toEqual(['coder-cli']);
  });

  onPosix('does not take a folder or a file that cannot run for a command', () => {
    const h = home();
    const bin = path.join(h, 'tools');
    fs.mkdirSync(path.join(bin, 'coder-ai'), { recursive: true });
    write(path.join(h, '.local', 'bin', 'coder-ai'), 'notes');
    fs.chmodSync(path.join(h, '.local', 'bin', 'coder-ai'), 0o644);
    expect(collectAiTools(h, { PATH: bin }, 'linux', opts(h)).tools).toEqual([]);
  });

  it('finds a Windows command by its .exe or .cmd name, with ; as the PATH separator', () => {
    const h = home();
    const bin = path.join(h, 'bin');
    write(path.join(bin, 'coder-ai.cmd'));
    const r = collectAiTools(h, { Path: `C:\\nope;${bin}` }, 'win32', opts(''));
    expect(r.tools.map((t) => t.id)).toEqual(['coder-cli']);
  });

  it('lists Ollama models from the manifests tree, the library namespace left out', () => {
    const h = home();
    const m = path.join(h, '.ollama', 'models', 'manifests', 'registry.ollama.ai');
    write(path.join(m, 'library', 'llama3.2', '3b'));
    write(path.join(m, 'library', 'llama3.2', 'latest'));
    write(path.join(m, 'someone', 'tuned', 'v1'));
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools).toEqual([
      {
        id: 'llama-runner',
        kind: 'models',
        name: 'Llama Runner',
        where: ['models'],
        models: ['llama3.2:3b', 'llama3.2:latest', 'someone/tuned:v1'],
      },
    ]);
  });

  it('reads the models folder OLLAMA_MODELS names, and the Linux service one', () => {
    const h = home();
    const own = path.join(h, 'elsewhere');
    write(path.join(own, 'manifests', 'r', 'library', 'phi4', 'latest'));
    write(path.join(h, 'sys', 'usr/share/ollama/.ollama/models/manifests/r/library/qwen3/8b'), '');
    const { tools } = collectAiTools(h, { OLLAMA_MODELS: own }, 'linux', opts(path.join(h, 'sys')));
    expect(tools[0].models).toEqual(['phi4:latest', 'qwen3:8b']);
  });

  it('reads the newer manifests-v2 layout of Ollama too', () => {
    const h = home();
    write(
      path.join(h, '.ollama', 'models', 'manifests-v2', 'ollama.com', 'library', 'gemma3', '4b')
    );
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools[0].models).toEqual(['gemma3:4b']);
  });

  it('lists GPT4All model files from its data folder on each platform', () => {
    const cat: CatalogTool[] = [{ id: 'g4a', name: 'G4A', kind: 'models', models: 'gpt4all' }];
    const h = home();
    write(path.join(h, '.local', 'share', 'nomic.ai', 'GPT4All', 'Llama-3.2-3B.Q4_0.gguf'));
    write(path.join(h, '.local', 'share', 'nomic.ai', 'GPT4All', 'settings.ini'));
    expect(collectAiTools(h, {}, 'linux', { root: h, catalog: cat }).tools[0].models).toEqual([
      'Llama-3.2-3B.Q4_0',
    ]);
    const w = home();
    const local = path.join(w, 'AppData', 'Local');
    write(path.join(local, 'nomic.ai', 'GPT4All', 'phi.gguf'));
    expect(
      collectAiTools(w, { LOCALAPPDATA: local }, 'win32', { root: '', catalog: cat }).tools[0]
        .models
    ).toEqual(['phi']);
  });

  it('lists LM Studio models as publisher/repository, at most 20, and drops odd names', () => {
    const h = home();
    const dir = path.join(h, '.lmstudio', 'models');
    for (let i = 0; i < 30; i++)
      fs.mkdirSync(path.join(dir, 'pub', `model-${String(i).padStart(2, '0')}`), {
        recursive: true,
      });
    fs.mkdirSync(path.join(dir, 'pub', 'has space'), { recursive: true });
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools[0].id).toBe('model-studio');
    expect(tools[0].models).toHaveLength(20);
    expect(tools[0].models?.[0]).toBe('pub/model-00');
    expect(tools[0].models?.join(' ')).not.toContain('has space');
  });

  it('one tool found two ways is one row with both places', () => {
    const h = home();
    exe(path.join(h, '.local', 'bin', 'ollama'));
    write(path.join(h, '.ollama', 'models', 'manifests', 'r', 'library', 'phi4', 'latest'));
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools).toHaveLength(1);
    expect(tools[0].where).toEqual(['models', 'path']);
  });
});

describe('collectAiTools: editor extensions', () => {
  it('reads extensions.json as VS Code writes it, per editor', () => {
    const h = home();
    write(
      path.join(h, '.vscode', 'extensions', 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'SideCorp.Side-Agent', uuid: 'x' }, version: '3.4.1' },
        { identifier: { id: 'ms-python.python' }, version: '2026.1.0' },
      ])
    );
    write(
      path.join(h, '.cursor', 'extensions', 'extensions.json'),
      JSON.stringify([{ identifier: { id: 'sidecorp.side-agent' }, version: '3.4.0' }])
    );
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools).toEqual([
      {
        id: 'side-agent',
        kind: 'agent',
        name: 'Side Agent',
        version: '3.4.1',
        where: ['cursor', 'vscode'],
      },
    ]);
  });

  it('in the folder fallback, skips an extension VS Code marked as removed', () => {
    const h = home();
    const dir = path.join(h, '.vscode', 'extensions');
    fs.mkdirSync(path.join(dir, 'sidecorp.side-agent-3.4.1'), { recursive: true });
    write(path.join(dir, '.obsolete'), JSON.stringify({ 'sidecorp.side-agent-3.4.1': true }));
    expect(collectAiTools(h, {}, 'linux', opts(h)).tools).toEqual([]);
  });

  onPosix('does not follow a manifest that is a symlink', () => {
    const h = home();
    const target = path.join(h, 'elsewhere.json');
    write(target, JSON.stringify({ name: 'Linked', host_permissions: ['https://claude.ai/*'] }));
    const dir = path.join(
      h,
      '.config',
      'google-chrome',
      'Default',
      'Extensions',
      id32('g'),
      '1.0_0'
    );
    fs.mkdirSync(dir, { recursive: true });
    fs.symlinkSync(target, path.join(dir, 'manifest.json'));
    expect(collectAiTools(h, {}, 'linux', opts(h)).tools).toEqual([]);
  });

  it('falls back to the folder names when extensions.json is missing or broken', () => {
    const h = home();
    fs.mkdirSync(path.join(h, '.vscode', 'extensions', 'sidecorp.side-agent-3.4.1'), {
      recursive: true,
    });
    write(path.join(h, '.vscode', 'extensions', 'extensions.json'), '{not json');
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools.map((t) => [t.id, t.version])).toEqual([['side-agent', '3.4.1']]);
  });
});

describe('collectAiTools: browser extensions', () => {
  it('reports a known extension by its id, with the newest version folder, across profiles', () => {
    const h = home();
    const chrome = path.join(h, '.config', 'google-chrome');
    chromeExt(chrome, 'Default', KNOWN_EXT, '6.54.0_0', { name: 'x' });
    chromeExt(chrome, 'Default', KNOWN_EXT, '6.100.0_0', { name: 'x' });
    chromeExt(chrome, 'Profile 2', KNOWN_EXT, '6.9.0_0', { name: 'x' });
    chromeExt(path.join(h, '.config', 'microsoft-edge'), 'Default', KNOWN_EXT, '6.54.0_0', {
      name: 'x',
    });
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools).toEqual([
      {
        id: 'browse-helper',
        kind: 'extension',
        name: 'Browse Helper',
        version: '6.100.0',
        where: ['chrome', 'edge'],
      },
    ]);
  });

  it('says nothing about an extension outside the catalog that names no AI chat site', () => {
    const h = home();
    const chrome = path.join(h, '.config', 'google-chrome');
    chromeExt(chrome, 'Default', id32('b'), '1.0_0', {
      name: 'Password Keeper',
      host_permissions: ['<all_urls>', '*://*.google.com/*', 'https://bank.example/*'],
      permissions: ['storage', 'tabs'],
      content_scripts: [{ matches: ['https://*/*'], js: ['a.js'] }],
    });
    const r = collectAiTools(h, {}, 'linux', opts(h));
    expect(r.tools).toEqual([]);
    expect(JSON.stringify(r)).not.toContain('Password Keeper');
  });

  it('reports an extension outside the catalog that asks for an AI chat site, with those sites only', () => {
    const h = home();
    const chrome = path.join(h, '.config', 'google-chrome');
    chromeExt(
      chrome,
      'Profile 1',
      id32('c'),
      '2.1.0_0',
      {
        name: '__MSG_extName__',
        default_locale: 'en',
        host_permissions: ['https://claude.ai/*', 'https://intranet.example/*'],
        content_scripts: [{ matches: ['*://*.chatgpt.com/*', 'https://mail.example/*'] }],
      },
      { extname: { message: 'Chat Saver\u202e\n PRO' } }
    );
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools).toEqual([
      {
        id: `ext:${id32('c')}`,
        kind: 'extension',
        name: 'Chat Saver PRO',
        version: '2.1.0',
        where: ['chrome'],
        aiHosts: ['chatgpt.com', 'claude.ai'],
      },
    ]);
  });

  it('sends no home path, profile name or user name, also for a profile named like an address', () => {
    const h = home();
    const chrome = path.join(h, 'AppData', 'Local', 'Google', 'Chrome', 'User Data');
    chromeExt(chrome, 'Default', KNOWN_EXT, '1.0_0', { name: 'x' });
    chromeExt(chrome, 'Profile 7', id32('d'), '1.0_0', {
      name: 'Helper',
      host_permissions: ['https://gemini.google.com/*'],
    });
    // Not a profile folder Chrome makes: must not be read at all.
    chromeExt(chrome, 'someone@corp.example', id32('e'), '1.0_0', {
      name: 'Leaky',
      host_permissions: ['https://claude.ai/*'],
    });
    const r = collectAiTools(
      h,
      { LOCALAPPDATA: path.join(h, 'AppData', 'Local'), USERNAME: 'dana.levi' },
      'win32',
      opts('')
    );
    const wire = JSON.stringify(r);
    expect(r.tools.map((t) => t.id)).toEqual(['browse-helper', `ext:${id32('d')}`]);
    expect(wire).not.toContain(h);
    expect(wire).not.toContain('Profile');
    expect(wire).not.toContain('corp.example');
    expect(wire).not.toContain('dana');
    expect(wire).not.toContain('Leaky');
  });

  it('reads Firefox extensions.json: a known id, an AI chat site, and nothing else', () => {
    const h = home();
    write(
      path.join(h, '.mozilla', 'firefox', 'abcd1234.default-release', 'extensions.json'),
      JSON.stringify({
        addons: [
          {
            id: 'Helper@browse.example',
            type: 'extension',
            location: 'app-profile',
            version: '4.2',
          },
          {
            id: '{11111111-2222-3333-4444-555555555555}',
            type: 'extension',
            location: 'app-profile',
            version: '1.0.3',
            defaultLocale: { name: 'Prompt Vault' },
            userPermissions: { origins: ['https://chatgpt.com/*'], permissions: ['storage'] },
          },
          {
            id: 'adblock@example',
            type: 'extension',
            location: 'app-profile',
            defaultLocale: { name: 'Ad Stop' },
            userPermissions: { origins: ['<all_urls>'] },
          },
          {
            id: 'builtin@mozilla.org',
            type: 'extension',
            location: 'app-system-defaults',
            userPermissions: { origins: ['https://claude.ai/*'] },
          },
          { id: 'theme@x', type: 'theme', location: 'app-profile' },
        ],
      })
    );
    const { tools } = collectAiTools(h, {}, 'linux', opts(h));
    expect(tools).toEqual([
      {
        id: 'browse-helper',
        kind: 'extension',
        name: 'Browse Helper',
        version: '4.2',
        where: ['firefox'],
      },
      {
        id: 'ext:{11111111-2222-3333-4444-555555555555}',
        kind: 'extension',
        name: 'Prompt Vault',
        version: '1.0.3',
        where: ['firefox'],
        aiHosts: ['chatgpt.com'],
      },
    ]);
  });
});

describe('collectAiTools: bounds', () => {
  it('reads at most 300 manifests, skips a huge one, and caps the list at 60', () => {
    const h = home();
    const chrome = path.join(h, '.config', 'google-chrome');
    const letters = 'abcdefghijklmnop';
    let n = 0;
    for (const profile of ['Default', 'Profile 1', 'Profile 2']) {
      for (let i = 0; i < 150; i++, n++) {
        const id =
          `${letters[n % 16]}${letters[Math.floor(n / 16) % 16]}${letters[Math.floor(n / 256) % 16]}`.padEnd(
            32,
            'a'
          );
        chromeExt(chrome, profile, id, '1.0_0', {
          name: `Reader ${n}`,
          host_permissions: ['https://claude.ai/*'],
        });
      }
    }
    // One manifest far over the size limit: skipped, not parsed.
    chromeExt(chrome, 'Default', id32('p'), '1.0_0', {
      name: 'Huge',
      host_permissions: ['https://claude.ai/*'],
      pad: 'x'.repeat(400 * 1024),
    });
    const stats = { manifests: 0 };
    const r = collectAiTools(h, {}, 'linux', { ...opts(h), stats });
    expect(stats.manifests).toBe(300);
    expect(r.tools).toHaveLength(MAX_TOOLS);
    expect(r.capped).toBe(true);
    expect(JSON.stringify(r)).not.toContain('Huge');
  });

  it('a cut list keeps the catalog rows and drops extensions outside it', () => {
    const h = home();
    const chrome = path.join(h, '.config', 'google-chrome');
    for (let i = 0; i < 70; i++)
      chromeExt(
        chrome,
        'Default',
        `${'abcdefghijklmnop'[i % 16]}${'abcdefghijklmnop'[Math.floor(i / 16)]}`.padEnd(32, 'b'),
        '1.0_0',
        {
          name: `R${i}`,
          host_permissions: ['https://claude.ai/*'],
        }
      );
    exe(path.join(h, '.local', 'bin', 'coder-ai'));
    const r = collectAiTools(h, {}, 'linux', opts(h));
    expect(r.tools[0].id).toBe('coder-cli');
    expect(r.tools).toHaveLength(MAX_TOOLS);
  });

  it('never throws on unreadable or odd input', () => {
    const h = home();
    write(path.join(h, '.config', 'google-chrome'), 'a file where a folder should be');
    write(path.join(h, '.vscode', 'extensions', 'extensions.json'), '[1, null, {"identifier": 5}]');
    write(path.join(h, '.mozilla', 'firefox', 'p', 'extensions.json'), '{"addons": "no"}');
    expect(() => collectAiTools(h, { PATH: 'relative:\0bad' }, 'linux', opts(h))).not.toThrow();
    expect(collectAiTools(h, {}, 'linux', opts(h)).tools).toEqual([]);
  });
});

describe('aiHostOf', () => {
  it('names the site only for a pattern about that site', () => {
    expect(aiHostOf('https://claude.ai/*')).toBe('claude.ai');
    expect(aiHostOf('*://*.chatgpt.com/*')).toBe('chatgpt.com');
    expect(aiHostOf('https://gemini.google.com/app/*')).toBe('gemini.google.com');
    expect(aiHostOf('<all_urls>')).toBeNull();
    expect(aiHostOf('*://*/*')).toBeNull();
    expect(aiHostOf('*://*.google.com/*')).toBeNull();
    expect(aiHostOf('https://notclaude.ai/*')).toBeNull();
    expect(aiHostOf('https://claude.ai.evil.example/*')).toBeNull();
    expect(aiHostOf('storage')).toBeNull();
    expect(aiHostOf(7)).toBeNull();
  });
});

describe('the built-in catalog', () => {
  it('has unique ids, valid marks, and no agent node9 already hooks', () => {
    const ids = AI_TOOLS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    const hooked = new Set(Object.values(AGENT_ID));
    for (const t of AI_TOOLS) {
      expect(t.id).toMatch(/^[a-z0-9][a-z0-9-]{1,39}$/);
      expect(hooked.has(t.id)).toBe(false);
      expect(t.name.length).toBeGreaterThan(0);
      expect(t.name.length).toBeLessThanOrEqual(80);
      for (const id of t.chromeExtensions ?? []) expect(id).toMatch(/^[a-p]{32}$/);
      for (const id of t.editorExtensions ?? []) expect(id).toMatch(/^[a-z0-9-]+\.[a-z0-9._-]+$/);
      for (const b of t.bins ?? []) expect(b).toMatch(/^[a-z0-9][a-z0-9._-]*$/);
      const marks =
        (t.macApps?.length ?? 0) +
        (t.winPackages?.length ?? 0) +
        (t.winDirs?.length ?? 0) +
        (t.desktopFiles?.length ?? 0) +
        (t.bins?.length ?? 0) +
        (t.editorExtensions?.length ?? 0) +
        (t.chromeExtensions?.length ?? 0) +
        (t.firefoxExtensions?.length ?? 0) +
        (t.models ? 1 : 0);
      expect(marks, `${t.id} has no mark`).toBeGreaterThan(0);
    }
    // A mark belongs to one tool: two rows for one install would be noise.
    for (const key of ['chromeExtensions', 'editorExtensions', 'bins', 'macApps'] as const) {
      const all = AI_TOOLS.flatMap((t) => t[key] ?? []).map((v) => v.toLowerCase());
      expect(new Set(all).size, key).toBe(all.length);
    }
    for (const h of AI_CHAT_HOSTS) expect(h).toMatch(/^[a-z0-9-]+(\.[a-z0-9-]+)+$/);
  });
});

describe('the add-ons report', () => {
  it('carries the tools for the snapshot, and marks a cut list', async () => {
    const h = home();
    fs.mkdirSync(path.join(h, '.node9'), { recursive: true });
    exe(path.join(h, '.local', 'bin', 'coder-ai'));
    const { report } = await collectAddonsAndMcpIndex(
      h,
      { PATH: '' },
      { lookupsAllowed: false, aiTools: { root: h, catalog: CATALOG, platform: 'linux' } }
    );
    expect(report.tools).toEqual([
      { id: 'coder-cli', kind: 'agent', name: 'Coder CLI', where: ['path'] },
    ]);
    expect(report.capped).toBeUndefined();
  });
});
