// The live install node9 reads about itself (node9Firewall#568): the package
// root from the running module, the managed Node versions from real paths,
// and whether a folder holds node9. Real directories, no mocked fs.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { liveNode9Install, managedNodeOf, node9FolderAt, node9PackageRoot } from '../node9-install';

let tmp: string;
const write = (file: string, text: string) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'n9-install-')));
});
afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('managedNodeOf', () => {
  it.each([
    ['/home/me/.nvm/versions/node/v25.9.0/bin/node', 'nvm', 'v25.9.0'],
    ['/home/me/.nvm/versions/node/v25.9.0/bin/node9', 'nvm', 'v25.9.0'],
    [
      '/Users/me/.nvm/versions/node/v22.1.0/lib/node_modules/@node9/proxy/dist/cli.js',
      'nvm',
      'v22.1.0',
    ],
    ['C:\\Users\\me\\AppData\\Roaming\\nvm\\v20.11.1\\node.exe', 'nvm', 'v20.11.1'],
    ['/home/me/.local/share/fnm/node-versions/v25.9.0/installation/bin/node', 'fnm', 'v25.9.0'],
  ])('%s', (p, manager, version) => {
    expect(managedNodeOf(p)).toEqual({ manager, version });
  });

  it.each(['/usr/bin/node', '/opt/homebrew/bin/node', '/home/me/.volta/bin/node', ''])(
    'not a managed Node: %s',
    (p) => {
      expect(managedNodeOf(p)).toBeNull();
    }
  );
});

describe('node9PackageRoot and node9FolderAt', () => {
  it('finds the package above the running module, and nothing above an unrelated one', () => {
    const root = path.join(tmp, 'prefix/lib/node_modules/@node9/proxy');
    write(path.join(root, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(root, 'dist/cli.js'), '');
    expect(node9PackageRoot(path.join(root, 'dist'))).toBe(root);
    write(path.join(tmp, 'other/package.json'), JSON.stringify({ name: 'other' }));
    expect(node9PackageRoot(path.join(tmp, 'other'))).toBeNull();
  });

  it('tells the live install from another copy, through a symlink too', () => {
    const live = path.join(tmp, 'live');
    const fork = path.join(tmp, 'fork');
    const wrapper = path.join(tmp, 'wrapper');
    write(path.join(live, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(fork, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(wrapper, 'package.json'), JSON.stringify({ name: 'node9-ai' }));
    write(path.join(tmp, 'app/package.json'), JSON.stringify({ name: 'my-app' }));
    fs.symlinkSync(live, path.join(tmp, 'link'));
    expect(node9FolderAt(live, live)).toBe('live');
    expect(node9FolderAt(path.join(tmp, 'link'), live)).toBe('live');
    expect(node9FolderAt(fork, live)).toBe('other');
    expect(node9FolderAt(wrapper, live)).toBe('other');
    expect(node9FolderAt(path.join(tmp, 'app'), live)).toBeNull();
    expect(node9FolderAt(path.join(tmp, 'missing'), live)).toBeNull();
    expect(node9FolderAt('relative/fork', live)).toBeNull();
    // With no known live install every copy of node9 is another copy.
    expect(node9FolderAt(live, null)).toBe('other');
  });
});

describe('liveNode9Install', () => {
  it('reads the root from the module and every managed Node from the paths', () => {
    const root = path.join(tmp, '.nvm/versions/node/v25.9.0/lib/node_modules/@node9/proxy');
    write(path.join(root, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(root, 'dist/cli.js'), '');
    const bin = path.join(tmp, '.nvm/versions/node/v25.9.0/bin/node9');
    fs.mkdirSync(path.dirname(bin), { recursive: true });
    fs.symlinkSync(path.join(root, 'dist/cli.js'), bin);
    const live = liveNode9Install(
      path.join(root, 'dist'),
      bin,
      '/home/me/.nvm/versions/node/v22.24.0/bin/node'
    );
    expect(live.packageRoot).toBe(root);
    expect(live.nodes).toEqual([
      { manager: 'nvm', version: 'v22.24.0' },
      { manager: 'nvm', version: 'v25.9.0' },
    ]);
  });

  it('a linked checkout under a system Node has no managed Node', () => {
    const checkout = path.join(tmp, 'checkout');
    write(path.join(checkout, 'package.json'), JSON.stringify({ name: '@node9/proxy' }));
    write(path.join(checkout, 'dist/cli.js'), '');
    const live = liveNode9Install(
      path.join(checkout, 'dist'),
      path.join(checkout, 'dist/cli.js'),
      '/usr/bin/node'
    );
    expect(live.packageRoot).toBe(checkout);
    expect(live.nodes).toEqual([]);
  });

  it('this process: the proxy checkout the tests run from', () => {
    const live = liveNode9Install();
    expect(live.version).toMatch(/^\d+\.\d+\.\d+/);
    expect(live.packageRoot).toBe(fs.realpathSync(path.resolve(__dirname, '..', '..')));
  });
});
