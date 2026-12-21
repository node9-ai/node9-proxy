// src/auth/made-public.ts
// actions.publish-github (node9Firewall#373): the agent puts files where
// strangers can read them, in a gist or a repository made public. The engine
// reads the call (publish/uploads.ts); this finds the address of a push whose
// remote only the git settings hold, and words the question.
//
// The card names what goes out: file names without folders, never their
// content. A name node9 cannot read is said to be one, not left out.
import fs from 'fs';
import os from 'os';
import path from 'path';
import {
  gistOfUrl,
  mcpPublicUpload,
  shellPublicUploads,
  stripTerminalEscapes,
  type PublicUpload,
  type Verdict,
} from '@node9/policy-engine';
import { resolveRunDir } from '../exposure/own';
import { defaultGhHost, publishPlace, type PublishContext } from '../exposure/publish-target';
import { normalizeProject, showProject } from '../exposure/project-name';
import { splitMcpToolName } from '../exposure/roles';
import { gitRemoteUrls } from '../policy/git-remotes';

export const MADE_PUBLIC_LABEL = '🛡️ Node9 Made Public';
export const MADE_PUBLIC_CHECK = 'actions.publish-github';

export interface MadePublic {
  decision: 'log' | 'review' | 'block';
  ruleName: 'gist-upload' | 'repository-made-public';
  text: string;
}

const MAX_NAMES = 5;
const MAX_NAME_CHARS = 60;

/** A name as the card shows it: one line, no control characters, not endless. */
function shown(name: string): string {
  // eslint-disable-next-line no-control-regex
  const plain = stripTerminalEscapes(name).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');
  return plain.length > MAX_NAME_CHARS ? `${plain.slice(0, MAX_NAME_CHARS)}...` : plain;
}

function listed(names: string[]): string {
  const first = names.slice(0, MAX_NAMES).map(shown).join(', ');
  return names.length > MAX_NAMES ? `${first} and ${names.length - MAX_NAMES} more` : first;
}

/** The files in the folder a push runs in, or none when it cannot be read. */
function filesIn(upload: PublicUpload, ctx: PublishContext): string[] {
  if (upload.dirs === null) return [];
  const dir = resolveRunDir(ctx.cwd, upload.dirs, ctx.home ?? os.homedir());
  if (dir === null) return [];
  try {
    return fs
      .readdirSync(dir)
      .filter((n) => n !== '.git')
      .sort();
  } catch {
    return [];
  }
}

const WHO = 'The agent is about to';

/** Who can open a gist, by what the call says. */
function whoReads(open: boolean | null): string {
  if (open === true)
    return 'Anyone can find it and open it. Copies may remain after you delete it.';
  if (open === false)
    return 'The gist is not listed, but anyone who has the link can open it, with no login.';
  return 'node9 cannot tell whether this gist is listed. Either way, anyone who has the link can open it, with no login.';
}

function gistText(u: PublicUpload, ctx: PublishContext): string {
  const at = u.gist ? ` (gist.github.com/${shown(u.gist)})` : '';
  if (u.via === 'git push') {
    const names = filesIn(u, ctx);
    const folder = names.length > 0 ? ` Files in the folder: ${listed(names)}.` : '';
    return `${WHO} push to a gist on GitHub${at}.${folder} ${whoReads(null)}`;
  }
  const n = u.files.length;
  const what = [
    ...(n > 0 ? [`${n} file${n === 1 ? '' : 's'}`] : []),
    ...(u.unseen ? ['files whose names node9 cannot see'] : []),
    ...(u.piped ? ['text from another command'] : []),
  ].join(' and ');
  const where = u.existing ? 'an existing' : u.public === true ? 'a PUBLIC' : 'a';
  const names = n > 0 ? `: ${listed(u.files)}` : '';
  return `${WHO} upload ${what} to ${where} gist on GitHub${at}${names}. ${whoReads(u.public)}`;
}

/** The repository as a person reads it: the one named, or the folder's. */
function repositoryName(u: PublicUpload, ctx: PublishContext): string | null {
  if (u.repo === null) return null;
  if (u.repo !== undefined) {
    const full = normalizeProject(u.repo);
    return shown(full !== null ? showProject(full) : u.repo);
  }
  const place = publishPlace(
    { kind: 'issue', via: u.via, dirs: u.dirs },
    { ...ctx, remember: false }
  );
  return place.repo === undefined ? null : showProject(place.repo);
}

function repositoryText(u: PublicUpload, ctx: PublishContext): string {
  const name = repositoryName(u, ctx);
  if (u.existing) {
    const which =
      name !== null
        ? `the repository ${name}`
        : u.repo === null
          ? 'a repository whose name node9 cannot see'
          : "this folder's repository";
    return u.public === null
      ? `${WHO} change the settings of ${which}. node9 cannot see whether this makes it public.`
      : `${WHO} make ${which} public. Everyone will see all its files and its whole history.`;
  }
  const what = `repository on GitHub${name === null ? '' : `: ${name}`}`;
  if (u.public === null)
    return `${WHO} create a ${what}. node9 does not see that it is private, and GitHub's default is public.`;
  const code = u.pushes ? ' It also uploads the code of a local folder to it.' : '';
  return `${WHO} create a PUBLIC ${what}.${code} Everyone can see what is in it.`;
}

/** The server a call that names none reaches. */
function serverOf(u: PublicUpload, ctx: PublishContext): string {
  // `gh repo edit` with no name changes the checkout's repository, on the
  // server its remote names.
  if (u.via === 'gh repo edit' && u.repo === undefined) {
    const { repo } = publishPlace(
      { kind: 'issue', via: u.via, dirs: u.dirs },
      { ...ctx, remember: false }
    );
    if (repo) return repo.split('/')[0];
  }
  return defaultGhHost(ctx.env ?? process.env, ctx.home ?? os.homedir());
}

/** The upload with its address read from the git settings, or null when they
 *  say it goes somewhere that is no gist. */
function placed(u: PublicUpload, ctx: PublishContext): PublicUpload | null {
  if (u.anyHost && serverOf(u, ctx) !== 'github.com') return null;
  if (!u.remote) return u;
  if (!ctx.cwd || !path.isAbsolute(ctx.cwd)) return null;
  const gist = gitRemoteUrls(u.remote, ctx.cwd)?.map(gistOfUrl).find(Boolean);
  return gist ? { ...u, gist } : null;
}

/** What the check says about this call, or null: it makes nothing public. */
export function judgeMadePublic(opts: {
  toolName: string;
  args: unknown;
  shellCommand: string | null;
  /** A script this session wrote and the command runs. */
  script?: { path: string; command: string };
  mcpServer?: string;
  value: Verdict;
  ctx: PublishContext;
}): MadePublic | null {
  if (opts.value === 'off') return null;
  const read = (uploads: PublicUpload[]): PublicUpload[] =>
    uploads.map((u) => placed(u, opts.ctx)).filter((u): u is PublicUpload => u !== null);
  const wording = (u: PublicUpload): string =>
    u.what === 'gist' ? gistText(u, opts.ctx) : repositoryText(u, opts.ctx);

  let direct: PublicUpload[];
  if (opts.shellCommand !== null) direct = read(shellPublicUploads(opts.shellCommand));
  else {
    const mcp = splitMcpToolName(opts.toolName);
    // The gateway forwards the tool's own name, with the server beside it.
    const one = mcpPublicUpload(
      mcp?.bare ?? opts.toolName,
      mcp?.server ?? opts.mcpServer ?? '',
      opts.args
    );
    direct = one ? [one] : [];
  }
  const scripted = opts.script ? read(shellPublicUploads(opts.script.command)) : [];
  const all = [...direct, ...scripted];
  if (all.length === 0) return null;
  const texts = new Set([
    ...direct.map(wording),
    ...scripted.map((u) => `In ${opts.script!.path}, a script written this session: ${wording(u)}`),
  ]);
  return {
    decision: opts.value,
    ruleName: all.some((u) => u.what === 'gist') ? 'gist-upload' : 'repository-made-public',
    text: [...texts].join('\n'),
  };
}
