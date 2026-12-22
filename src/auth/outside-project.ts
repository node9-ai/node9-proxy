// src/auth/outside-project.ts
// actions.outside-project (node9Firewall#593): the agent opens a pull request
// or an issue in a project that is not the user's. The engine reads the call
// (publish/creates.ts), exposure/publish-target.ts says where it goes and
// whose place that is; this decides what to do and words the question.
//
// One text serves the person who answers and the agent that is refused, so
// it says how to open the same thing in the user's own copy.
import {
  levelOf,
  mcpPublishCreate,
  shellPublishCreates,
  type PublishCreate,
  type Verdict,
} from '@node9/policy-engine';
import { publishPlace, type PublishContext, type PublishPlace } from '../exposure/publish-target';
import { showProject } from '../exposure/project-name';
import { splitMcpToolName } from '../exposure/roles';
import { addonApprovedForSession } from '../addons/session-approvals';
import { isTrustedProject } from './trusted-projects';

export const OUTSIDE_PROJECT_LABEL = '🛡️ Node9 Outside Project';
export const OUTSIDE_PROJECT_CHECK = 'actions.outside-project';

export interface OutsideProject {
  decision: 'log' | 'review' | 'block';
  /** `outside-project`, or `outside-project-unknown` when node9 cannot tell. */
  ruleName: string;
  text: string;
  /** What a person's yes covers for the rest of the session. */
  keys: string[];
  /** The project, as a person reads it; absent when unknown. */
  project?: string;
  /** The pair a "trust this project" answer would store. */
  trust?: [from: string, to: string];
}

/** The pull requests and issues a call opens. */
function createsOf(
  toolName: string,
  args: unknown,
  shellCommand: string | null,
  mcpServer: string | undefined
): PublishCreate[] {
  if (shellCommand !== null) return shellPublishCreates(shellCommand);
  const mcp = splitMcpToolName(toolName);
  // The gateway forwards the tool's own name, with the server beside it.
  const one = mcpPublishCreate(mcp?.bare ?? toolName, mcp?.server ?? mcpServer ?? '', args);
  return one ? [one] : [];
}

const article = (kind: PublishCreate['kind']): string => (kind === 'issue' ? 'an' : 'a');

function question(create: PublishCreate, place: PublishPlace, offerTrust: boolean): string {
  const what = `${article(create.kind)} ${create.kind}`;
  const flag = /^gh (?:pr|issue) /.test(create.via);
  if (place.state === 'unknown')
    return (
      `The agent is about to open ${what}, and node9 cannot tell in which project.` +
      (flag ? ' With --repo OWNER/NAME on the command, node9 can check it.' : '')
    );
  const repo = showProject(place.repo as string);
  const parts = [
    `The agent is about to open ${what} in ${repo}. This project does not look like yours.`,
  ];
  if (place.pickedByGh) parts.push('The command named no repository, and gh picks this one here.');
  if (place.copy) {
    const copy = showProject(place.copy);
    parts.push(
      flag
        ? `Your copy is ${copy}; to open it there, the command needs --repo ${copy}.`
        : `Your copy is ${copy}.`
    );
  }
  parts.push(
    `If the project is public, the text stays readable after the ${create.kind} is closed.`
  );
  if (offerTrust)
    parts.push(
      `To stop asking about this project, the user runs: ` +
        `node9 trust project add ${repo} --from ${showProject(place.from)}`
    );
  return parts.join(' ');
}

/**
 * What the check says about this call, or null: it opens nothing, or opens it
 * in the user's own project, a trusted one, or one a person approved in this
 * session.
 */
export function judgeOutsideProject(opts: {
  toolName: string;
  args: unknown;
  shellCommand: string | null;
  mcpServer?: string;
  sessionId?: string;
  value: Verdict;
  /** The user set the check's value: it holds whatever node9 knows. */
  chosen?: boolean;
  mode: string | undefined;
  /** The machine's lists are the workspace's: the local one counts for nothing. */
  workspacePolicy: boolean;
  ctx: PublishContext;
}): OutsideProject | null {
  if (opts.value === 'off') return null;
  const creates = createsOf(opts.toolName, opts.args, opts.shellCommand, opts.mcpServer);
  if (creates.length === 0) return null;
  // node9 cannot tell where it goes, or who the user is: a record at Standard
  // and below, a question at Strict, never a block.
  const strict = ['strict', 'block-all'].includes(levelOf(opts.mode));
  const texts: string[] = [];
  const keys: string[] = [];
  let trust: [string, string] | undefined;
  let project: string | undefined;
  for (const create of creates) {
    const place = publishPlace(create, opts.ctx);
    if (place.state === 'mine') continue;
    // Nothing shows who the user is: the GitHub MCP server keeps its own
    // token. gh needs a login or a token to run at all, so gh is asked.
    const unproven = place.unproven && !create.via.startsWith('gh ');
    if (place.state !== 'unknown' && !(unproven && !strict && !opts.chosen)) {
      const to = place.repo as string;
      if (!opts.workspacePolicy && isTrustedProject(place.from, to, opts.ctx.home)) continue;
      const key = `outside-project:${place.from}>${to}`;
      if (keys.includes(key)) continue;
      if (addonApprovedForSession(opts.sessionId, key, opts.ctx.home)) continue;
      keys.push(key);
      trust ??= [place.from, to];
      project ??= showProject(to);
    }
    const text = question(create, place, !opts.workspacePolicy);
    if (!texts.includes(text)) texts.push(text);
  }
  if (texts.length === 0) return null;
  const outside = project !== undefined;
  const decision = outside
    ? opts.value
    : opts.value === 'log' || !strict
      ? ('log' as const)
      : ('review' as const);
  return {
    decision,
    ruleName: outside ? 'outside-project' : 'outside-project-unknown',
    text: texts.join('\n'),
    keys,
    ...(project && { project }),
    // One button, one project: with several the person answers each time.
    ...(trust && keys.length === 1 && !opts.workspacePolicy && { trust }),
  };
}
