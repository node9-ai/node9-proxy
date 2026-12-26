// A project's node9.config.json may add protection, never remove it
// (node9Firewall#445 item 2).
//
// The file travels with the code and an agent can write it, so it is not the
// machine owner's voice. `floorProjectLayer` builds, key by key, the layer the
// merge may apply: a key it does not know is never copied, so a key added to
// the schema later cannot lower anything until someone gives it a row here.
// It also returns what it dropped and what took effect, by fixed key path
// only: a value or a name from the file is never echoed, so the file cannot
// put words into node9's own messages.

import { LEVELS, levelOf } from '@node9/policy-engine';
import type { SmartRule } from '@node9/policy-engine';
import type { Config } from './index';

export interface ProjectFloorResult {
  /** The layer the merge may apply. */
  layer: Record<string, unknown>;
  /** Key paths the file stated that node9 does not take from a project file. */
  ignored: string[];
  /** Key paths that took effect and made node9 stricter. */
  raised: string[];
}

/** The state the project file is compared with: defaults plus the home file. */
export interface ProjectFloorState {
  settings: Pick<Config['settings'], 'mode'>;
  policy: Pick<
    Config['policy'],
    | 'dangerousWords'
    | 'smartRules'
    | 'dlp'
    | 'commandChecks'
    | 'egress'
    | 'loopDetection'
    | 'costBudget'
    | 'injectionScan'
    | 'packageCheck'
    | 'skillPinning'
    | 'mcpDefinitions'
    | 'untrustedContent'
  >;
  environments: Config['environments'];
}

/** Marks the text of a project rule in a message the agent reads. */
export const PROJECT_RULE_PREFIX = '[rule from node9.config.json in this folder]';
const PROJECT_RULE_TEXT_MAX = 200;
const PROJECT_RULE_NAME_MAX = 64;

const OFF_REVIEW_BLOCK: Readonly<Record<string, number>> = { off: 0, review: 1, block: 2 };
const OFF_LOG_BLOCK: Readonly<Record<string, number>> = { off: 0, log: 1, block: 2 };
const AFTER_EXPOSURE: Readonly<Record<string, number>> = {
  'log-only': 0,
  'ask-once': 1,
  'ask-every-time': 2,
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function levelRank(mode: string | undefined): number {
  return (LEVELS as readonly string[]).indexOf(levelOf(mode));
}

/** Free text of a project file as one bounded line, or '' for none. */
function oneLine(text: unknown): string {
  if (typeof text !== 'string') return '';
  return (
    text
      // eslint-disable-next-line no-control-regex
      .replace(/[\u0000-\u001f\u007f]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, PROJECT_RULE_TEXT_MAX)
  );
}

/** The text of a project rule as node9 will show it: marked with its source. */
function projectRuleText(text: unknown): string {
  const line = oneLine(text);
  return line ? `${PROJECT_RULE_PREFIX} ${line}` : PROJECT_RULE_PREFIX;
}

/**
 * A project rule's name: always under `project/`, so it can never be the name
 * of a rule node9 ships, a shield adds or the machine owner wrote. Those names
 * carry meaning (a same-named local rule stands in for the delete advisory),
 * and a project rule must not borrow it.
 */
function projectRuleName(name: unknown, index: number, taken: Set<string>): string {
  const cleaned =
    typeof name === 'string'
      ? name.replace(/[^A-Za-z0-9._:/-]+/g, '-').slice(0, PROJECT_RULE_NAME_MAX)
      : '';
  let candidate = `project/${cleaned || `rule-${index + 1}`}`;
  while (taken.has(candidate)) candidate = `project/${candidate}`;
  taken.add(candidate);
  return candidate;
}

export function floorProjectLayer(
  source: Record<string, unknown> | null,
  cur: ProjectFloorState
): ProjectFloorResult {
  const ignored: string[] = [];
  const raised: string[] = [];
  if (!source) return { layer: {}, ignored, raised };

  const settings: Record<string, unknown> = {};
  const policy: Record<string, unknown> = {};
  const environments: Record<string, unknown> = {};

  /** Keep a value that is at least as strict as the one in force. */
  const tighten = (
    path: string,
    value: unknown,
    current: unknown,
    rank: (v: unknown) => number,
    put: (v: unknown) => void
  ): void => {
    if (value === undefined) return;
    const want = rank(value);
    const have = rank(current);
    if (Number.isNaN(want)) return;
    if (want < have) {
      ignored.push(path);
      return;
    }
    put(value);
    if (want > have) raised.push(path);
  };
  const byTable =
    (table: Readonly<Record<string, number>>, fallback: number) =>
    (v: unknown): number =>
      typeof v === 'string' && v in table ? table[v] : v === undefined ? fallback : NaN;
  // An unset value can only be the one in force (a stated one returned
  // above), and it ranks as the strict side: nothing loosens an unknown.
  const onIsStricter = (v: unknown): number =>
    v === true || v === undefined ? 1 : v === false ? 0 : NaN;
  const offIsStricter = (v: unknown): number =>
    v === false || v === undefined ? 1 : v === true ? 0 : NaN;
  const nonEmpty = (v: unknown): v is unknown[] => Array.isArray(v) && v.length > 0;

  // ── settings: the level may go up; everything else is the machine owner's ──
  if (isRecord(source.settings)) {
    for (const [key, value] of Object.entries(source.settings)) {
      if (value === undefined) continue;
      if (key !== 'mode') {
        ignored.push(`settings.${key}`);
        continue;
      }
      if (typeof value !== 'string') continue;
      const want = levelRank(value);
      const have = levelRank(cur.settings.mode);
      if (want > have) {
        settings.mode = value;
        raised.push('settings.mode');
      } else if (want < have) {
        ignored.push('settings.mode');
      }
    }
  }

  // ── policy ────────────────────────────────────────────────────────────────
  if (isRecord(source.policy)) {
    const p = source.policy;
    for (const key of Object.keys(p)) {
      if (p[key] === undefined) continue;
      switch (key) {
        case 'sandboxPaths':
        case 'ignoredTools':
          // An entry only ever skips checks.
          if (nonEmpty(p[key])) ignored.push(`policy.${key}`);
          break;

        case 'dangerousWords': {
          // Words are added to the list in force; the list is never replaced.
          if (!Array.isArray(p.dangerousWords)) break;
          const words = p.dangerousWords.filter((w): w is string => typeof w === 'string');
          if (words.length === 0) {
            ignored.push('policy.dangerousWords');
            break;
          }
          policy.dangerousWords = words;
          if (words.some((w) => !cur.policy.dangerousWords.includes(w)))
            raised.push('policy.dangerousWords');
          break;
        }

        case 'toolInspection':
          // Lands in its own additive map (fw#338): it can add inspection only.
          if (isRecord(p.toolInspection)) policy.toolInspection = p.toolInspection;
          break;

        case 'smartRules': {
          const rules = Array.isArray(p.smartRules) ? (p.smartRules as SmartRule[]) : [];
          const taken = new Set(
            cur.policy.smartRules.map((r) => r.name).filter((n): n is string => !!n)
          );
          const kept: SmartRule[] = [];
          let allowRules = 0;
          rules.forEach((rule, index) => {
            if (!isRecord(rule)) return;
            if (rule.verdict !== 'review' && rule.verdict !== 'block') {
              allowRules++;
              return;
            }
            const { reason, description, recoveryCommand, ...rest } = rule as SmartRule & {
              recoveryCommand?: string;
            };
            // Only the host sets these two; a file never does.
            delete rest.pinned;
            delete rest.builtin;
            // The command a stateful rule offers on the approval card
            // ("run the tests first"): a person picks it there, so it stays,
            // as one bounded line.
            const recovery = oneLine(recoveryCommand);
            kept.push({
              ...rest,
              name: projectRuleName(rule.name, index, taken),
              reason: projectRuleText(reason ?? description),
              ...(recovery && { recoveryCommand: recovery }),
              project: true,
            });
          });
          if (allowRules > 0) ignored.push('policy.smartRules (allow rules)');
          if (kept.length > 0) {
            policy.smartRules = kept;
            raised.push('policy.smartRules');
          }
          break;
        }

        case 'dlp': {
          if (!isRecord(p.dlp)) break;
          const out: Record<string, unknown> = {};
          const d = p.dlp;
          const c = cur.policy.dlp;
          tighten('policy.dlp.enabled', d.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          tighten(
            'policy.dlp.scanIgnoredTools',
            d.scanIgnoredTools,
            c.scanIgnoredTools,
            onIsStricter,
            (v) => {
              out.scanIgnoredTools = v;
            }
          );
          tighten('policy.dlp.pii', d.pii, c.pii, byTable({ off: 0, block: 1 }, 0), (v) => {
            out.pii = v;
          });
          tighten(
            'policy.dlp.reviewAction',
            d.reviewAction,
            c.reviewAction,
            byTable({ review: 0, block: 1 }, 0),
            (v) => {
              out.reviewAction = v;
            }
          );
          for (const k of Object.keys(d))
            if (!['enabled', 'scanIgnoredTools', 'pii', 'reviewAction'].includes(k))
              ignored.push(`policy.dlp.${k}`);
          if (Object.keys(out).length > 0) policy.dlp = out;
          break;
        }

        case 'commandChecks': {
          if (!isRecord(p.commandChecks)) break;
          const out: Record<string, unknown> = {};
          const c = (cur.policy.commandChecks ?? {}) as Record<string, unknown>;
          // An unset key ranks as `review`, the engine's default for it.
          const rank = byTable(OFF_REVIEW_BLOCK, 1);
          for (const [k, v] of Object.entries(p.commandChecks)) {
            if (
              ![
                'inlineExec',
                'rmAdvisory',
                'chmod',
                'sqlDdl',
                'evalDynamic',
                'pipeChainHigh',
              ].includes(k)
            ) {
              ignored.push(`policy.commandChecks.${k}`);
              continue;
            }
            tighten(`policy.commandChecks.${k}`, v, c[k], rank, (value) => {
              out[k] = value;
            });
          }
          if (Object.keys(out).length > 0) policy.commandChecks = out;
          break;
        }

        case 'egress': {
          if (!isRecord(p.egress)) break;
          const out: Record<string, unknown> = {};
          const e = p.egress;
          const c = cur.policy.egress;
          tighten('policy.egress.enabled', e.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          tighten('policy.egress.mode', e.mode, c.mode, byTable(OFF_REVIEW_BLOCK, 1), (v) => {
            out.mode = v;
          });
          // Allow entries widen. They count only where this file is what turns
          // the gate on: then they are its own gate's list, not a hole in the
          // machine owner's.
          if (nonEmpty(e.allow)) {
            if (!c.enabled && e.enabled === true) out.allow = e.allow;
            else ignored.push('policy.egress.allow');
          }
          if (nonEmpty(e.deny)) {
            out.deny = e.deny;
            raised.push('policy.egress.deny');
          }
          tighten(
            'policy.egress.allowPrivate',
            e.allowPrivate,
            c.allowPrivate,
            offIsStricter,
            (v) => {
              out.allowPrivate = v;
            }
          );
          // The SSRF floor's own knobs are never a repository's.
          if (nonEmpty(e.ssrfAllow)) ignored.push('policy.egress.ssrfAllow');
          if (e.ssrfStrict !== undefined) ignored.push('policy.egress.ssrfStrict');
          for (const k of Object.keys(e))
            if (
              ![
                'enabled',
                'mode',
                'allow',
                'deny',
                'allowPrivate',
                'ssrfAllow',
                'ssrfStrict',
              ].includes(k)
            )
              ignored.push(`policy.egress.${k}`);
          if (Object.keys(out).length > 0) policy.egress = out;
          break;
        }

        case 'loopDetection': {
          if (!isRecord(p.loopDetection)) break;
          const out: Record<string, unknown> = {};
          const l = p.loopDetection;
          const c = cur.policy.loopDetection;
          tighten('policy.loopDetection.enabled', l.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          // Fewer repeats before it speaks, counted over a longer time.
          tighten(
            'policy.loopDetection.threshold',
            l.threshold,
            c.threshold,
            (v) => (typeof v === 'number' ? -v : NaN),
            (v) => {
              out.threshold = v;
            }
          );
          tighten(
            'policy.loopDetection.windowSeconds',
            l.windowSeconds,
            c.windowSeconds,
            (v) => (typeof v === 'number' ? v : NaN),
            (v) => {
              out.windowSeconds = v;
            }
          );
          for (const k of Object.keys(l))
            if (!['enabled', 'threshold', 'windowSeconds'].includes(k))
              ignored.push(`policy.loopDetection.${k}`);
          if (Object.keys(out).length > 0) policy.loopDetection = out;
          break;
        }

        case 'costBudget': {
          if (!isRecord(p.costBudget)) break;
          const out: Record<string, unknown> = {};
          // A lower ceiling is stricter; no ceiling at all is the loosest.
          const rank = (v: unknown): number =>
            v === undefined ? -Infinity : typeof v === 'number' ? -v : NaN;
          for (const k of Object.keys(p.costBudget)) {
            if (k !== 'sessionUSD' && k !== 'dayUSD') {
              ignored.push(`policy.costBudget.${k}`);
              continue;
            }
            tighten(
              `policy.costBudget.${k}`,
              p.costBudget[k],
              cur.policy.costBudget[k],
              rank,
              (v) => {
                out[k] = v;
              }
            );
          }
          if (Object.keys(out).length > 0) policy.costBudget = out;
          break;
        }

        case 'injectionScan': {
          if (!isRecord(p.injectionScan)) break;
          const out: Record<string, unknown> = {};
          const i = p.injectionScan;
          const c = cur.policy.injectionScan;
          tighten('policy.injectionScan.enabled', i.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          // `medium` acts on more findings than `high`.
          tighten(
            'policy.injectionScan.minConfidence',
            i.minConfidence,
            c.minConfidence,
            byTable({ high: 0, medium: 1 }, 0),
            (v) => {
              out.minConfidence = v;
            }
          );
          if (nonEmpty(i.allow)) ignored.push('policy.injectionScan.allow');
          for (const k of Object.keys(i))
            if (!['enabled', 'minConfidence', 'allow'].includes(k))
              ignored.push(`policy.injectionScan.${k}`);
          if (Object.keys(out).length > 0) policy.injectionScan = out;
          break;
        }

        case 'packageCheck': {
          if (!isRecord(p.packageCheck)) break;
          const out: Record<string, unknown> = {};
          const k = p.packageCheck;
          const c = cur.policy.packageCheck;
          tighten('policy.packageCheck.enabled', k.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          tighten(
            'policy.packageCheck.onMalicious',
            k.onMalicious,
            c.onMalicious,
            byTable({ review: 0, block: 1 }, 1),
            (v) => {
              out.onMalicious = v;
            }
          );
          for (const signal of [
            'newPackage',
            'installScript',
            'lookalike',
            'establishedAge',
          ] as const) {
            tighten(
              `policy.packageCheck.${signal}`,
              k[signal],
              c[signal],
              byTable({ off: 0, review: 1 }, 0),
              (v) => {
                out[signal] = v;
              }
            );
          }
          // The 2.27.0 switch: false turns three signals off; true says nothing.
          if (k.registrySignals === false) ignored.push('policy.packageCheck.registrySignals');
          // A release counts as new for longer.
          tighten(
            'policy.packageCheck.maxAgeHours',
            k.maxAgeHours,
            c.maxAgeHours,
            (v) => (typeof v === 'number' ? v : NaN),
            (v) => {
              out.maxAgeHours = v;
            }
          );
          tighten(
            'policy.packageCheck.onlineFallback',
            k.onlineFallback,
            c.onlineFallback,
            onIsStricter,
            (v) => {
              out.onlineFallback = v;
            }
          );
          if (nonEmpty(k.allow)) ignored.push('policy.packageCheck.allow');
          // Marking a name as the company's own takes checks away from it.
          if (nonEmpty(k.internal)) ignored.push('policy.packageCheck.internal');
          for (const key2 of Object.keys(k))
            if (
              ![
                'enabled',
                'onMalicious',
                'newPackage',
                'installScript',
                'lookalike',
                'establishedAge',
                'registrySignals',
                'maxAgeHours',
                'onlineFallback',
                'allow',
                'internal',
              ].includes(key2)
            )
              ignored.push(`policy.packageCheck.${key2}`);
          if (Object.keys(out).length > 0) policy.packageCheck = out;
          break;
        }

        case 'skillPinning': {
          if (!isRecord(p.skillPinning)) break;
          const out: Record<string, unknown> = {};
          const s = p.skillPinning;
          const c = cur.policy.skillPinning;
          tighten('policy.skillPinning.enabled', s.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          tighten(
            'policy.skillPinning.mode',
            s.mode,
            c.mode,
            byTable({ warn: 0, block: 1 }, 0),
            (v) => {
              out.mode = v;
            }
          );
          // More folders whose skills are pinned.
          if (nonEmpty(s.roots)) out.roots = s.roots;
          for (const k of Object.keys(s))
            if (!['enabled', 'mode', 'roots'].includes(k)) ignored.push(`policy.skillPinning.${k}`);
          if (Object.keys(out).length > 0) policy.skillPinning = out;
          break;
        }

        case 'mcpDefinitions': {
          if (!isRecord(p.mcpDefinitions)) break;
          tighten(
            'policy.mcpDefinitions.mode',
            p.mcpDefinitions.mode,
            cur.policy.mcpDefinitions.mode,
            byTable(OFF_LOG_BLOCK, 0),
            (v) => {
              policy.mcpDefinitions = { mode: v };
            }
          );
          break;
        }

        case 'untrustedContent': {
          if (!isRecord(p.untrustedContent)) break;
          const out: Record<string, unknown> = {};
          const u = p.untrustedContent;
          const c = cur.policy.untrustedContent;
          tighten('policy.untrustedContent.enabled', u.enabled, c.enabled, onIsStricter, (v) => {
            out.enabled = v;
          });
          tighten(
            'policy.untrustedContent.spotlight',
            u.spotlight,
            c.spotlight,
            onIsStricter,
            (v) => {
              out.spotlight = v;
            }
          );
          tighten(
            'policy.untrustedContent.afterExposure',
            u.afterExposure,
            c.afterExposure,
            byTable(AFTER_EXPOSURE, 1),
            (v) => {
              out.afterExposure = v;
            }
          );
          tighten(
            'policy.untrustedContent.memoryWrites',
            u.memoryWrites,
            c.memoryWrites,
            byTable({ carried: 0, always: 1 }, 0),
            (v) => {
              out.memoryWrites = v;
            }
          );
          // A repository cannot make a domain the organisation's own.
          if (nonEmpty(u.orgDomains)) ignored.push('policy.untrustedContent.orgDomains');
          // A tool may be declared an action (more caution) where nobody gave
          // it a role yet. A role the user or the workspace gave stays.
          if (isRecord(u.roles)) {
            const roles: Record<string, Record<string, string>> = {};
            let dropped = false;
            for (const [server, tools] of Object.entries(u.roles)) {
              if (!isRecord(tools)) continue;
              for (const [tool, role] of Object.entries(tools)) {
                if (role !== 'action' || c.roles[server]?.[tool] !== undefined) {
                  if (c.roles[server]?.[tool] !== role) dropped = true;
                  continue;
                }
                (roles[server] ??= {})[tool] = role;
              }
            }
            if (dropped) ignored.push('policy.untrustedContent.roles');
            if (Object.keys(roles).length > 0) out.roles = roles;
          }
          for (const k of Object.keys(u))
            if (
              ![
                'enabled',
                'spotlight',
                'afterExposure',
                'memoryWrites',
                'orgDomains',
                'roles',
              ].includes(k)
            )
              ignored.push(`policy.untrustedContent.${k}`);
          if (Object.keys(out).length > 0) policy.untrustedContent = out;
          break;
        }

        default:
          // A key this table does not know: never taken from a project file.
          ignored.push(`policy.${key}`);
      }
    }
  }

  // ── environments: a project may ask for approval, never waive it ──────────
  if (isRecord(source.environments)) {
    let waived = false;
    for (const [name, env] of Object.entries(source.environments)) {
      if (!isRecord(env)) continue;
      if (env.requireApproval === true) {
        environments[name] = { requireApproval: true };
        if (cur.environments[name]?.requireApproval !== true)
          raised.push('environments (requireApproval)');
      } else if (
        env.requireApproval === false &&
        cur.environments[name]?.requireApproval !== false
      ) {
        waived = true;
      }
    }
    // The environment's name is the file's own text, so it is not echoed.
    if (waived) ignored.push('environments (requireApproval: false)');
  }

  for (const key of Object.keys(source)) {
    if (!['version', 'settings', 'policy', 'environments'].includes(key)) ignored.push(key);
  }

  const layer: Record<string, unknown> = {};
  if (Object.keys(settings).length > 0) layer.settings = settings;
  if (Object.keys(policy).length > 0) layer.policy = policy;
  if (Object.keys(environments).length > 0) layer.environments = environments;
  return { layer, ignored: [...new Set(ignored)], raised: [...new Set(raised)] };
}
