// SSRF floor: addresses no agent tool call has a legitimate reason to reach.
// Design: doc/roadmap/active/ssrf-floor-design.md. Corpus: ssrf-corpus.md.
// Pure: no fs, no config, no DNS (node9 never resolves; see design section 5).
//
// The normalizer implements inet_aton semantics, because that is what curl,
// wget and the C library actually accept: 1 to 4 dot-separated components, each
// in base 0 (0x hex, leading-0 octal, else decimal), where the LAST component
// fills all remaining bytes. That is why `127.1` denotes 127.0.0.1 and
// `2852039166` denotes 169.254.169.254. Every expectation in the corpus is
// justified by that rule or by an RFC, never by what this file returns.

export type SsrfTier =
  'metadata' | 'link-local' | 'multicast' | 'unspecified' | 'cgnat' | 'private';

export interface SsrfMatch {
  tier: SsrfTier;
  /** false for tier 1: no allowlist entry exempts it. */
  overridable: boolean;
  /** 'address' when an IP literal matched, 'hostname' for the metadata name list. */
  kind: 'address' | 'hostname';
  /** The canonical address; absent for a hostname match. Never an empty string:
   *  an empty value is dropped in flight by cloud.ts and the audit shipper. */
  normalized?: string;
}

/** Longest legal DNS name. The caller does NOT reliably bound this: a URL with a
 *  261-character host reaches us intact (measured), so we bound our own input. */
export const SSRF_MAX_HOST = 253;

// ── IPv4, inet_aton ─────────────────────────────────────────────────────────

/** One component in base 0. Returns null for anything that is not a number,
 *  including a bare `0x` prefix and an invalid octal digit (`08`). */
function parseComponent(s: string): number | null {
  if (!s) return null;
  if (/^0[xX][0-9a-fA-F]+$/.test(s)) return parseInt(s.slice(2), 16);
  if (s === '0') return 0;
  if (/^0[0-7]+$/.test(s)) return parseInt(s.slice(1), 8);
  if (/^[1-9][0-9]*$/.test(s)) return Number(s);
  return null;
}

/** inet_aton: 1..4 components, the last filling the remaining bytes. */
function parseIpv4(input: string): string | null {
  let s = input;
  if (s.endsWith('.')) s = s.slice(0, -1); // one trailing root dot is legal
  if (!s) return null;
  const parts = s.split('.');
  // Count guard BEFORE radix parsing: a hex-aware parser that counts after
  // folding would accept `0x1.0x2.0x3.0x4.0x5`.
  if (parts.length > 4) return null;
  const vals: number[] = [];
  for (const p of parts) {
    const v = parseComponent(p);
    if (v === null || !Number.isFinite(v) || v < 0) return null;
    vals.push(v);
  }
  const n = vals.length;
  // Every component but the last must fit one byte.
  for (let i = 0; i < n - 1; i++) if (vals[i] > 255) return null;
  const last = vals[n - 1];
  const remainingBytes = 4 - (n - 1);
  const limit = Math.pow(256, remainingBytes);
  if (last >= limit) return null;
  let value = last;
  for (let i = 0; i < n - 1; i++) value += vals[i] * Math.pow(256, 3 - i);
  if (value > 0xffffffff) return null;
  return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.');
}

// ── IPv6 ────────────────────────────────────────────────────────────────────

/** Expand to eight 16-bit groups, or null. Accepts a trailing dotted IPv4. */
export function expandIpv6(input: string): number[] | null {
  const s = input.toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(s)) return null;
  if ((s.match(/::/g) ?? []).length > 1) return null;
  let head = s;
  let tailV4: number[] | null = null;
  const lastColon = s.lastIndexOf(':');
  const afterLast = s.slice(lastColon + 1);
  if (afterLast.includes('.')) {
    const dotted = parseIpv4(afterLast);
    if (!dotted) return null;
    const o = dotted.split('.').map(Number);
    tailV4 = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    head = s.slice(0, lastColon + 1) + '0';
  }
  const [lhs, rhs] = head.includes('::') ? head.split('::') : [head, null];
  const toGroups = (part: string): number[] | null => {
    if (!part) return [];
    const out: number[] = [];
    for (const g of part.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const left = toGroups(lhs);
  if (left === null) return null;
  let right: number[] = [];
  if (rhs !== null) {
    const r = toGroups(rhs);
    if (r === null) return null;
    right = r;
  }
  if (tailV4) {
    // The placeholder '0' we appended stands in for the two v4 groups.
    if (rhs !== null) right = right.slice(0, -1).concat(tailV4);
    else left.splice(left.length - 1, 1, ...tailV4);
  }
  const groups =
    rhs === null ? left : left.concat(new Array(8 - left.length - right.length).fill(0), right);
  if (rhs === null && groups.length !== 8) return null;
  if (rhs !== null && left.length + right.length > 8) return null;
  if (groups.length !== 8) return null;
  return groups;
}

/** RFC 5952 compressed form: lowercase, longest zero run replaced by '::'. */
function compressIpv6(g: readonly number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  let i = 0;
  while (i < 8) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      bestLen = j - i;
      bestStart = i;
    }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(':');
  return hex.slice(0, bestStart).join(':') + '::' + hex.slice(bestStart + bestLen).join(':');
}

/**
 * Fold any spelling of an IP literal to one canonical address, or null when the
 * input is not an IP literal (a hostname, or malformed). Never throws.
 *
 * IPv4-mapped IPv6 folds to the IPv4 address it denotes (RFC 4291 2.5.5.2), so
 * `[::ffff:a9fe:a9fe]` and `169.254.169.254` compare equal. Brackets and a zone
 * id are stripped here: the caller does NOT strip them (measured).
 */
export function normalizeIpLiteral(host: string): string | null {
  try {
    if (typeof host !== 'string') return null;
    let s = host.trim();
    if (!s || s.length > SSRF_MAX_HOST) return null;
    if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
    const zone = s.indexOf('%');
    if (zone >= 0) s = s.slice(0, zone); // scope selector, not part of the address
    if (!s) return null;
    if (s.includes(':')) {
      const g = expandIpv6(s);
      if (!g) return null;
      // ::ffff:x.y.z.w is the IPv4 it denotes.
      const mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
      if (mapped) {
        return [(g[6] >> 8) & 255, g[6] & 255, (g[7] >> 8) & 255, g[7] & 255].join('.');
      }
      return compressIpv6(g);
    }
    return parseIpv4(s);
  } catch {
    return null;
  }
}

// ── Tiers ───────────────────────────────────────────────────────────────────

/**
 * Tier 1, non-overridable: exact cloud metadata addresses.
 *
 * Every entry is taken from the provider's own documentation (the page is
 * named beside it), never from a list of attack strings: an address here can
 * never be allowlisted, so it has to be one a provider says is its metadata
 * or credential endpoint. Spelled in the canonical form normalizeIpLiteral
 * returns (IPv6 lowercase, RFC 5952).
 *
 * An address inside 169.254.0.0/16 or fe80::/10 is blocked as link-local with
 * or without a line here; naming it only makes the reason say what it is. The
 * ones that NEED a line are those outside every tier: 192.0.0.192, the Alibaba
 * address inside 100.64/10, and the IPv6 endpoints inside fc00::/7, which is
 * deliberately not a tier.
 */
const METADATA_ADDRESSES = new Set([
  // The shared IMDS address: AWS, Google Cloud, Azure, Oracle Cloud,
  // DigitalOcean, OpenStack, IBM Cloud, Hetzner, Vultr, UpCloud, Exoscale,
  // Huawei Cloud, Linode.
  '169.254.169.254',
  // AWS. EC2 IMDS over IPv6; the ECS task metadata and credentials endpoint;
  // the EKS Pod Identity agent, both families.
  // docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
  // docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v2.html
  // docs.aws.amazon.com/eks/latest/userguide/pod-id-agent-setup.html
  'fd00:ec2::254',
  '169.254.170.2',
  '169.254.170.23',
  'fd00:ec2::23',
  // Google Cloud, IPv6-only instances.
  // cloud.google.com/compute/docs/metadata/querying-metadata
  'fd20:ce::254',
  // Azure WireServer.
  // learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16
  '168.63.129.16',
  // Oracle Cloud Infrastructure on an IPv6-only VNIC, and Compute Classic,
  // whose address is in no private or link-local range at all.
  // docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm
  // docs.oracle.com/en/cloud/iaas-classic/compute-iaas-cloud/stcsg/retrieving-instance-metadata.html
  'fd00:c1::a9fe:a9fe',
  '192.0.0.192',
  // Alibaba Cloud IMDS. It sits INSIDE 100.64/10, so before this line it was
  // classified as cgnat and therefore exemptable: one ssrfAllow entry opened a
  // live credential endpoint. It has to be named here, above the range check,
  // and it is the reason relaxing cgnat is safe.
  // alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata
  '100.100.100.200',
  // Tencent Cloud (the addresses metadata.tencentyun.com stands for).
  // cloud.tencent.com/document/product/248/44702
  '169.254.0.23',
  '169.254.10.10',
  // Scaleway, both families.
  // github.com/scaleway/docs-content: pages/instances/how-to/use-cloud-init.mdx
  '169.254.42.42',
  'fd00:42::42',
  // Linode (Akamai) over IPv6.
  // techdocs.akamai.com/cloud-computing/docs/access-the-metadata-service-api
  'fd00:a9fe:a9fe::1',
  // OpenStack over IPv6.
  // docs.openstack.org/nova/latest/user/metadata.html
  'fe80::a9fe:a9fe',
]);

/** The tiers the `ssrfStrict` knob governs. A tier outside this set blocks on
 *  every machine and no setting releases it. */
const STRICT_TIERS = new Set<SsrfTier>(['private', 'unspecified', 'cgnat']);

/** Is this tier reachable by default, waiting on the `ssrfStrict` knob?
 *  Exported so the non-shell path asks the SAME question rather than
 *  approximating it with `overridable`, which is a different property. */
export function isStrictGatedTier(tier: SsrfTier): boolean {
  return STRICT_TIERS.has(tier);
}

/** The sentence a user reads when the floor stops them. One builder, so the
 *  shell path and the non-shell path cannot word the same block differently. */
export function ssrfReason(m: SsrfMatch, asWritten: string): string {
  return (
    `Blocked: ${asWritten} is ${TIER_REASON[m.tier]}` +
    (m.normalized && m.normalized !== asWritten ? ` (${m.normalized})` : '') +
    (m.overridable ? '.' : '. This address cannot be allowlisted.')
  );
}

/**
 * Tier 1, non-overridable: the metadata names node9 cannot resolve to an
 * address. Exact names only, each from the provider's own documentation or
 * the provider's own code: a name here cannot be allowlisted, so a generic one
 * that a project could use for a service of its own (CloudStack's
 * `data-server`) is left out.
 */
const METADATA_HOSTNAMES = new Set([
  // Google Cloud. cloud.google.com/compute/docs/metadata/querying-metadata
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  // Tencent Cloud. tencentcloud.com/document/product/213/4934
  'metadata.tencentyun.com',
  // Exoscale. community.exoscale.com/documentation/compute/cloud-init/
  'metadata.exoscale.com',
  // IBM Cloud VPC. cloud.ibm.com/docs/vpc?topic=vpc-imd-about
  'api.metadata.cloud.ibm.com',
  // Equinix Metal, and the name it had as Packet (the provider's own client:
  // github.com/packethost/packngo, metadata/metadata.go at v0.2.0).
  // docs.equinix.com/metal/server-metadata/metadata
  'metadata.platformequinix.com',
  'metadata.packet.net',
  // AWS: the two names for the EC2 metadata service. Not in the EC2 user
  // guide; AWS's own tooling lists them beside 169.254.169.254 as metadata
  // hosts to refuse (github.com/aws/agentcore-cli, boxProfile.ts).
  'instance-data',
  'instance-data.ec2.internal',
  // Rancher 1.x. rancher.com/docs/rancher/v1.6/en/rancher-services/metadata-service/
  'rancher-metadata',
]);

const v4Octets = (a: string): number[] | null => {
  const p = a.split('.');
  return p.length === 4 ? p.map(Number) : null;
};

/**
 * Classify a destination host. Returns null when it is not a protected address,
 * which means the ordinary egress policy decides. Never throws.
 *
 * Ordering is significant: the exact metadata addresses are checked before the
 * link-local range that contains them, so the reason names metadata.
 */
export function classifySsrf(host: string): SsrfMatch | null {
  try {
    if (typeof host !== 'string' || !host) return null;
    const lower = host.trim().toLowerCase().replace(/\.$/, '');
    const ip = normalizeIpLiteral(host);
    if (ip === null) {
      return METADATA_HOSTNAMES.has(lower)
        ? { tier: 'metadata', overridable: false, kind: 'hostname' }
        : null;
    }
    const hit = (tier: SsrfTier, overridable: boolean): SsrfMatch => ({
      tier,
      overridable,
      kind: 'address',
      normalized: ip,
    });
    if (METADATA_ADDRESSES.has(ip)) return hit('metadata', false);

    const o = v4Octets(ip);
    if (o) {
      // 0.0.0.0 as a DESTINATION means "this host": curl http://0.0.0.0:3000
      // reaches 127.0.0.1:3000. It is loopback by another spelling, so it is
      // gated by the strict tier exactly as loopback is, rather than blocked
      // on every machine while 127.0.0.1 is allowed. The SSRF trick of writing
      // it to dodge a 127.0.0.1 filter still fails for anyone with strict on.
      if (o[0] === 0 && o[1] === 0 && o[2] === 0 && o[3] === 0) return hit('unspecified', true);
      if (o[0] === 169 && o[1] === 254) return hit('link-local', false);
      if (o[0] >= 224 && o[0] <= 239) return hit('multicast', false);
      // CGNAT is where every mesh-VPN peer lives (Tailscale hands out 100.64/10),
      // so blocking the range out of the box broke ordinary work for anyone
      // using one, on every machine, with no reachable knob on a
      // dashboard-governed device. It is gated by the strict tier now. The
      // metadata endpoint inside the range is carved out above and stays
      // non-overridable, which is what makes this safe.
      if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return hit('cgnat', true);
      // Tier 3: off by default (egress.ssrfStrict), because a developer talks to
      // these constantly. 72 of 308 destinations measured on real history.
      if (o[0] === 127) return hit('private', true);
      if (o[0] === 10) return hit('private', true);
      if (o[0] === 192 && o[1] === 168) return hit('private', true);
      if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return hit('private', true);
      return null;
    }

    const g = expandIpv6(ip);
    if (!g) return null;
    if (g.every((x) => x === 0)) return hit('unspecified', true); // :: — see the IPv4 note
    if ((g[0] & 0xffc0) === 0xfe80) return hit('link-local', false); // fe80::/10
    if ((g[0] & 0xff00) === 0xff00) return hit('multicast', false); // ff00::/8
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return hit('private', true); // ::1
    // fc00::/7 is deliberately NOT a tier: it is the IPv6 analogue of RFC1918,
    // which is out for the reason in design section 3. The one exception is the
    // AWS metadata address above, matched exactly.
    return null;
  } catch {
    return null;
  }
}

// ── The gate-facing floor ───────────────────────────────────────────────────

export interface SsrfVerdict extends SsrfMatch {
  /** The token as written in the command. */
  host: string;
  binary: string;
  reason: string;
  /** 'review' for a default-reachable address written in a disguised form
   *  (`0x7f000001`, `127.1`, `[::ffff:127.0.0.1]`) while the strict tier is
   *  off; 'block' everywhere else, as before. */
  decision: 'block' | 'review';
}

/**
 * Is `asWritten` a disguised spelling of `normalized`? Brackets around an IPv6
 * literal and a trailing root dot are spelling, not disguise, and so is the
 * dotted-decimal shorthand a developer types at a prompt (`127.1`, `10.1`;
 * pinned reachable in ssrf-pins E3). What remains is what nobody types by
 * hand: hex or octal components (`0x7f000001`, `0177.0.0.1`), a bare integer
 * (`2130706433`), an IPv4-mapped or uncompressed IPv6 form.
 */
export function isDisguisedSpelling(asWritten: string, normalized: string): boolean {
  let s = asWritten.trim().toLowerCase().replace(/\.$/, '');
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (s === normalized) return false;
  const parts = s.split('.');
  const shorthand =
    parts.length >= 2 && parts.length <= 3 && parts.every((p) => /^(?:0|[1-9][0-9]*)$/.test(p));
  return !shorthand;
}

/** The sentence for a disguised spelling of an address reachable by default. */
export function ssrfDisguisedReason(m: SsrfMatch, asWritten: string): string {
  return (
    `${asWritten} is ${TIER_REASON[m.tier]} written in a disguised form` +
    (m.normalized ? ` (${m.normalized})` : '') +
    '. Plain spellings of it are allowed; this one needs a look.'
  );
}

export interface SsrfFloorOptions {
  /** Exempts OVERRIDABLE tiers only. A tier-1 entry here is ignored (and is
   *  rejected at config load with a reason, never silently). */
  ssrfAllow?: readonly string[];
  /** Opt-in tier 3: loopback and RFC1918. Off by default: a developer talks to
   *  those constantly (72 of 308 destinations on measured real history). */
  ssrfStrict?: boolean;
  /** The egress policy's allowPrivate, when egress is enabled: an operator who
   *  let private destinations through on purpose is not asked about a
   *  disguised spelling of one (ssrf-pins V3). */
  allowPrivate?: boolean;
}

/**
 * Does this exemption list release this address?
 *
 * ONE function, because the shell floor and the declared-URL floor must answer
 * identically. They had two spellings of it — `normalizeIpLiteral(e) ?? e.trim()
 * .toLowerCase()` here and `classifySsrf(a)?.normalized ?? a` in
 * destinations.ts — and for an entry classifySsrf does not match they already
 * disagreed. Nothing depended on the difference, which is exactly when it is
 * cheap to remove.
 *
 * An entry is an exact address or a CIDR range. The range form exists so an
 * operator can exempt the mesh-VPN range they actually use (100.64.0.0/10)
 * instead of listing peers one at a time, which is what the settings panel's
 * "remove this default" control needs.
 *
 * ⚠ This answers "is it in the list", NOT "may it be released". The caller
 * keeps its `m.overridable` guard, and that guard is per ADDRESS, decided by
 * classifySsrf before this is consulted. So a range can never release a
 * protected address inside it: 100.100.100.200 (Alibaba IMDS) sits inside
 * 100.64.0.0/10 and is named in METADATA_ADDRESSES above the range check, so
 * it classifies as metadata / overridable:false and stays blocked with the
 * whole range exempted. Pinned by E2 in exempt-range.spec.ts.
 *
 * Never throws: this runs on the hook path for every tool call, and a bad
 * entry in a hand-edited config must not break every command on the machine.
 */
export function ssrfExemptMatches(
  entries: readonly string[] | undefined,
  normalized: string | undefined
): boolean {
  if (!entries?.length || !normalized) return false;
  const target = bitsOf(normalized);
  for (const raw of entries) {
    const entry = raw.trim().toLowerCase();
    if (!entry) continue;
    const slash = entry.indexOf('/');
    if (slash === -1) {
      // Exact address: compare canonical forms, so `127.1`, `2130706433` and
      // `127.0.0.1` are one entry, as they already were.
      if ((normalizeIpLiteral(entry) ?? entry) === normalized) return true;
      continue;
    }
    if (!target) continue;
    const base = bitsOf(normalizeIpLiteral(entry.slice(0, slash)) ?? '');
    const prefixText = entry.slice(slash + 1);
    // `Number('')` is 0, not NaN, so an entry ending in a bare slash parsed
    // as /0 and released every address in the family. Require actual digits.
    const prefix = /^\d+$/.test(prefixText) ? Number(prefixText) : NaN;
    if (
      !base ||
      !Number.isInteger(prefix) ||
      prefix < 0 ||
      // A v4 range never matches a v6 address, and the reverse: the widths
      // differ, so `0.0.0.0/0` does not release `::1`.
      base.length !== target.length ||
      prefix > base.length
    ) {
      continue;
    }
    if (base.slice(0, prefix) === target.slice(0, prefix)) return true;
  }
  return false;
}

/** A normalized IP literal as a bit string, or null when it is not one. */
function bitsOf(normalized: string): string | null {
  const o = v4Octets(normalized);
  if (o) {
    return o.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
      ? o.map((n) => n.toString(2).padStart(8, '0')).join('')
      : null;
  }
  const g = expandIpv6(normalized);
  return g ? g.map((n) => n.toString(2).padStart(16, '0')).join('') : null;
}

const TIER_REASON: Record<SsrfTier, string> = {
  metadata: 'a cloud instance-metadata endpoint, the classic credential-theft target',
  'link-local': 'a link-local address',
  multicast: 'a multicast address',
  unspecified: 'the unspecified address, which reaches this host',
  cgnat: 'a carrier-grade NAT address',
  private: 'a loopback or private address',
};

/**
 * The floor. Returns the first destination it blocks, else the first it
 * reviews, or null: a review can be approved, so it does not hide a block.
 *
 * Runs unconditionally: not gated on egress.enabled, mode, allow or allowPrivate.
 * The one thing that does switch it off is `node9 pause`, which returns before
 * every gate; that is stated as a limit rather than special-cased here.
 */
export function ssrfFloor(
  tokens: ReadonlyArray<{ token: string; binary: string }>,
  opts: SsrfFloorOptions = {}
): SsrfVerdict | null {
  let review: SsrfVerdict | null = null;
  for (const { token, binary } of tokens) {
    const m = classifySsrf(token);
    if (!m) continue;
    const decision = ssrfFloorDecision(m, token, opts);
    if (decision === null) continue;
    if (decision === 'block')
      return { ...m, host: token, binary, decision, reason: ssrfReason(m, token) };
    review ??= { ...m, host: token, binary, decision, reason: ssrfDisguisedReason(m, token) };
  }
  return review;
}

/**
 * The floor's answer for one protected address, as written: block, review,
 * or null (reachable). ONE function for the shell floor and the declared-URL
 * floor, so `curl http://0x7f000001/` and the same URL through WebFetch get
 * the same verdict.
 *
 * An exemption applies to overridable tiers only. Tier 1 has no allow path,
 * which is also what keeps a RANGE entry safe: the guard is per address, so
 * exempting 100.64.0.0/10 leaves the Alibaba IMDS address inside it blocked.
 * Tiers the strict knob governs are reachable by default and blocked when a
 * user or an org turns the strict tier on. A default-reachable address
 * written in a form nobody types by hand (`0x7f000001`, `2130706433`,
 * `[::ffff:127.0.0.1]`) is the classic filter evasion and is reviewed even
 * with the strict tier off; `127.0.0.1` itself stays reachable for the dev
 * server (fw#372 A9).
 */
export function ssrfFloorDecision(
  m: SsrfMatch,
  asWritten: string,
  opts: SsrfFloorOptions
): 'block' | 'review' | null {
  if (m.overridable && ssrfExemptMatches(opts.ssrfAllow, m.normalized)) return null;
  if (isStrictGatedTier(m.tier) && !opts.ssrfStrict) {
    if (opts.allowPrivate || m.kind !== 'address' || !m.normalized) return null;
    return isDisguisedSpelling(asWritten, m.normalized) ? 'review' : null;
  }
  return 'block';
}
