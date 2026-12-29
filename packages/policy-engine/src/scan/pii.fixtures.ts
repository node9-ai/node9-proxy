// Card-number fixtures for the PII detector, stored as SPLIT PARTS.
//
// Convention (see src/__tests__/scan-golden-corpus.unit.test.ts): no contiguous
// card-shaped literal may exist in the committed source. Every digit group is
// its own string and rows are assembled with `asm()` at test time via
// Array.prototype.join, which esbuild does not constant-fold (string `+` it
// does). This keeps the checkout clean for DLP scanners, `node9 scan`, and
// reviewers, and keeps the literals out of tool-call arguments on machines
// where node9's own realtime PII gate is active.
//
// Ground truth is NOT derived from validateLuhn (that would be the code
// grading itself). Rows marked luhnValid:true are industry-published sandbox
// test numbers (Stripe / Adyen / Amex developer docs). Rows marked false are
// single-digit mutations of those, which is guaranteed to break the check
// digit. Nothing here was computed by the implementation under test.
//
// Assertion hygiene: rows carry an opaque `id`; specs assert on booleans or
// on PiiPattern[] results only, and never interpolate the assembled value into
// a test title or failure message (vitest prints those to CI logs).

export type CardRow = {
  id: string;
  parts: string[];
  luhnValid: boolean;
  /** what this row is a witness for */
  proves: string;
};

/** Assemble split parts. Default separator is empty (unspaced). */
export const asm = (parts: string[], sep = ''): string => parts.join(sep);

// ── 16-digit, Luhn-valid (must BLOCK before and after) ──────────────────────
export const VALID_16: CardRow[] = [
  { id: 'visa-1', parts: ['4111', '1111', '1111', '1111'], luhnValid: true, proves: 'baseline' },
  { id: 'visa-2', parts: ['4242', '4242', '4242', '4242'], luhnValid: true, proves: 'second visa' },
  {
    id: 'mc-1',
    parts: ['5555', '5555', '5555', '4444'],
    luhnValid: true,
    proves: 'sole witness for the -9 correction (M6)',
  },
  {
    id: 'mc-2',
    parts: ['5105', '1051', '0510', '5100'],
    luhnValid: true,
    proves: '51-range branch',
  },
  { id: 'disc-1', parts: ['6011', '1111', '1111', '1117'], luhnValid: true, proves: '6 branch' },
  {
    id: 'disc-2',
    parts: ['6011', '0009', '9013', '9424'],
    luhnValid: true,
    proves: 'second discover',
  },
];

// ── 15-digit Amex, Luhn-valid (ALLOW before → BLOCK after: the fixed FN) ────
export const VALID_15: CardRow[] = [
  {
    id: 'amex-1',
    parts: ['3782', '822463', '10005'],
    luhnValid: true,
    proves: 'sole witness for odd-length parity (M7)',
  },
  { id: 'amex-2', parts: ['3714', '496353', '98431'], luhnValid: true, proves: '34 and 37 both' },
];

// ── same shape, one digit changed, Luhn-invalid (BLOCK before → ALLOW after) ─
export const INVALID_16: CardRow[] = [
  {
    id: 'visa-1-bad',
    parts: ['4111', '1111', '1111', '1112'],
    luhnValid: false,
    proves: 'Luhn consulted',
  },
  { id: 'visa-2-bad', parts: ['4242', '4242', '4242', '4241'], luhnValid: false, proves: 'second' },
  {
    id: 'mc-1-bad',
    parts: ['5555', '5555', '5555', '4445'],
    luhnValid: false,
    proves: 'MC branch gated',
  },
  {
    id: 'disc-1-bad',
    parts: ['6011', '1111', '1111', '1118'],
    luhnValid: false,
    proves: '6 branch gated',
  },
  {
    id: 'visa-1-interior',
    parts: ['4111', '1111', '3111', '1111'],
    luhnValid: false,
    proves: 'not a last-digit-only check',
  },
];
export const INVALID_15: CardRow[] = [
  {
    id: 'amex-1-bad',
    parts: ['3782', '822463', '10006'],
    luhnValid: false,
    proves: 'only proof Luhn runs on the 15-digit branch (M11)',
  },
];

// ── non-card 16-digit strings that match today (the FP class) ───────────────
export const NON_CARD_16: CardRow[] = [
  {
    id: 'gift-card',
    parts: ['6034', '5678', '9012', '3456'],
    luhnValid: false,
    proves: 'widest FP surface (6 prefix)',
  },
  { id: 'order-id', parts: ['4400', '1234', '5678', '9012'], luhnValid: false, proves: 'order id' },
  {
    id: 'txn-ref',
    parts: ['5199', '2300', '0000', '0001'],
    luhnValid: false,
    proves: 'transaction ref',
  },
  {
    id: 'acct-fixture',
    parts: ['6543', '2109', '8765', '4321'],
    luhnValid: false,
    proves: 'test account number',
  },
  {
    id: 'amex-padded-16',
    parts: ['3782', '8224', '6310', '0050'],
    luhnValid: false,
    proves: 'the 3[47] branch at 16 digits only ever caught FPs',
  },
];
// ── other networks and lengths (fw#372 B1) ──────────────────────────────────
// Published sandbox numbers (Stripe test cards) where one exists; the Mir and
// 19-digit Visa rows are synthetic, their check digit computed by hand in
// Python at authoring time, not by the implementation under test.
export const VALID_OTHER_NETWORKS: CardRow[] = [
  {
    id: 'mc-2series',
    parts: ['2223', '0031', '2200', '3222'],
    luhnValid: true,
    proves: 'Mastercard 2-series',
  },
  {
    id: 'jcb-1',
    parts: ['3566', '0020', '2036', '0505'],
    luhnValid: true,
    proves: 'JCB 3528-3589',
  },
  {
    id: 'mir-1',
    parts: ['2200', '0000', '0000', '0004'],
    luhnValid: true,
    proves: 'Mir 2200-2204',
  },
  {
    id: 'diners-14',
    parts: ['3622', '720627', '1667'],
    luhnValid: true,
    proves: 'Diners 14 digits',
  },
  {
    id: 'visa-13',
    parts: ['4222', '222', '222', '222'],
    luhnValid: true,
    proves: 'Visa 13 digits',
  },
  {
    id: 'visa-19',
    parts: ['4111', '1111', '1111', '1111', '110'],
    luhnValid: true,
    proves: 'Visa 19 digits',
  },
];
/** Luhn-valid runs just outside a network's range, and the 15-digit Visa shape left out. */
export const NOT_A_NETWORK: CardRow[] = [
  { id: 'mc-2220', parts: ['2220', '0000', '0000', '0000'], luhnValid: true, proves: 'below 2221' },
  { id: 'mc-2721', parts: ['2721', '0000', '0000', '0004'], luhnValid: true, proves: 'above 2720' },
  {
    id: 'visa-15',
    parts: ['4111', '111111', '11116'],
    luhnValid: true,
    proves: 'no 15-digit Visa',
  },
];

/** Luhn-valid NON-card: the honest limitation row. Still blocks after. */
export const NON_CARD_LUHN_VALID: CardRow = {
  id: 'acct-luhn-valid',
  parts: ['6543', '2109', '8765', '4320'],
  luhnValid: true,
  proves: 'Luhn is a checksum, not proof of card-ness (~1 in 10 survive)',
};

// ── composite inputs ────────────────────────────────────────────────────────
const V1 = VALID_16[0].parts;
const V2 = VALID_16[1].parts;
const V1BAD = INVALID_16[0].parts;
const A1 = VALID_15[0].parts;
// Not cards, although they pass Luhn: the tail of a placeholder UUID, and
// numbers of a list. The check digits were worked out by hand in Python.
const UUID_TAIL = ['4000', '000000000002'];
const LIST_BEFORE = ['5702', '5790', '5811'];
const LIST_RUN = ['6012', '6134', '6207', '6301'];
const LIST_AFTER = ['6630', '6702'];
const LIST_CLOSE = ['6040', '6012', '6055', '6067'];

export const COMPOSITE: { id: string; build: () => string; expectCard: boolean; proves: string }[] =
  [
    // separators
    {
      id: 'sep-space',
      build: () => asm(V1, ' '),
      expectCard: true,
      proves: 'Luhn input is digit-stripped (M2)',
    },
    { id: 'sep-dash', build: () => asm(V1, '-'), expectCard: true, proves: 'dashed' },
    {
      id: 'sep-mixed',
      build: () => [V1[0], '-', V1[1], ' ', V1[2], '-', V1[3]].join(''),
      expectCard: true,
      proves: 'per-gap independent',
    },
    {
      id: 'amex-4-6-5-space',
      build: () => asm(A1, ' '),
      expectCard: true,
      proves: 'real amex grouping',
    },
    { id: 'amex-4-6-5-dash', build: () => asm(A1, '-'), expectCard: true, proves: 'dashed amex' },
    {
      id: 'sep-double-space',
      build: () => asm(V1, '  '),
      expectCard: false,
      proves: 'single-char [-\\s]? limit, pinned',
    },
    {
      id: 'sep-dot',
      build: () => asm(V1, '.'),
      expectCard: true,
      proves: 'a dot is a separator since fw#372 B1',
    },
    {
      id: 'bad-with-spaces',
      build: () => asm(V1BAD, ' '),
      expectCard: false,
      proves: 'strip-then-Luhn',
    },
    // ⚠ the decoy-prefix attack from the first adversarial pass
    {
      id: 'decoy-then-valid',
      build: () => ['4000', ' ', asm(V1, ' ')].join(''),
      expectCard: true,
      proves: 'OVERLAP: a failed match must not swallow a following valid card',
    },
    {
      id: 'invalid-then-valid',
      build: () => ['ref ', asm(V1BAD), ' card ', asm(V2)].join(''),
      expectCard: true,
      proves: 'all matches checked, not the first (M3)',
    },
    {
      id: 'valid-then-invalid',
      build: () => ['card ', asm(V2), ' ref ', asm(V1BAD)].join(''),
      expectCard: true,
      proves: 'order independence',
    },
    {
      id: 'two-invalid',
      build: () => [asm(V1BAD), ' and ', asm(INVALID_16[2].parts)].join(''),
      expectCard: false,
      proves: 'no any-match-wins fallback',
    },
    // boundaries
    {
      id: 'glued-word',
      build: () => ['ref', asm(V1)].join(''),
      expectCard: false,
      proves: 'leading \\b preserved',
    },
    {
      id: 'after-dollar',
      build: () => ['$', asm(V1)].join(''),
      expectCard: true,
      proves: '$ is a boundary',
    },
    {
      id: 'after-hyphen-key',
      build: () => ['order-', asm(V1)].join(''),
      expectCard: true,
      proves: 'must still block',
    },
    {
      id: 'run-17',
      build: () => [asm(V1), '1'].join(''),
      expectCard: false,
      proves: 'trailing \\b (M10)',
    },
    {
      id: 'run-19-sep',
      build: () => [asm(V1, ' '), ' 111'].join(''),
      expectCard: true,
      proves: 'first 16 are a bounded token',
    },
    {
      id: 'visa-13',
      build: () => ['4222', '2222', '22222'].join(''),
      expectCard: true,
      proves: 'a 13-digit Visa is a card since fw#372 B1',
    },
    {
      id: 'fifteen-non-amex',
      build: () => ['4000', '000000', '00006'].join(''),
      expectCard: false,
      proves:
        '15-digit widening is prefix-scoped (M12); this value IS Luhn-valid so only the 34/37 prefix rejects it',
    },
    // decimal point (node9Firewall#333)
    {
      id: 'after-decimal-point',
      build: () => ['0.', asm(V1)].join(''),
      expectCard: false,
      proves: 'the fractional part of a number is not a card (16-digit lookbehind)',
    },
    {
      id: 'after-decimal-point-int-part',
      build: () => ['12.', asm(V1)].join(''),
      expectCard: false,
      proves: 'any digit before the dot, not only a leading 0',
    },
    {
      id: 'amex-after-decimal-point',
      build: () => ['0.', asm(A1)].join(''),
      expectCard: false,
      proves: 'the 15-digit regex carries the same lookbehind',
    },
    {
      id: 'after-word-dot',
      build: () => ['card.', asm(V1)].join(''),
      expectCard: true,
      proves: 'the guard needs a digit before the dot, not any dot',
    },
    {
      id: 'grouped-after-decimal-point',
      build: () => ['1.', asm(V1, ' ')].join(''),
      expectCard: true,
      proves: 'only an unseparated run is exempt; a fraction has no separators',
    },
    {
      id: 'leading-dot-at-text-start',
      build: () => ['.', asm(V1)].join(''),
      expectCard: false,
      proves: 'a number written with a leading dot is a fraction',
    },
    {
      id: 'leading-dot-after-colon',
      build: () => ['rate: .', asm(V1)].join(''),
      expectCard: true,
      proves: 'a leading dot exempts only at the start of the text: after ": " it is a card',
    },
    {
      id: 'leading-dot-after-equals',
      build: () => ['text=.', asm(V1)].join(''),
      expectCard: true,
      proves: 'a dot placed after "=" does not hide a card (the evasion)',
    },
    {
      id: 'leading-dot-after-space',
      build: () => ['card .', asm(V1)].join(''),
      expectCard: true,
      proves: 'a dot placed after a space does not hide a card',
    },
    {
      id: 'leading-dot-in-quotes',
      build: () => ['"', '.', asm(V1), '"'].join(''),
      expectCard: true,
      proves: 'a dot placed after a quote does not hide a card',
    },
    {
      id: 'amex-leading-dot-signed',
      build: () => ['-.', asm(A1)].join(''),
      expectCard: false,
      proves: 'a signed leading-dot fraction in the 15-digit shape',
    },
    {
      id: 'after-ellipsis',
      build: () => ['card...', asm(V1)].join(''),
      expectCard: true,
      proves: 'a dot before the dot is not a number lead',
    },
    // A float printed at full precision: the card-shaped run starts BEFORE the
    // decimal point, so the dot sits inside the run as a group separator and
    // the leading-dot rule never sees it (benign scripts, node9Firewall#385).
    {
      id: 'interior-dot-float',
      build: () => [V1[0], '.', V1[1], V1[2], V1[3]].join(''),
      expectCard: false,
      proves: 'one dot with digits on both sides and no other separator is a decimal number',
    },
    // The trade-off of interior-dot-float, pinned (code review): a card
    // written with exactly one dot has the same shape as that float and is
    // not detected. No card network prints one; the three-dot spelling is
    // still caught (sep-dot).
    {
      id: 'one-dot-card-is-a-number',
      build: () => [V1[0], '.', V1[1], V1[2], V1[3]].join(''),
      expectCard: false,
      proves: 'accepted gap: one dot between digit runs reads as a decimal number',
    },
    {
      id: 'interior-dot-then-grouped',
      build: () => [V1[0], '.', V1[1], ' ', V1[2], ' ', V1[3]].join(''),
      expectCard: true,
      proves: 'a dot among other separators is a group separator, as in sep-mixed',
    },
    {
      id: 'comma-decimal',
      build: () => ['rate 0,', asm(V1)].join(''),
      expectCard: true,
      proves:
        'a comma decimal exempts only at the start of the text or after ";": after a space it is a card',
    },
    {
      id: 'comma-decimal-after-equals',
      build: () => ['text=0,', asm(V1)].join(''),
      expectCard: true,
      proves: 'a "0," placed after "=" does not hide a card (the evasion)',
    },
    {
      id: 'comma-decimal-at-text-start',
      build: () => ['0,', asm(V1)].join(''),
      expectCard: false,
      proves: 'the lone 0 may start the text',
    },
    {
      id: 'comma-decimal-semicolon-csv',
      build: () => ['x;0,', asm(V1)].join(''),
      expectCard: false,
      proves: 'semicolon CSV with comma decimals',
    },
    {
      id: 'csv-zero-column',
      build: () => ['5,0,', asm(V1)].join(''),
      expectCard: true,
      proves: 'a 0 cell between commas is not a comma decimal',
    },
    {
      id: 'csv-id-column',
      build: () => ['1,', asm(V1)].join(''),
      expectCard: true,
      proves: 'only a lone 0 before the comma exempts the run',
    },
    {
      id: 'csv-ten-column',
      build: () => ['10,', asm(V1)].join(''),
      expectCard: true,
      proves: 'the 0 must stand alone (no digit before it)',
    },
    {
      id: 'word-zero-comma',
      build: () => ['v0,', asm(V1)].join(''),
      expectCard: true,
      proves: 'a letter before the 0 is not a number lead',
    },
    {
      id: 'grouped-after-comma-decimal',
      build: () => ['0,', asm(V1, ' ')].join(''),
      expectCard: true,
      proves: 'a grouped run after 0, is not exempt',
    },
    {
      id: 'csv-after-decimal-column',
      build: () => ['1.5,', asm(V1)].join(''),
      expectCard: true,
      proves: 'only a dot directly before the run exempts it; a digit then a comma does not',
    },
    {
      id: 'sentence-end-dot',
      build: () => ['card ', asm(V1), '.'].join(''),
      expectCard: true,
      proves: 'a full stop after a card still blocks',
    },
    // A UUID is an id, not a card: its last two groups (4-12) or its first
    // three (8-4-4) are 16 digits when they hold no letter.
    {
      id: 'uuid-tail',
      build: () => ["id = '", asm(['00000000', '0000', '4000', ...UUID_TAIL], '-'), "';"].join(''),
      expectCard: false,
      proves: 'the last two groups of a UUID',
    },
    {
      id: 'uuid-tail-in-a-file-name',
      build: () =>
        ['run-', asm(['0a1b2c3d', '0000', '4000', ...UUID_TAIL], '-'), '.jsonl'].join(''),
      expectCard: false,
      proves: 'a UUID behind a hyphenated prefix and before an extension',
    },
    {
      id: 'uuid-head',
      build: () => asm([V1[0] + V1[1], V1[2], V1[3], '8000', '0a1b2c3d4e5f'], '-'),
      expectCard: false,
      proves: 'the first three groups of a UUID',
    },
    {
      id: 'uuid-then-card',
      build: () => [asm(['00000000', '0000', '4000', ...UUID_TAIL], '-'), ' ', asm(V1)].join(''),
      expectCard: true,
      proves: 'a UUID excuses its own digits only',
    },
    {
      id: 'card-in-a-broken-uuid',
      build: () => asm(['0000', '4000', ...UUID_TAIL], '-'),
      expectCard: true,
      proves: 'without the whole 8-4-4-4-12 shape it is judged as a card',
    },
    {
      id: 'dashed-card-after-hex',
      build: () => ['0a1b2c3d-', asm(V1, '-')].join(''),
      expectCard: true,
      proves: 'hex in front of a dashed card is not a UUID',
    },
    // A plain list of numbers (pull requests, ids): sorted, or close together.
    {
      id: 'list-sorted',
      build: () => ['for n in ', asm([...LIST_BEFORE, ...LIST_RUN, ...LIST_AFTER], ' ')].join(''),
      expectCard: false,
      proves: 'seven or more numbers in order',
    },
    {
      id: 'list-sorted-down',
      build: () => asm([...LIST_BEFORE, ...LIST_RUN, ...LIST_AFTER].reverse(), ' '),
      expectCard: false,
      proves: 'the same, newest first',
    },
    {
      id: 'list-one-per-line',
      build: () => asm([...LIST_BEFORE, ...LIST_RUN, ...LIST_AFTER], '\n'),
      expectCard: false,
      proves: 'a list written one number per line',
    },
    {
      id: 'list-close-not-sorted',
      build: () => asm(['6190', '6021', ...LIST_CLOSE, '6077'], ' '),
      expectCard: false,
      proves: 'different numbers within a tenth of the range, in any order',
    },
    {
      id: 'list-of-four',
      build: () => ['close ', asm(LIST_CLOSE, ' '), ';'].join(''),
      expectCard: false,
      proves: 'four numbers alone, all within a hundredth of the range',
    },
    {
      id: 'card-between-sorted-ids',
      build: () => asm(['1001', '1002', '1003', ...V1, '4112', '4113', '4114'], ' '),
      expectCard: true,
      proves: 'ids around a card do not make the card part of the list',
    },
    {
      id: 'card-expiry-cvv',
      build: () => asm([...V1, '12', '27', '123'], ' '),
      expectCard: true,
      proves: 'an expiry and a security code after a card are not a list',
    },
    {
      id: 'two-cards-in-a-row',
      build: () => asm([...V1, ...V2], ' '),
      expectCard: true,
      proves: 'cards in one row are not a list',
    },
    {
      id: 'repeated-group-is-not-a-list',
      build: () => asm(['4242', ...V2, '4242'], ' '),
      expectCard: true,
      proves: 'a list of ids does not repeat one number',
    },
    {
      id: 'list-ends-in-punctuation',
      build: () => ['(', asm([...LIST_BEFORE, ...LIST_RUN], ' '), ')'].join(''),
      expectCard: false,
      proves: 'the outermost number may touch other text on its far side',
    },
    {
      id: 'list-with-dashes',
      build: () => asm([...LIST_BEFORE, ...LIST_RUN, ...LIST_AFTER], '-'),
      expectCard: true,
      proves: 'only spaces and line breaks make a list; dashes are how cards are written',
    },
    {
      id: 'list-unseparated',
      build: () => asm(LIST_CLOSE),
      expectCard: true,
      proves: 'digits with no separator are never a list',
    },
  ];

/** A5: a card that BEGINS A LINE inside a multi-line value. */
export const MULTILINE_CSV = (): string =>
  ['name,card', '\n', 'alice,', asm(V1), '\n', 'bob,', asm(V2), '\n'].join('');

export const ROW_COUNTS = {
  VALID_16: 6,
  VALID_15: 2,
  INVALID_16: 5,
  INVALID_15: 1,
  NON_CARD_16: 5,
  COMPOSITE: 63,
  VALID_OTHER_NETWORKS: 6,
  NOT_A_NETWORK: 3,
} as const;
