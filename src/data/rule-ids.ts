/**
 * Every rule id ClearToShip's own scanners emit. Kept as a list so `--only` and
 * `--ignore` can say when they name a rule that does not exist: `--only CTS99`
 * used to run nothing, find nothing, and exit 0 "clear". `test/scan-core-dec23.test.js`
 * fails if this drifts from the `id: 'CTS…'` literals in `src/`.
 */
export const CTS_RULE_IDS: readonly string[] = [
  'CTS001', 'CTS002', 'CTS003', 'CTS004', 'CTS010', 'CTS011', 'CTS012', 'CTS013', 'CTS014',
  'CTS015', 'CTS016', 'CTS017', 'CTS018', 'CTS019', 'CTS020', 'CTS021', 'CTS022', 'CTS023',
  'CTS024', 'CTS025', 'CTS026', 'CTS027', 'CTS028', 'CTS030', 'CTS031', 'CTS032', 'CTS033',
  'CTS040', 'CTS041', 'CTS042', 'CTS043', 'CTS044', 'CTS045', 'CTS046', 'CTS050', 'CTS051',
  'CTS052', 'CTS070', 'CTS071', 'CTS072', 'CTS080', 'CTS081', 'CTS082', 'CTS083', 'CTS084',
  'CTS085', 'CTS086', 'CTS087', 'CTS088',
];
