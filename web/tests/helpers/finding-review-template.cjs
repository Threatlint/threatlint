'use strict';

/**
 * A finding as the reviewer's report template writes it (.claude/agents/appsec-findings-reviewer.md), here with the proof
 * of a FALSE POSITIVE. `extra` is one more labelled line below the disposition; `safe` false leaves out the
 * Verified Safe Behavior.
 */
function templateFinding({
  id = 'FR-001',
  original,
  disposition = 'FALSE POSITIVE',
  extra = '',
  safe = true,
}) {
  return [
    `#### [${id}] — Escaped template output flagged as XSS`,
    '',
    `**Original finding**: ${original}`,
    `**Disposition**: ${disposition}`,
    ...(extra ? [extra] : []),
    '**Severity**: LOW',
    '**Confidence**: CONFIRMED',
    '**Owner**: Web platform team',
    '**Effort**: Small; one reviewed rule scope',
    '',
    '**Finding and impact**: The view writes a request value into the HTML text context.',
    '',
    '**Evidence**: `src/routes/view.js:42` passes the value to the escaping template.',
    '',
    '| Step | Location |',
    '| --- | --- |',
    '| Source | `src/routes/view.js:40` |',
    '',
    '```js',
    'res.render("view", { name });',
    '```',
    '',
    '**Assessment and alternative interpretation**: No path writes the value unescaped.',
    '',
    ...(safe
      ? ['- **Verified Safe Behavior**: The template escapes this value on every path.']
      : []),
    '- **Proposed Tuning**: Match only the unescaped writer. **PROPOSED — NOT APPLIED**',
    '- **Coverage and Blast Radius**: One rule in one file.',
    '- **Rule Regression Tests**: The unescaped writer still matches. **NOT RUN**',
    '- **Approval and Rollback**: Security team; revert the rule change.',
    '- **Tuning Status**: PROPOSED',
    '',
  ].join('\n');
}

module.exports = { templateFinding };
