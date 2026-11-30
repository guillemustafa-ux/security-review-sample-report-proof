import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { FINDINGS } from '../src/review/findings.js';
import { parseVector, scoreFor } from '../src/scoring.js';

/**
 * (f) PLAIN_SUMMARY.md is written by hand for a reader who does not read code, so this test pins it
 * to the same data as SAMPLE_REPORT.md: every finding once, with the report's number, severity,
 * score and route, in the group the stated rule assigns. It reads no probe result, so reverting a v2
 * fix (a footgun) leaves it green; the v2 retest itself is asserted by (b1)..(b8) and (d2).
 */
const GROUPS = ['Fix before launch', 'Fix soon after launch', 'Can wait'] as const;
type Group = (typeof GROUPS)[number];

/** The rule PLAIN_SUMMARY.md states, read from the CVSS 3.1 vector; nothing is re-scored. */
function groupOf(id: string): Group {
  const { baseScore, severity, vector } = scoreFor(id);
  const m = parseVector(vector);
  if (severity === 'Critical' || severity === 'High' || m.C === 'H' || m.I === 'H') return 'Fix before launch';
  return baseScore >= 4.0 ? 'Fix soon after launch' : 'Can wait';
}

const text = readFileSync(fileURLToPath(new URL('../PLAIN_SUMMARY.md', import.meta.url)), 'utf8');
const sections = text
  .split(/^## /m)
  .slice(1)
  .map((s) => {
    const [heading, ...rest] = s.split('\n');
    return { heading: heading.trim(), lines: rest.map((l) => l.trimEnd()) };
  });

function section(group: Group) {
  const found = sections.filter((s) => s.heading.endsWith(group));
  expect(found, `one "## ... ${group}" section`).toHaveLength(1);
  return found[0];
}

const ITEM = /^- \*\*#(\d) · (Critical|High|Medium|Low) (\d+\.\d) — /;

function itemsIn(group: Group) {
  return section(group)
    .lines.filter((l) => l.startsWith('- **#'))
    .map((line) => {
      const m = ITEM.exec(line);
      expect(m, line).not.toBeNull();
      const finding = FINDINGS.find((f) => f.item === Number(m![1]));
      expect(finding, line).toBeDefined();
      return { line, finding: finding!, severity: m![2], baseScore: Number(m![3]) };
    });
}

describe('plain-language summary', () => {
  it('(f1) lists every finding once, with the report severity, score and route, in its rule group', () => {
    expect(text.match(/^- \*\*#/gm) ?? []).toHaveLength(FINDINGS.length);
    const seen: number[] = [];
    const scoresByGroup: number[][] = [];
    for (const group of GROUPS) {
      const items = itemsIn(group);
      for (const { line, finding, severity, baseScore } of items) {
        const score = scoreFor(finding.id);
        expect(severity, line).toBe(score.severity);
        expect(baseScore, line).toBe(score.baseScore);
        expect(line).toContain('`' + finding.route + '`');
        expect(groupOf(finding.id), line).toBe(group);
        seen.push(finding.item);
      }
      const scores = items.map((i) => i.baseScore);
      // "Within a group, highest score first."
      expect(scores).toEqual([...scores].sort((a, b) => b - a));
      scoresByGroup.push(scores);
    }
    expect(seen.sort((a, b) => a - b)).toEqual(FINDINGS.map((f) => f.item).sort((a, b) => a - b));
    // "every finding in the first group scores higher than every finding in the second"
    expect(Math.min(...scoresByGroup[0])).toBeGreaterThan(Math.max(...scoresByGroup[1]));
  });

  it('(f2) the bottom line, the Medium-in-first-group note and each retest line match the groups', () => {
    const sizes = GROUPS.map((g) => FINDINGS.filter((f) => groupOf(f.id) === g).length);
    const bottom = /\*\*Bottom line:\*\* the original version has (\d+) problems: (\d+) to fix before launch, (\d+) to fix soon after launch, (\d+) that can wait\./.exec(text);
    expect(bottom).not.toBeNull();
    expect(bottom!.slice(1).map(Number)).toEqual([FINDINGS.length, ...sizes]);

    const mediumFirst = FINDINGS.filter((f) => groupOf(f.id) === 'Fix before launch' && scoreFor(f.id).severity === 'Medium')
      .map((f) => f.item);
    const note = /That is why ((?:#\d, )*#\d and #\d), rated Medium, sit in the first group/.exec(text);
    expect(note).not.toBeNull();
    expect(note![1].match(/\d/g)!.map(Number)).toEqual(mediumFirst);

    GROUPS.forEach((group, i) => {
      const retest = section(group).lines.filter((l) => l.startsWith('**Retest on the fixed version:**'));
      expect(retest, group).toHaveLength(1);
      if (sizes[i] === 0) {
        expect(retest[0]).toContain('nothing to retest');
      } else {
        expect(retest[0]).toContain(`${sizes[i]} of ${sizes[i]} closed`);
      }
    });
  });
});
