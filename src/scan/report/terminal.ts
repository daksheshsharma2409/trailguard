/**
 * Compact terminal report generator for static analysis scan results.
 *
 * Generates compact, human-readable terminal output optimized for CI consoles
 * and narrow terminal windows:
 * - Header & summary statistics
 * - Compact RBAC permission matrix (C R U D columns with ✓ ◐ ✕ glyphs)
 * - Compact findings list grouped by risk with ANSI colors
 * - Limitations footer
 *
 * @see context.md §6.12, §14
 */

import * as path from 'node:path';
import { RISK_LEVELS } from '../findings.js';
import { REPORT_CAVEAT, REPORT_LIMITATIONS } from './markdown.js';
import type { Finding, MatrixCell, ScanResult } from '../../core/types.js';

export interface TerminalReportOptions {
  /** Injectable tool version string (default: scanResult.version). */
  version?: string | undefined;
  /** Path to config file for header display. */
  configPath?: string | undefined;
  /** Whether to colorize output using ANSI escape codes (default: autodetect via isTTY and NO_COLOR). */
  color?: boolean | undefined;
}

const COLOR_CODES = {
  high: '\x1b[31m', // Red
  medium: '\x1b[33m', // Yellow
  low: '\x1b[36m', // Cyan
  reset: '\x1b[0m',
} as const;

/**
 * Determine matrix glyph for a cell:
 * - ✓ : Verified (access detected without uncertainty)
 * - ◐ : Detected, uncertain (access detected, but flagged uncertain or anonymous)
 * - ✕ : No detected access
 */
function getMatrixGlyph(cell: MatrixCell | undefined): string {
  if (!cell) {
    return '✕';
  }
  const hasAccess = cell.anonymous || cell.anyAuthenticated || cell.roles.length > 0;
  if (!hasAccess) {
    return '✕';
  }
  if (cell.uncertain) {
    return '◐';
  }
  return '✓';
}

function formatFindingLocation(finding: Finding): string {
  if (finding.route) {
    const method = finding.route.method.toUpperCase().padEnd(6);
    return `${method} ${finding.route.path}`;
  }
  const base = path.basename(finding.file);
  return finding.line ? `${base}:${String(finding.line)}` : base;
}

/**
 * Generate compact terminal scan report.
 */
export function formatTerminalReport(
  scanResult: ScanResult,
  options: TerminalReportOptions = {},
): string {
  const version = options.version ?? scanResult.version;
  const configPath = options.configPath ?? 'trailguard.config.ts';
  const useColor =
    options.color ??
    (process.stdout.isTTY && process.env.NO_COLOR === undefined);

  const lines: string[] = [];

  // 1. Header
  lines.push('# Trailguard Scan Report');
  lines.push('');
  lines.push(`- **Tool version:** trailguard v${version}`);
  lines.push(`- **Config:** \`${configPath}\``);
  lines.push('');
  lines.push(`> ⚠️ **Note:** ${REPORT_CAVEAT}`);
  lines.push('');

  // 2. Summary stats
  const { stats } = scanResult;
  lines.push('## Summary');
  lines.push('');
  lines.push(
    `- **Routes:** ${String(stats.routes)} total (${String(stats.protectedRoutes)} protected, ${String(stats.unprotectedRoutes)} unprotected)`,
  );
  lines.push(
    `- **Findings by Risk:** High: ${String(stats.byRisk.high)}, Medium: ${String(stats.byRisk.medium)}, Low: ${String(stats.byRisk.low)}`,
  );
  lines.push(`- **Suppressed (baselined):** ${String(stats.suppressed)}`);
  lines.push('');

  // 3. Compact RBAC Access Matrix
  lines.push('RBAC ACCESS MATRIX');
  lines.push(`${String(stats.routes)} routes analyzed`);
  lines.push('');

  const resources = Array.from(new Set(scanResult.matrix.map((c) => c.resource))).sort((a, b) =>
    a.localeCompare(b),
  );

  if (resources.length === 0) {
    lines.push('_No resources mapped._');
  } else {
    const maxResourceLen = Math.max(...resources.map((r) => r.length));
    const resourceColWidth = Math.max(18, maxResourceLen + 2);

    lines.push(`${'RESOURCE'.padEnd(resourceColWidth)}C   R   U   D`);
    lines.push('─'.repeat(resourceColWidth + 13));

    for (const res of resources) {
      const createCell = scanResult.matrix.find((c) => c.resource === res && c.action === 'create');
      const readCell = scanResult.matrix.find((c) => c.resource === res && c.action === 'read');
      const updateCell = scanResult.matrix.find((c) => c.resource === res && c.action === 'update');
      const deleteCell = scanResult.matrix.find((c) => c.resource === res && c.action === 'delete');

      const c = getMatrixGlyph(createCell);
      const r = getMatrixGlyph(readCell);
      const u = getMatrixGlyph(updateCell);
      const d = getMatrixGlyph(deleteCell);

      lines.push(`${res.padEnd(resourceColWidth)}${c}   ${r}   ${u}   ${d}`);
    }

    lines.push('');
    lines.push('Legend');
    lines.push('  ✓  Verified');
    lines.push('  ◐  Detected, uncertain');
    lines.push('  ✕  No detected access');
  }
  lines.push('');

  // 4. Compact Findings List
  lines.push('FINDINGS');
  lines.push('');

  if (scanResult.findings.length === 0) {
    lines.push('_No findings detected._');
  } else {
    // Sort findings deterministically: risk desc, rule asc, location asc
    const sortedFindings = [...scanResult.findings].sort((a, b) => {
      const riskDiff = RISK_LEVELS[b.risk] - RISK_LEVELS[a.risk];
      if (riskDiff !== 0) return riskDiff;
      const ruleDiff = a.ruleId.localeCompare(b.ruleId);
      if (ruleDiff !== 0) return ruleDiff;
      const locA = formatFindingLocation(a);
      const locB = formatFindingLocation(b);
      return locA.localeCompare(locB);
    });

    const risks: Array<'high' | 'medium' | 'low'> = ['high', 'medium', 'low'];

    for (const risk of risks) {
      const matchingFindings = sortedFindings.filter((f) => f.risk === risk);
      if (matchingFindings.length === 0) continue;

      const countStr = `[${String(matchingFindings.length)}]`;
      const label =
        risk === 'high'
          ? `HIGH  ${countStr}`
          : risk === 'medium'
            ? `MEDIUM ${countStr}`
            : `LOW   ${countStr}`;
      const header = useColor ? `${COLOR_CODES[risk]}${label}${COLOR_CODES.reset}` : label;

      lines.push(header);
      for (const f of matchingFindings) {
        const loc = formatFindingLocation(f);
        const ruleId = f.ruleId.padEnd(8);
        const suffix = f.suppressed ? ' (suppressed)' : '';
        lines.push(`  ${ruleId}${loc}${suffix}`);
      }
      lines.push('');
    }
  }
  lines.push('');

  // 5. Limitations Footer
  lines.push('## Limitations');
  lines.push('');
  REPORT_LIMITATIONS.forEach((lim, idx) => {
    lines.push(`${String(idx + 1)}. ${lim}`);
  });
  lines.push('');

  return `${lines.join('\n')}\n`;
}
