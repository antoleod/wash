/**
 * audit.js — Risk analysis of free text: highlighted HTML + statistics.
 */

import { collectSpans, renderSpans, emptyStats } from './matcher.js';

/**
 * @param {string} text — raw input text
 * @param {Array}  activePatterns — enabled pattern definitions
 * @returns {{ html: string, stats: {total,pii,pci,riskLevel,byPattern} }}
 */
export function auditText(text, activePatterns) {
    if (!text || !text.trim()) return { html: '', stats: emptyStats() };
    const r = renderSpans(text, collectSpans(text, activePatterns));
    return { html: r.auditHtml, stats: r.stats };
}
