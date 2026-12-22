/**
 * sanitize.js — Tokenization of free text.
 * The same value always gets the same token within one run.
 */

import { escapeHtml } from './utils.js';
import { collectSpans, renderSpans } from './matcher.js';

/**
 * @param {string} text
 * @param {Array}  activePatterns
 * @returns {{sanitized:string, html:string, entityMap:Map, restoreMap:Object, replacements:number}}
 */
export function sanitizeText(text, activePatterns) {
    if (!text || !text.trim()) {
        return { sanitized: '', html: '', entityMap: new Map(), restoreMap: {}, replacements: 0 };
    }
    const spans = collectSpans(text, activePatterns);
    if (!spans.length) {
        return { sanitized: text, html: escapeHtml(text), entityMap: new Map(), restoreMap: {}, replacements: 0 };
    }
    const r = renderSpans(text, spans);
    return {
        sanitized:    r.sanitized,
        html:         r.sanitizedHtml,
        entityMap:    new Map(r.entities.map(e => [e.value, e.token])),
        restoreMap:   r.restoreMap,
        replacements: r.replacements,
    };
}
