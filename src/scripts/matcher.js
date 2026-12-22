/**
 * matcher.js — Single source of truth for "what is sensitive in this text".
 *
 * Every route (live audit, sanitize, structured CSV/JSON, manual corrections and
 * the report) shares this collector and this renderer, so they cannot disagree
 * about what was found. Everything is expressed as SPANS over the ORIGINAL text
 * ({start, end, text, token, …}); the clean text is the original with those exact
 * slices swapped for tokens. Restoring is therefore exact by construction.
 */

import { buildRegex } from '../data/patterns.js';
import { escapeHtml, confusableFold } from './utils.js';
import { passesValidation, ibanPrefix, looksLikeGroupedCard } from './validators.js';
import { scanEntities } from './entityScanner.js';

// ── Tokens ──────────────────────────────────────────────────

/** Matches any token this app emits (bases may contain digits: DIRECCION_IPV4). */
export const TOKEN_RE = /\[[A-Z0-9_]+_\d+\]/g;

/**
 * Token allocator, one per run. Keyed by the EXACT value: "Ana" and "ANA" get
 * different tokens, otherwise restoring would rewrite one as the other. Numbers
 * already written literally in the user's text (e.g. a prompt that mentions
 * "[EMAIL_1]") are skipped so they are never "restored" into someone's data.
 */
export function createTokenizer(sourceText = '') {
    const tokens     = new Map();   // 'BASE|value' → '[BASE_n]'
    const counters   = new Map();   // base → highest n
    const restoreMap = {};
    const taken      = String(sourceText).toUpperCase();

    function tokenFor(base, value) {
        const key = `${base}|${value}`;
        if (!tokens.has(key)) {
            let n = counters.get(base) || 0;
            let token;
            do { token = `[${base}_${++n}]`; } while (taken.includes(token));
            counters.set(base, n);
            tokens.set(key, token);
            restoreMap[token] = value;
        }
        return tokens.get(key);
    }
    return { tokenFor, restoreMap };
}

// ── Collecting ──────────────────────────────────────────────

/** All sensitive spans in a run of free text: ordered and non-overlapping. */
export function collectSpans(text, patterns) {
    const raw  = [];
    const twin = confusableFold(text);

    for (const p of (patterns || [])) {
        if (!p.enabled) continue;
        scanPattern(p, text, text, raw);
        if (twin !== text) scanPattern(p, twin, text, raw);
    }
    for (const hit of scanEntities(text)) raw.push(hit);
    return resolveOverlaps(raw, text);
}

function scanPattern(p, haystack, original, out) {
    const flags = p.flags || 'g';
    const re = buildRegex(flags.includes('g') ? p : { ...p, flags: flags + 'g' });
    let m;
    while ((m = re.exec(haystack)) !== null) {
        if (m[0] === '') { re.lastIndex++; continue; }
        const len = acceptedLength(p, m[0]);
        // Rejected → retry one character later: a valid value may start inside.
        if (!len) { re.lastIndex = m.index + 1; continue; }
        const start = m.index, end = start + len;
        re.lastIndex = end;
        out.push({
            start, end, text: original.slice(start, end),
            token: p.token, type: p.type, label: p.label, name: p.name, id: p.id, validator: p.validator,
        });
    }
}

/**
 * How many characters of a match to keep (0 = reject). A failed checksum is not
 * proof of harmlessness: the regex may have swallowed the next word ("…7034 BIC"),
 * or the user may have mistyped a digit. Dropping those would leak the number.
 */
function acceptedLength(p, value) {
    if (p.validator === 'iban') return ibanPrefix(value).length;
    if (passesValidation(p, value)) return value.length;
    if (p.validator === 'luhn' && looksLikeGroupedCard(value)) return value.length;
    return 0;
}

/**
 * Earliest-then-longest wins. When a later match only partly overlaps the winner,
 * its uncovered tail is kept as its own span — never left in the clear.
 */
export function resolveOverlaps(raw, text) {
    const sorted = [...raw].sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
    const out = [];
    let cursor = 0;
    for (const m of sorted) {
        if (m.end <= cursor) continue;
        let { start, end } = m;
        const tail = start < cursor;
        if (tail) start = cursor;
        while (start < end && /\s/.test(text[start]))   start++;
        while (end > start && /\s/.test(text[end - 1])) end--;
        const value = text.slice(start, end);
        if (!value || (tail && !/[\p{L}\p{N}]/u.test(value))) continue;
        out.push({ ...m, start, end, text: value });
        cursor = end;
    }
    return out;
}

// ── Rendering ───────────────────────────────────────────────

/** Swaps spans for tokens; returns the clean text plus the UI's two HTML views. */
export function renderSpans(text, spans, tokenizer = createTokenizer(text)) {
    const entities = [];
    const stats = emptyStats();
    let sanitized = '', auditHtml = '', sanitizedHtml = '', cursor = 0;

    for (const s of spans) {
        const plain = text.slice(cursor, s.start);
        const token = tokenizer.tokenFor(s.token, s.text);
        const cls   = s.type === 'pci' ? 'hl-pci' : 'hl-pii';
        const label = escapeHtml(s.label || '');
        const value = escapeHtml(s.text);

        sanitized     += plain + token;
        auditHtml     += `${escapeHtml(plain)}<span class="${cls}" title="${label}" aria-label="${label}: ${value}">${value}</span>`;
        sanitizedHtml += `${escapeHtml(plain)}<span class="hl-token" aria-label="Token: ${token}">${token}</span>`;

        entities.push({
            type: s.token, token, value: s.text, dataType: s.type,
            column: s.column, structured: !!s.structured,
            patternName: s.name, patternId: s.id, validator: s.validator,
        });
        stats.total++;
        stats[s.type === 'pci' ? 'pci' : 'pii']++;
        const name = s.name || s.label;
        stats.byPattern[name] = (stats.byPattern[name] || 0) + 1;
        cursor = s.end;
    }
    const tail = text.slice(cursor);
    stats.riskLevel = riskLevel(stats.total);
    return {
        sanitized:     sanitized + tail,
        auditHtml:     auditHtml + escapeHtml(tail),
        sanitizedHtml: sanitizedHtml + escapeHtml(tail),
        entities, stats,
        restoreMap:    tokenizer.restoreMap,
        replacements:  spans.length,
    };
}

export function emptyStats() {
    return { total: 0, pii: 0, pci: 0, riskLevel: 'none', byPattern: {} };
}

export function riskLevel(total) {
    if (total === 0) return 'none';
    if (total <= 1)  return 'low';
    if (total <= 4)  return 'medium';
    return 'high';
}
