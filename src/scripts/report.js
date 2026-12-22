/**
 * report.js - Advanced anonymization report builder.
 *
 * Produces the four mandatory blocks requested by the auditor workflow while
 * keeping token assignment consistent within a run.
 */

import { escapeHtml } from './utils.js';
import { TOKEN_RE, renderSpans } from './matcher.js';
import { collectDocumentSpans } from './detector.js';
import { confidencePct, regexConfidencePct } from './scoring.js';
import { applyCorrections } from './corrections.js';
import { MANUAL_TOKEN_OPTIONS, labelForBase } from './labels.js';

// Re-exported for callers that still import the picker from report.js.
export { MANUAL_TOKEN_OPTIONS };

const SUSPICIOUS_RE = /\b(?:[A-Z]{2,}[-_]?\d{3,}|[A-Z0-9]{8,}|[a-z][a-z0-9._-]{2,20})\b/g;

export function buildAnonymizationReport(text, activePatterns, corrections = []) {
    if (!text || !text.trim()) {
        return {
            sanitized: '',
            html: '',
            restoreMap: {},
            replacements: 0,
            rows: [],
            cleanText: '',
            stats: { total: 0, pii: 0, pci: 0, riskLevel: 'none', byPattern: {} },
        };
    }

    if (Array.isArray(corrections) && corrections.length) {
        const c = applyCorrections(text, activePatterns, corrections);
        return packReport(text, c.cleanText, c.rows, c.restoreMap, c.replacements, c.stats, c.suppressed);
    }
    const r = renderSpans(text, collectDocumentSpans(text, activePatterns));
    return packReport(text, r.sanitized, r.entities.map(rowFromEntity), r.restoreMap, r.replacements, r.stats);
}

/** Wraps clean text + rows into the four-block report + display HTML. */
function packReport(text, cleanText, rows, restoreMap, replacements, stats, suppressed = []) {
    const suspicious = findSuspiciousFragments(text, cleanText, rows, suppressed);
    const report = formatReport(cleanText, rows, suspicious);
    // Split for the UI: the clean prompt is the headline; the audit / suspicious /
    // suggestions blocks go behind a "ver más" disclosure (cleanHtml + detailsHtml).
    const marker = '\n2. AUDITORIA_DE_RIESGO:';
    const at = report.indexOf(marker);
    const detailsPart = at >= 0 ? report.slice(at + 1) : '';
    return {
        sanitized: report,
        html: htmlFromReport(report),
        cleanHtml: htmlFromReport(cleanText),
        detailsHtml: detailsPart ? htmlFromReport(detailsPart) : '',
        restoreMap: restoreMap || {},
        replacements,
        rows,
        cleanText,
        stats,
    };
}

function rowFromEntity(entity) {
    return {
        value: entity.value,
        base: entity.type,
        type: labelForBase(entity.type),
        token: entity.token,
        risk: entity.dataType === 'pci' ? 'ALTO' : 'MEDIO',
        reason: entity.structured
            ? `Columna reconocida: ${entity.column}`
            : `Patron activo: ${entity.patternName}`,
        confidence: entity.structured
            ? confidencePct({ source: 'structure' })
            : regexConfidencePct({ id: entity.patternId, validator: entity.validator, text: entity.value }),
    };
}

function findSuspiciousFragments(original, sanitized, auditRows, suppressed = []) {
    const known = new Set(auditRows.map(row => normalize(row.value)));
    const protectedLc = (suppressed || []).map(v => String(v).toLowerCase());
    const suspects = new Set();
    let m;
    while ((m = SUSPICIOUS_RE.exec(original)) !== null) {
        const fragment = m[0];
        if (TOKEN_RE.test(fragment)) continue;
        TOKEN_RE.lastIndex = 0;
        if (known.has(normalize(fragment))) continue;
        if (!sanitized.includes(fragment)) continue;
        // A protected/ignored span stays verbatim — never re-flag a piece of it.
        const fragLc = fragment.toLowerCase();
        if (protectedLc.some(v => v.includes(fragLc))) continue;
        suspects.add(fragment);
    }
    return [...suspects].slice(0, 20);
}

function formatReport(cleanText, rows, suspicious) {
    const auditLines = [
        '| Valor detectado | Tipo de dato | Etiqueta asignada | Nivel de riesgo | Motivo de deteccion | Confianza |',
        '|---|---|---|---|---|---|',
    ];

    if (rows.length === 0) {
        auditLines.push('| Sin hallazgos confirmados | - | - | BAJO | No se detectaron patrones activos | 0% |');
    } else {
        for (const row of rows) {
            auditLines.push(
                `| ${cell(row.value)} | ${cell(row.type)} | ${cell(row.token)} | ${row.risk} | ${cell(row.reason)} | ${row.confidence}% |`
            );
        }
    }

    const suspiciousLines = suspicious.length
        ? suspicious.map(item => `- ${item}`)
        : ['- Ninguno.'];

    const suggestions = [
        '- Anadir diccionarios de nombres, ciudades, profesiones y nacionalidades especificos del dominio.',
        '- Activar patrones opcionales para fechas, codigos postales, matriculas, expedientes y numeros de serie cuando el contexto lo requiera.',
        '- Usar correcciones manuales como nuevas senales de riesgo para elevar futuros casos ambiguos a RIESGO_POSIBLE.',
    ];

    return [
        '1. TEXTO_LIMPIO:',
        cleanText,
        '',
        '2. AUDITORIA_DE_RIESGO:',
        ...auditLines,
        '',
        '3. DATOS_NO_DETECTADOS_PERO_SOSPECHOSOS:',
        ...suspiciousLines,
        '',
        '4. SUGERENCIAS_DE_MEJORA:',
        ...suggestions,
    ].join('\n');
}

function htmlFromReport(report) {
    return escapeHtml(report).replace(TOKEN_RE, token =>
        `<span class="hl-token" aria-label="Token: ${escapeHtml(token)}">${escapeHtml(token)}</span>`
    );
}

function cell(value) {
    return String(value ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function normalize(value) {
    return String(value ?? '').trim().toLowerCase().replace(/\s+/g, ' ');
}
