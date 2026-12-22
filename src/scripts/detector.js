/**
 * detector.js — Structured (CSV / tabular) sensitive-data detector.
 *
 * The regex engine in audit.js / sanitize.js works on FREE TEXT and only
 * catches fixed-form values (email, phone, IBAN…). It cannot catch a name,
 * a city or a nationality, and it misses values split across columns
 * (e.g. "Juan,Perez" — the two-word name regex needs a space, not a comma).
 *
 * For TABULAR input the column header is the strongest possible signal:
 * a value under a "Nacionalidad" column IS a nationality, no dictionary or
 * confidence score required. This module detects that case and anonymizes
 * cell-by-cell, driven by the header row.
 *
 * Pure module: string in → result out. No DOM, no browser APIs — unit-testable
 * in Node. The persistent learning loop (see docs/detector-hibrido.md) is a
 * separate, deferred phase.
 *
 * collectDocumentSpans(text, patterns) interleaves three detectors — tables
 * (header-driven), JSON (key-driven) and free text (patterns + dictionary) — so
 * the structured route is a true SUPERSET of the free-text one. All of them return
 * spans over the original text; matcher.js turns spans into tokens.
 */

import { collectSpans, renderSpans } from './matcher.js';

// ── Column header → entity type ──────────────────────────────
// Keyed by normalized header (lowercase, no accents, no separators).
// type defaults to 'pii'; 'pci' marked explicitly.
const alias = (def, names) => Object.fromEntries(names.split(' ').map(n => [n, def]));

const COLUMN_TYPES = {
    nombre:          { token: 'NOMBRE',           label: 'Nombre' },
    name:            { token: 'NOMBRE',           label: 'Nombre' },
    firstname:       { token: 'NOMBRE',           label: 'Nombre' },
    apellido:        { token: 'APELLIDO',         label: 'Apellido' },
    apellidos:       { token: 'APELLIDO',         label: 'Apellido' },
    lastname:        { token: 'APELLIDO',         label: 'Apellido' },
    surname:         { token: 'APELLIDO',         label: 'Apellido' },
    nombrecompleto:  { token: 'NOMBRE_COMPLETO',  label: 'Nombre completo' },
    fullname:        { token: 'NOMBRE_COMPLETO',  label: 'Nombre completo' },
    dni:             { token: 'DNI',              label: 'DNI' },
    documento:       { token: 'DNI',              label: 'Documento' },
    nie:             { token: 'NIE',              label: 'NIE' },
    pasaporte:       { token: 'PASAPORTE',        label: 'Pasaporte' },
    passport:        { token: 'PASAPORTE',        label: 'Pasaporte' },
    fechanacimiento: { token: 'FECHA_NACIMIENTO', label: 'Fecha de nacimiento' },
    fechanac:        { token: 'FECHA_NACIMIENTO', label: 'Fecha de nacimiento' },
    fechadenacimiento:{ token: 'FECHA_NACIMIENTO',label: 'Fecha de nacimiento' },
    dob:             { token: 'FECHA_NACIMIENTO', label: 'Fecha de nacimiento' },
    edad:            { token: 'EDAD',             label: 'Edad' },
    age:             { token: 'EDAD',             label: 'Edad' },
    sexo:            { token: 'SEXO',             label: 'Sexo' },
    genero:          { token: 'SEXO',             label: 'Género' },
    direccion:       { token: 'DIRECCION',        label: 'Dirección' },
    domicilio:       { token: 'DIRECCION',        label: 'Dirección' },
    calle:           { token: 'DIRECCION',        label: 'Dirección' },
    address:         { token: 'DIRECCION',        label: 'Dirección' },
    codigopostal:    { token: 'CODIGO_POSTAL',    label: 'Código postal' },
    cp:              { token: 'CODIGO_POSTAL',    label: 'Código postal' },
    ciudad:          { token: 'CIUDAD',           label: 'Ciudad' },
    poblacion:       { token: 'CIUDAD',           label: 'Ciudad' },
    localidad:       { token: 'CIUDAD',           label: 'Ciudad' },
    city:            { token: 'CIUDAD',           label: 'Ciudad' },
    pais:            { token: 'PAIS',             label: 'País' },
    country:         { token: 'PAIS',             label: 'País' },
    nacionalidad:    { token: 'NACIONALIDAD',     label: 'Nacionalidad' },
    nationality:     { token: 'NACIONALIDAD',     label: 'Nacionalidad' },
    telefono:        { token: 'TELEFONO',         label: 'Teléfono' },
    tel:             { token: 'TELEFONO',         label: 'Teléfono' },
    movil:           { token: 'TELEFONO',         label: 'Teléfono' },
    celular:         { token: 'TELEFONO',         label: 'Teléfono' },
    phone:           { token: 'TELEFONO',         label: 'Teléfono' },
    email:           { token: 'EMAIL',            label: 'Email' },
    correo:          { token: 'EMAIL',            label: 'Email' },
    mail:            { token: 'EMAIL',            label: 'Email' },
    estadocivil:     { token: 'ESTADO_CIVIL',     label: 'Estado civil' },
    profesion:       { token: 'PROFESION',        label: 'Profesión' },
    ocupacion:       { token: 'PROFESION',        label: 'Profesión' },
    cargo:           { token: 'PROFESION',        label: 'Cargo' },
    empresa:         { token: 'EMPRESA',          label: 'Empresa' },
    usuario:         { token: 'USUARIO',          label: 'Usuario' },
    login:           { token: 'USUARIO',          label: 'Usuario' },
    upn:             { token: 'USUARIO',          label: 'Usuario' },
    numempleado:     { token: 'NUM_EMPLEADO',     label: 'Nº empleado' },
    numerodeempleado:{ token: 'NUM_EMPLEADO',     label: 'Nº empleado' },
    badge:           { token: 'NUM_EMPLEADO',     label: 'Badge' },
    matricula:       { token: 'MATRICULA',        label: 'Matrícula' },
    // ── PCI (financial) ──
    tarjeta:         { token: 'TARJETA_CREDITO',  label: 'Tarjeta', type: 'pci' },
    numerotarjeta:   { token: 'TARJETA_CREDITO',  label: 'Tarjeta', type: 'pci' },
    iban:            { token: 'IBAN',             label: 'IBAN',    type: 'pci' },
    cuenta:          { token: 'CUENTA',           label: 'Cuenta',  type: 'pci' },
    cvv:             { token: 'CVV',              label: 'CVV',     type: 'pci' },
    // ── French / Dutch / English headers ──
    ...alias({ token: 'NOMBRE', label: 'Nombre' }, 'prenom voornaam naam givenname'),
    ...alias({ token: 'APELLIDO', label: 'Apellido' }, 'nom nomdefamille achternaam familienaam familyname'),
    ...alias({ token: 'NOMBRE_COMPLETO', label: 'Nombre completo' }, 'nomcomplet volledigenaam nombreyapellidos customername'),
    ...alias({ token: 'FECHA_NACIMIENTO', label: 'Fecha de nacimiento' }, 'datedenaissance naissance geboortedatum dateofbirth birthdate'),
    ...alias({ token: 'DIRECCION', label: 'Dirección' }, 'adresse adres rue straat street'),
    ...alias({ token: 'CODIGO_POSTAL', label: 'Código postal' }, 'codepostal postcode zip zipcode postalcode'),
    ...alias({ token: 'CIUDAD', label: 'Ciudad' }, 'ville commune stad gemeente woonplaats town'),
    ...alias({ token: 'PAIS', label: 'País' }, 'pays land'),
    ...alias({ token: 'NACIONALIDAD', label: 'Nacionalidad' }, 'nationalite nationaliteit'),
    ...alias({ token: 'TELEFONO', label: 'Teléfono' }, 'telephone telefoon gsm mobile mobiel portable phonenumber telefoonnummer'),
    ...alias({ token: 'EMAIL', label: 'Email' }, 'courriel emailaddress correoelectronico emailadres'),
    ...alias({ token: 'RRN_BE', label: 'Registro Nacional (BE)' }, 'registrenational rijksregisternummer numeronational rrn'),
    ...alias({ token: 'CUENTA', label: 'Cuenta', type: 'pci' }, 'compte rekening rekeningnummer accountnumber'),
    ...alias({ token: 'TARJETA_CREDITO', label: 'Tarjeta', type: 'pci' }, 'cardnumber creditcard kaartnummer'),
};

function unquote(s) {
    const t = (s || '').trim();
    return t.length >= 2 && t[0] === '"' && t[t.length - 1] === '"' ? t.slice(1, -1) : t;
}

/** Column header / JSON key → lookup key: lowercase, no accents, no separators. */
function normKey(name) {
    return String(name || '')
        .toLowerCase()
        .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
        .replace(/[^a-z0-9]/g, '');
}

/**
 * Split a delimited line, ignoring delimiters inside double-quoted fields.
 * Cells keep their raw text, so offsets into the line stay exact.
 * Simple quote toggle — RFC-escaped `""` is uncommon and not specially handled.
 */
function splitLine(line, delimiter = ',') {
    if (line.indexOf('"') === -1) return line.split(delimiter);
    const cells = [];
    let cur = '', inQuotes = false;
    for (const ch of line) {
        if (ch === '"') { inQuotes = !inQuotes; cur += ch; }
        else if (ch === delimiter && !inQuotes) { cells.push(cur); cur = ''; }
        else { cur += ch; }
    }
    cells.push(cur);
    return cells;
}

function resolveColumn(header) {
    const key = normKey(header);
    return Object.prototype.hasOwnProperty.call(COLUMN_TYPES, key) ? COLUMN_TYPES[key] : null;
}

/** Header row → {delimiter, headers, columns}, or null if it isn't a known header. */
function readHeader(line) {
    for (const delimiter of [',', ';', '\t']) {
        const headers = splitLine(line, delimiter);
        if (headers.length < 2) continue;
        const columns = headers.map(h => resolveColumn(unquote(h)));
        if (columns.filter(Boolean).length >= 2) return { delimiter, headers, columns };
    }
    return null;
}

/**
 * Decides whether the text is tabular and worth structured handling.
 * Gated hard to avoid mangling normal comma-containing prose:
 *   - at least a header + 1 data row
 *   - ≥ 2 columns, consistent count across every row
 *   - header has ≥ 2 cells that map to known column types
 *
 * @returns {{ delimiter, headers, columns, rows }|null}
 */
export function detectStructured(text) {
    if (!text || !text.trim()) return null;
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
    if (lines.length < 2) return null;

    const header = readHeader(lines[0]);
    if (!header) return null;
    const rows = lines.slice(1).map(l => splitLine(l, header.delimiter));
    if (rows.some(cells => cells.length !== header.headers.length)) return null;
    return { ...header, rows };
}

const shift = (spans, by) => spans.map(s => ({ ...s, start: s.start + by, end: s.end + by }));

/** Whole-value span whose column / key tells us what it is. */
function structuredSpan(def, raw, offset, column) {
    const start = offset + raw.length - raw.trimStart().length;
    const text  = raw.trim();
    return {
        start, end: start + text.length, text,
        token: def.token, type: def.type || 'pii', label: def.label, name: def.label, column, structured: true,
    };
}

/** Spans of one table row; unmapped cells are scanned as free text. */
function rowSpans(line, offset, { delimiter, headers, columns }, patterns) {
    const out = [];
    let at = offset;
    splitLine(line, delimiter).forEach((raw, c) => {
        if (unquote(raw).trim()) {
            if (columns[c]) out.push(structuredSpan(columns[c], raw, at, headers[c].trim()));
            else if (patterns) out.push(...shift(collectSpans(raw, patterns), at));
        }
        at += raw.length + 1;
    });
    return out;
}

/** Lines with their offset in the original text ('\r' stays outside the line). */
function linesOf(text) {
    const out = [];
    let offset = 0;
    for (const raw of text.split('\n')) {
        out.push({ text: raw.endsWith('\r') ? raw.slice(0, -1) : raw, offset });
        offset += raw.length + 1;
    }
    return out;
}

/** If a table starts at line `i`, returns {end, spans}. */
function tableAt(lines, i, patterns) {
    const header = readHeader(lines[i].text);
    if (!header) return null;
    let end = i + 1;
    const spans = [];
    while (end < lines.length && lines[end].text.trim() &&
           splitLine(lines[end].text, header.delimiter).length === header.headers.length) {
        spans.push(...rowSpans(lines[end].text, lines[end].offset, header, patterns));
        end++;
    }
    return end > i + 1 ? { end, spans } : null;
}

/**
 * Line index just past a balanced JSON value starting at `start`, or -1. Naive
 * brace counter: if the slice doesn't parse, the caller treats it as free text.
 */
function findJsonBlockEnd(lines, start) {
    if (!/^\s*[{[]/.test(lines[start].text)) return -1;
    let depth = 0;
    for (let i = start; i < lines.length; i++) {
        for (const ch of lines[i].text) {
            if (ch === '{' || ch === '[') depth++;
            else if (ch === '}' || ch === ']') depth--;
        }
        if (depth <= 0) return i + 1;
    }
    return -1;
}

const JSON_LEXEME = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}[\]:,]/g;

/**
 * Spans inside a JSON document, located in place so the user's formatting,
 * escapes and number types all survive. Returns null if it isn't JSON.
 */
function jsonSpans(text, patterns) {
    if (!/^\s*[{[]/.test(text)) return null;
    try { JSON.parse(text); } catch { return null; }

    const spans = [];
    const stack = [];   // {object, def, key, expectKey}
    for (const m of text.matchAll(JSON_LEXEME)) {
        const lex = m[0], top = stack[stack.length - 1];
        if (lex === '{') { stack.push({ object: true, def: null, expectKey: true }); continue; }
        if (lex === '[') { stack.push({ object: false, def: top?.def || null, key: top?.key }); continue; }
        if (lex === '}' || lex === ']') { stack.pop(); continue; }
        if (lex === ':') { top.expectKey = false; continue; }
        if (lex === ',') { if (top.object) top.expectKey = true; continue; }

        const isString = lex[0] === '"';
        const raw    = isString ? lex.slice(1, -1) : lex;
        const offset = m.index + (isString ? 1 : 0);

        if (top.object && top.expectKey) {
            top.key = raw;
            top.def = resolveColumn(raw);
            // A key can itself be the datum: {"ana@example.com": …}
            if (patterns && /@|\d{6}/.test(raw)) spans.push(...shift(collectEscaped(raw, patterns), offset));
            continue;
        }
        if (!raw.trim() || lex === 'null') continue;
        if (top.def) { spans.push(structuredSpan(top.def, raw, offset, top.key)); continue; }
        // Unknown key: scan strings always, numbers only when long enough to be an
        // account or phone — quantities, ages and years are left alone.
        if (patterns && (isString || /^\d{7,}/.test(raw))) spans.push(...shift(collectEscaped(raw, patterns), offset));
    }
    return spans;
}

/** collectSpans over the DECODED form of a raw JSON string, mapped back to raw offsets. */
function collectEscaped(raw, patterns) {
    if (!raw.includes('\\')) return collectSpans(raw, patterns);
    let decoded = '';
    const at = [];      // decoded index → raw index
    for (const m of raw.matchAll(/\\u[0-9a-fA-F]{4}|\\.|[^\\]/g)) {
        at.push(m.index);
        decoded += m[0].length > 1 ? JSON.parse(`"${m[0]}"`) : m[0];
    }
    at.push(raw.length);
    return collectSpans(decoded, patterns).map(s => {
        const start = at[s.start], end = at[s.end];
        return { ...s, start, end, text: raw.slice(start, end) };
    });
}

const HEADERLESS_COLUMNS = ['nombre', 'apellido', 'dni', 'fechanacimiento', 'edad', 'sexo', 'direccion',
    'codigopostal', 'ciudad', 'pais', 'telefono', 'email', 'estadocivil', 'profesion', 'nacionalidad']
    .map(key => COLUMN_TYPES[key]);

/** The course's fixed 15-column export pasted without its header row. */
function headerlessSpans(text) {
    const lines = linesOf(text).filter(l => l.text.trim());
    if (!lines.length || readHeader(lines[0].text)) return null;
    if (!lines.every(l => splitLine(l.text).length === HEADERLESS_COLUMNS.length)) return null;
    const layout = { delimiter: ',', headers: HEADERLESS_COLUMNS.map(c => c.label), columns: HEADERLESS_COLUMNS };
    return lines.flatMap(l => rowSpans(l.text, l.offset, layout, null));
}

/**
 * Every sensitive span of a whole document: tables by column, JSON by key and
 * free text by pattern + dictionary, in one pass over the original text.
 * Without `patterns` only tables are considered.
 */
export function collectDocumentSpans(text, patterns = null) {
    if (!text || !text.trim()) return [];
    if (patterns) {
        const whole = jsonSpans(text, patterns) || headerlessSpans(text);
        if (whole) return whole;
    }

    const lines = linesOf(text);
    const spans = [];
    let freeFrom = -1;
    const flushFree = (to) => {
        if (freeFrom !== -1 && patterns) spans.push(...shift(collectSpans(text.slice(freeFrom, to), patterns), freeFrom));
        freeFrom = -1;
    };

    for (let i = 0; i < lines.length;) {
        const { offset } = lines[i];
        const table = tableAt(lines, i, patterns);
        if (table) { flushFree(offset); spans.push(...table.spans); i = table.end; continue; }
        if (patterns) {
            const end = findJsonBlockEnd(lines, i);
            const to  = end < lines.length ? lines[Math.max(end, 0)].offset : text.length;
            const found = end === -1 ? null : jsonSpans(text.slice(offset, to), patterns);
            if (found) { flushFree(offset); spans.push(...shift(found, offset)); i = end; continue; }
        }
        if (freeFrom === -1) freeFrom = offset;
        i++;
    }
    flushFree(text.length);
    return spans;
}

const analysis = (text, spans) => (spans && spans.length ? renderSpans(text, spans) : null);

/** Full analysis (tables + JSON + free text). Null when nothing is found. */
export function analyzeStructuredBlocks(text, patterns = null) {
    return analysis(text, collectDocumentSpans(text, patterns));
}

/** The whole text is ONE table; null otherwise. */
export function analyzeStructured(text, patterns = null) {
    return detectStructured(text) ? analyzeStructuredBlocks(text, patterns) : null;
}

/** The whole text is JSON with something recognisable in it; null otherwise. */
export function analyzeJson(text, patterns = null) {
    return text ? analysis(text, jsonSpans(text, patterns)) : null;
}
