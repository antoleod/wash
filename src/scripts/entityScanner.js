/**
 * entityScanner.js — Dictionary-based PII detection.
 *
 * Complements the regex engine (patterns.js) with fast Set lookups against
 * src/data/entities.json. Adding a new name, city or term requires only
 * editing the JSON — no regex knowledge needed.
 *
 * Detection layers:
 *   1. Word scan   — given names, surnames, cities, countries (Set, O(1))
 *   2. Extension   — a name absorbs the whole surname ("Jean-Pierre Van den Berghe")
 *   3. Context     — titles ("Sra. García") and introductions ("me llamo …")
 *   4. DOB prose   — "Nací el 14 de septiembre de 1985" (regex from months)
 *   5. Employee ID — "EMP-45821" (regex from prefix list)
 *   6. Job title   — "soy médico" / "je suis infirmier" (context + title Set)
 *   7. Medical     — "padezco diabetes" / "I have cancer" (context + term Set)
 */

const BASE_PATH = 'src/data/entities.json';

// ── Module state ─────────────────────────────────────────────────────────────

let _ready      = false;
let _nameSet    = new Set();
let _citySet    = new Set();
let _countrySet = new Set();
let _lastNameSet = new Set();
let _honorificSet = new Set();
let _jobSet     = new Set();
let _medSet     = new Set();
let _dobRe      = null;
let _empRe      = null;
let _jobRe      = null;
let _medRe      = null;
let _phraseRe   = null;          // multi-word places and surnames
const _phrases  = new Map();     // 'den haag' → [token, label, id]

// ── Bootstrap ─────────────────────────────────────────────────────────────────

export async function initEntityScanner(basePath = BASE_PATH) {
    if (_ready) return;
    try {
        let e;
        if (typeof window === 'undefined') {
            // Node.js (tests) — fetch doesn't resolve relative paths, use fs
            const { readFile } = await import('node:fs/promises');
            const { resolve } = await import('node:path');
            e = JSON.parse(await readFile(resolve(basePath), 'utf-8'));
        } else {
            const res = await fetch(basePath);
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            e = await res.json();
        }

        // ── Given names ───────────────────────────────────────────────────────
        for (const names of Object.values(e.given_names || {})) {
            for (const n of names) _nameSet.add(n.toLowerCase());
        }

        // Multi-word entries ("De Jong", "Buenos Aires") cannot live in a word Set:
        // storing only the first word would flag every "De" or "Van".
        const load = (groups, set, kind) => {
            for (const v of Object.values(groups || {}).flat()) {
                if (v.includes(' ')) _phrases.set(v.toLowerCase(), kind);
                else set.add(v.toLowerCase());
            }
        };
        load(e.last_names, _lastNameSet, ['APELLIDO', 'Apellido', 'entity_lastname']);
        load(e.cities,     _citySet,     ['CIUDAD', 'Ciudad', 'entity_city']);
        load(e.countries,  _countrySet,  ['PAIS', 'País', 'entity_country']);
        if (_phrases.size) {
            const alt = [..._phrases.keys()].map(v =>
                v.split(' ').map(w => `[${w[0]}${w[0].toUpperCase()}]${w.slice(1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`).join('[ \\t]+'));
            _phraseRe = new RegExp(`(?<![\\p{L}])(?:${alt.join('|')})(?![\\p{L}])`, 'gu');
        }

        // ── Honorifics ────────────────────────────────────────────────────────
        for (const h of Object.values(e.honorifics || {}).flat()) {
            _honorificSet.add(h.toLowerCase().replace(/\.$/, ''));
        }

        // ── Job titles ────────────────────────────────────────────────────────
        for (const titles of Object.values(e.job_titles || {})) {
            for (const t of titles) _jobSet.add(t.toLowerCase());
        }

        // ── Medical terms ─────────────────────────────────────────────────────
        for (const terms of Object.values(e.medical_terms || {})) {
            for (const t of terms) {
                if (!t.includes(' ')) _medSet.add(t.toLowerCase());
            }
        }

        // ── DOB regex (built from months lists) ───────────────────────────────
        const allMonths = [...new Set(Object.values(e.months || {}).flat())].join('|');
        if (allMonths) {
            _dobRe = new RegExp(
                `\\b(?:nac[íi](?:do|da)?|née?|born(?:\\s+on)?)` +
                `(?:\\s+(?:el|le|on))?\\s+` +
                `(\\d{1,2})` +
                `(?:\\s+(?:de|van|of))?\\s+` +
                `(${allMonths})` +
                `(?:\\s+(?:de|van|of))?\\s+` +
                `(\\d{4})\\b`,
                'gi'
            );
        }

        // ── Employee ID regex (built from prefix list) ────────────────────────
        const prefixAlt = (e.employee_id_prefixes || []).join('|');
        if (prefixAlt) {
            _empRe = new RegExp(
                `(?<![\\p{L}\\p{N}])(?:n[uú]mero|num\\.?|n[°º]\\.?|id|badge|empleado|employee|employe|werknemer)` +
                `(?:\\s+(?:de\\s+)?(?:empleado|employee|employe|werknemer|mitarbeiter))?` +
                `(?:\\s*:\\s*|\\s+)(?=[A-Z\\-_]*\\d)([A-Z0-9][A-Z0-9\\-_]{2,15})(?![A-Z0-9])` +
                `|\\b(?:${prefixAlt})[\\-_]\\d{3,8}\\b`,
                'giu'
            );
        }

        // ── Job title context regex ───────────────────────────────────────────
        // "soy médico" / "trabajo como enfermera" / "je suis avocat"
        // / "I am a doctor" / "ik ben verpleegkundige"
        if (_jobSet.size) {
            const jobAlt = [..._jobSet].join('|');
            _jobRe = new RegExp(
                `\\b(?:soy|trabajo(?:\\s+como)?|ejer[zc]o\\s+(?:de|como)|` +
                `je\\s+suis|travaille\\s+(?:comme|en\\s+tant\\s+que)|` +
                `ik\\s+ben|werk\\s+als|` +
                `I\\s+(?:am|work\\s+as)\\s+a?n?)\\s+` +
                `(${jobAlt})\\b`,
                'gi'
            );
        }

        // ── Medical context regex ─────────────────────────────────────────────
        // "padezco diabetes" / "I have cancer" / "je souffre de dépression"
        if (_medSet.size) {
            const medAlt = [..._medSet].join('|');
            _medRe = new RegExp(
                `\\b(?:padezco(?:\\s+de)?|tengo|sufro(?:\\s+de)?|` +
                `diagnosticado(?:\\s+(?:con|de))?|` +
                `I\\s+(?:have|suffer\\s+from|was\\s+diagnosed\\s+with)|` +
                `je\\s+souffre\\s+de|atteint(?:e)?\\s+de|diagnostiqu[eé](?:e)?\\s+(?:avec|de)|` +
                `ik\\s+heb|lijd\\s+aan|gediagnosticeerd\\s+met)\\s+` +
                `(${medAlt})\\b`,
                'gi'
            );
        }

        _ready = true;
    } catch (err) {
        console.warn('[entityScanner] failed to load entities.json:', err.message);
    }
}

export function isEntityScannerReady() { return _ready; }

// ── People ────────────────────────────────────────────────────────────────────

// A capitalised word, hyphens and inner apostrophes included: Marie, DUPONT,
// Jean-Pierre, O'Brien, Thompson-Clarke.
const WORD_RE = /(?<![\p{L}\p{N}_@.\-])\p{Lu}[\p{L}\p{M}]*(?:['’\-]\p{L}[\p{L}\p{M}]*)*/gu;

// Lowercase links inside a surname: "María del Carmen", "Van den Berghe".
const PARTICLES = new Set(['de', 'del', 'la', 'las', 'los', 'van', 'von', 'den', 'der', 'ter', 'ten',
    'da', 'di', 'dos', 'du', 'le', 'el', 'al', 'ben', 'bin', 'mc', 'st']);

// Capitalised words that follow a name without being part of it.
const NOT_SURNAME = new Set(['bic', 'swift', 'iban', 'dni', 'nie', 'nif', 'nif/dni', 'tel', 'tél', 'gsm', 'cvv',
    'cvc', 'ssn', 'bsn', 'email', 'mail', 'id', 'url', 'ip', 'tva', 'btw', 'vat', 'nir', 'rrn',
    'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']);

// Given names that are also everyday words: alone they need a surname next to them.
const AMBIGUOUS_NAMES = new Set(['grant', 'chase', 'mark', 'dean', 'drew', 'hunter', 'lance', 'mason', 'mercedes',
    'esperanza', 'dolores', 'concha', 'consuelo', 'amparo', 'pilar', 'gloria', 'alba', 'blanca', 'pau', 'jade',
    'manon', 'tom', 'rose', 'may', 'will', 'grace', 'hope', 'joy', 'faith', 'bill', 'aria', 'harper', 'austin']);

// Surnames that are also everyday words: only counted next to a name or a title.
const AMBIGUOUS_SURNAMES = new Set(['moreno', 'blanco', 'delgado', 'rubio', 'iglesias', 'santos', 'castillo', 'cortés',
    'cruz', 'flores', 'león', 'reyes', 'fuentes', 'campos', 'santiago', 'hidalgo', 'pascual', 'peña', 'ríos', 'pino',
    'herrero', 'mora', 'caballero', 'palacios', 'guerrero', 'cano', 'calvo', 'romero', 'prieto', 'montero', 'medina',
    'petit', 'roux', 'fontaine', 'mercier', 'blanc', 'chevalier', 'legrand', 'marchand', 'masson', 'renard', 'noel',
    'rey', 'lacroix', 'barbier', 'leblanc', 'brun', 'baron', 'boulanger', 'marie', 'bonnet',
    'bakker', 'bos', 'post', 'visser', 'dekker', 'brouwer', 'mulder', 'smit', 'puts', 'cools', 'meijer',
    'brown', 'taylor', 'walker', 'wood', 'white', 'hall', 'turner', 'moore', 'ward', 'cooper', 'king', 'green', 'baker',
    'carter', 'hill', 'parker', 'price', 'bell', 'young', 'bailey', 'cox', 'gray', 'knight', 'cook', 'reed', 'butler', 'miles']);

// Towns that are also everyday words: need "in/à/en…" or a postal code before them.
const AMBIGUOUS_CITIES = new Set(['nice', 'tours', 'bath', 'reading', 'split', 'mobile', 'orange', 'lens', 'mons',
    'león', 'valencia', 'mérida', 'santiago', 'boom', 'temse', 'goes', 'best', 'sale', 'deal']);

const CITY_CONTEXT = /(?:^|[^\p{L}])(?:in|at|from|to|near|en|de|desde|hacia|à|a|vers|te|naar|uit|van|\d{4,5}|\d{4}[ \t]?[A-Z]{2})[ \t]+$/iu;

// What introduces a person whose name may not be in any dictionary.
const INTRO_RE = new RegExp(
    `(?<![\\p{L}])(?:` +
    `(?:me\\s+llamo|mi\\s+nombre\\s+es|a\\s+nombre\\s+de|je\\s+m['’]appelle|mon\\s+nom\\s+est|au\\s+nom\\s+de|` +
    `my\\s+name\\s+is|on\\s+behalf\\s+of|mijn\\s+naam\\s+is|ik\\s+heet|namens)\\s+` +
    `|(?:nombre|apellidos?|titular|nom|pr[ée]nom|titulaire|b[ée]n[ée]ficiaire|beneficiario|name|surname|first\\s+name|last\\s+name|` +
    `naam|voornaam|achternaam|paciente|patient|cliente?|klant|contacto?)[ \\t]*:[ \\t]*)`, 'giu');

function readWords(text) {
    const words = [];
    for (const m of text.matchAll(WORD_RE)) {
        let w = m[0], s = m.index;
        // "L'Espagne" → "Espagne", but O'Brien and D'Angelo are whole surnames.
        if (/^[LJCMNST]['’]\p{Lu}/u.test(w)) { w = w.slice(2); s += 2; }
        w = w.replace(/['’]s$/, '');                                 // "Oliver's" → "Oliver"
        words.push({ w, lc: w.toLowerCase(), s, e: s + w.length });
    }
    return words;
}

const isCaps = (w) => w.length > 1 && w === w.toUpperCase();
const isGivenName = (lc) => _nameSet.has(lc) || (lc.includes('-') && _nameSet.has(lc.split('-')[0]));

/**
 * Extends a person's name to the right from word `i`: following capitalised words,
 * initials and particles on the same line. Returns the index of the last word.
 */
function extendRight(text, words, i, max = 4) {
    let last = i;
    for (let j = i + 1; j < words.length && last - i < max; j++) {
        const gap = text.slice(words[last].e, words[j].s);
        if (!/^\.?[ \t\u00a0]/.test(gap)) break;
        const links = gap.replace(/^\./, '').trim().toLowerCase().split(/[ \t]+/).filter(Boolean);
        if (links.length > 3 || links.some(l => !PARTICLES.has(l))) break;
        // "Marie. Bonjour" ends a sentence; "J. Smith" is an initial.
        if (gap[0] === '.' && words[last].w.length > 1) break;
        if (NOT_SURNAME.has(words[j].lc)) break;
        last = j;
    }
    return last;
}

/** Is the word right before surname `i` a first name the dictionary lacks? (mid-sentence capital) */
function unknownGivenName(text, words, i) {
    const p = words[i - 1];
    if (!p || !/^(?:[ \t]+(?:de[ \t]+)?)$/.test(text.slice(p.e, words[i].s))) return false;
    if (isCaps(p.w) || _honorificSet.has(p.lc) || PARTICLES.has(p.lc) || _citySet.has(p.lc)) return false;
    return /[\p{L},:(][ \t]+$/u.test(text.slice(0, p.s));      // not the first word of a sentence
}

/** People and places found by dictionary, title or introduction. */
function scanPeopleAndPlaces(text, out) {
    const words = readWords(text);
    const intro = new Set();
    for (const m of text.matchAll(INTRO_RE)) intro.add(m.index + m[0].length);

    const person = (from, to, token, label, id) =>
        out.push(hit(words[from].s, words[to].e, text.slice(words[from].s, words[to].e), token, 'pii', label, id));

    for (let i = 0; i < words.length; i++) {
        const { w, lc, s, e } = words[i];
        const before = text.slice(Math.max(0, s - 24), s);

        // Title + surname: "Mr. Brown", "Madame Lambert", "la señora Fernández"
        const title = /(?:^|[^\p{L}])([\p{L}]{1,11})\.?[ \t\u00a0]{1,2}$/u.exec(before);
        if (title && _honorificSet.has(title[1].toLowerCase()) && !NOT_SURNAME.has(lc) && !_honorificSet.has(lc) &&
            !(title[1].length === 1 && title[1] !== 'M') && !(title[1] === 'me' || title[1] === 'm')) {
            const last = extendRight(text, words, i);
            const from = s - (title[0].length - title[0].search(/\p{L}/u));
            out.push(hit(from, words[last].e, text.slice(from, words[last].e),
                'APELLIDO', 'pii', 'Apellido con tratamiento', 'entity_lastname'));
            i = last;
            continue;
        }

        if (intro.has(s) && !_honorificSet.has(lc)) {
            const last = extendRight(text, words, i);
            person(i, last, 'NOMBRE', 'Nombre (contexto)', 'entity_name');
            i = last;
            continue;
        }

        if (isGivenName(lc)) {
            const last = extendRight(text, words, i);
            // Surname first: "DUPONT Jean", "García López, Juan"
            let first = i;
            while (first > 0 && i - first < 2) {
                const p = words[first - 1];
                const gap = text.slice(p.e, words[first].s);
                const known = _lastNameSet.has(p.lc) || (isCaps(p.w) && !isCaps(w) && p.w.length > 2 && !NOT_SURNAME.has(p.lc));
                if (!/^,?[ \t\u00a0]$/.test(gap) || !known || _honorificSet.has(p.lc)) break;
                first--;
            }
            if (!AMBIGUOUS_NAMES.has(lc) || last > i || first < i) {
                person(first, last, 'NOMBRE', last > i || first < i ? 'Nombre completo' : 'Nombre', 'entity_name');
                i = last;
                continue;
            }
        }

        if (_citySet.has(lc) || _countrySet.has(lc)) {
            const ctx = CITY_CONTEXT.test(before);
            if (_citySet.has(lc) && (ctx || !AMBIGUOUS_CITIES.has(lc))) {
                const zip = /(?<![\p{N}\p{L}.,\-\/])\d{4,5}[ \t]+$/u.exec(before);
                if (zip) out.push(hit(s - zip[0].length, s, zip[0], 'CODIGO_POSTAL', 'pii', 'Código postal', 'entity_postal'));
                out.push(hit(s, e, w, 'CIUDAD', 'pii', 'Ciudad', 'entity_city'));
                continue;
            }
            if (_countrySet.has(lc)) { out.push(hit(s, e, w, 'PAIS', 'pii', 'País', 'entity_country')); continue; }
        }

        if (_lastNameSet.has(lc) && !AMBIGUOUS_SURNAMES.has(lc) && w.length > 2) {
            const last = extendRight(text, words, i, 2);
            const first = unknownGivenName(text, words, i) ? i - 1 : i;
            person(first, last, first < i ? 'NOMBRE' : 'APELLIDO', first < i ? 'Nombre completo' : 'Apellido', first < i ? 'entity_name' : 'entity_lastname');
            i = last;
        }
    }

    if (_phraseRe) {
        for (const m of text.matchAll(_phraseRe)) {
            const kind = _phrases.get(m[0].toLowerCase());
            if (!kind || !/\p{Lu}/u.test(m[0])) continue;       // "de vries" in lowercase prose stays
            const [token, label, id] = kind;
            let from = m.index;
            if (token === 'APELLIDO') {
                const at = words.findIndex(x => x.s >= m.index);
                if (at > 0 && unknownGivenName(text, words, at)) from = words[at - 1].s;
            }
            out.push(hit(from, m.index + m[0].length, text.slice(from, m.index + m[0].length), token, 'pii', label, id));
        }
    }
}

// ── Main scan ─────────────────────────────────────────────────────────────────

/**
 * Scan free text for named entities using the dictionaries and dynamic regexes.
 * Returns matches in the same shape as the regex engine for seamless merging.
 *
 * @param {string} text
 * @returns {Array<{start,end,text,token,type,label,name,id}>}
 */
export function scanEntities(text) {
    if (!_ready || !text) return [];

    const out = [];
    scanPeopleAndPlaces(text, out);

    const contextual = [
        [_dobRe, 'FECHA_NACIMIENTO', 'Fecha de nacimiento', 'entity_dob'],
        [_empRe, 'NUM_EMPLEADO', 'Nº de empleado', 'entity_emp_id'],
        [_jobRe, 'PROFESION', 'Profesión', 'entity_job'],
        [_medRe, 'DATO_SALUD', 'Dato de salud', 'entity_medical'],
    ];
    for (const [re, token, label, id] of contextual) {
        if (!re) continue;
        for (const m of text.matchAll(re)) {
            out.push(hit(m.index, m.index + m[0].length, m[0], token, 'pii', label, id));
        }
    }
    return out;
}

// ── Helper ────────────────────────────────────────────────────────────────────

function hit(start, end, text, token, type, label, id) {
    return { start, end, text, token, type, label, name: label, id };
}

// In Node.js (test runner) app.js never runs, so auto-init here via top-level await.
// In the browser this branch is skipped; app.js calls initEntityScanner() explicitly.
if (typeof window === 'undefined') {
    await initEntityScanner();
}
