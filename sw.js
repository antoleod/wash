/**
 * Offline support. Network first, so a new deploy (and its detection fixes) reaches
 * everyone at once; the cache only answers when there is no connection.
 * Change VERSION when the file list below changes.
 */
const PREFIX  = 'wash-';
const VERSION = 'v2';
const CACHE   = PREFIX + VERSION;

// Everything the app needs. tests/sw.test.js fails if a module is missing here.
const PRECACHE = [
    './',
    './index.html',
    './manifest.webmanifest',
    './favicon.ico',
    './src/assets/favicon.svg',
    './src/config/config.js',
    './src/data/entities.json',
    './src/data/patterns.js',
    './src/data/i18n/en.json',
    './src/data/i18n/es.json',
    './src/data/i18n/fr.json',
    './src/data/i18n/nl.json',
    './src/scripts/app.js',
    './src/scripts/corrections.js',
    './src/scripts/detector.js',
    './src/scripts/entityScanner.js',
    './src/scripts/i18n.js',
    './src/scripts/labels.js',
    './src/scripts/matcher.js',
    './src/scripts/privacy.js',
    './src/scripts/report.js',
    './src/scripts/sanitize.js',
    './src/scripts/scoring.js',
    './src/scripts/textStore.js',
    './src/scripts/ui.js',
    './src/scripts/utils.js',
    './src/scripts/validators.js',
    './src/styles/themes.css',
    './src/styles/main.css',
    './src/styles/components.css',
    './src/styles/saas.css',
];

self.addEventListener('install', e => {
    e.waitUntil(
        caches.open(CACHE)
            .then(c => c.addAll(PRECACHE.map(url => new Request(url, { cache: 'reload' }))))
            .then(() => self.skipWaiting())
    );
});

self.addEventListener('activate', e => {
    // The origin is shared with other apps: only delete our own old caches.
    e.waitUntil((async () => {
        const old = (await caches.keys()).filter(k => k.startsWith(PREFIX) && k !== CACHE);
        await Promise.all(old.map(k => caches.delete(k)));
        await self.clients.claim();
        // v1 was cache-first and may have just served a mix of old and new modules,
        // which leaves the page dead: load it again, once, now from the network.
        if (old.includes('wash-v1')) {
            const pages = await self.clients.matchAll({ type: 'window' });
            // Not awaited: the navigation itself waits for this activation to finish.
            for (const page of pages) page.navigate(page.url).catch(() => { /* closed meanwhile */ });
        }
    })());
});

self.addEventListener('fetch', e => {
    const { request } = e;
    // Only our own folder: the rest of the domain belongs to other apps.
    if (request.method !== 'GET' || !request.url.startsWith(self.registration.scope)) return;
    e.respondWith(fromNetwork(request).catch(() => fromCache(request)));
});

async function fromNetwork(request) {
    const res = await fetch(request);
    if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(request, copy)).catch(() => { /* quota */ });
    }
    return res;
}

async function fromCache(request) {
    const cache = await caches.open(CACHE);
    const hit = await cache.match(request, { ignoreSearch: true })
        || (request.mode === 'navigate' && await cache.match('./index.html'));
    return hit || Response.error();
}
