/**
 * textStore.js — The only place that writes the user's ORIGINAL texts to the device:
 * the draft being typed and the history of washed texts.
 *
 * Off unless the user turns it on. While off, every write is ignored and anything
 * found from earlier versions (which saved without asking) is deleted on load.
 */

import { CONFIG } from '../config/config.js';
import { storage } from './utils.js';

const { HISTORY, HISTORY_ON, INPUT_TEXT } = CONFIG.STORAGE;

export const textStore = {
    isOn: () => storage.get(HISTORY_ON) === '1',

    /** Call once on start, before reading anything. */
    init() { if (!this.isOn()) this.forget(); },

    setOn(on) {
        if (on) { storage.set(HISTORY_ON, '1'); return; }
        storage.remove(HISTORY_ON);
        this.forget();
    },

    forget() {
        storage.remove(HISTORY);
        storage.remove(INPUT_TEXT);
    },

    saveDraft(text)      { if (this.isOn()) storage.set(INPUT_TEXT, text); },
    loadDraft()          { return this.isOn() ? storage.get(INPUT_TEXT) || '' : ''; },
    forgetDraft()        { storage.remove(INPUT_TEXT); },

    saveHistory(entries) { if (this.isOn()) storage.setJSON(HISTORY, entries.slice(0, CONFIG.MAX_HISTORY_ITEMS)); },
    loadHistory() {
        const saved = this.isOn() ? storage.getJSON(HISTORY) : null;
        return Array.isArray(saved) ? saved.slice(0, CONFIG.MAX_HISTORY_ITEMS) : [];
    },
    forgetHistory()      { storage.remove(HISTORY); },
};
