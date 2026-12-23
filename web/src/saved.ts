/** Reads a saved choice. A missing, blocked or damaged value gives null. */
export function readSaved(key: string, storage: () => Storage = () => localStorage): unknown {
  try {
    return JSON.parse(storage().getItem(key) ?? "null");
  } catch {
    return null;
  }
}

/** Saves a choice. If storage is blocked, the choice lasts until the page closes. */
export function save(key: string, value: unknown, storage: () => Storage = () => localStorage) {
  try {
    storage().setItem(key, JSON.stringify(value));
  } catch {
    // See above.
  }
}
