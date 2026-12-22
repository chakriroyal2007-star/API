import { DatabaseSync } from 'node:sqlite';

export class Store {
  constructor(file = ':memory:') {
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated INT NOT NULL);
      CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, event TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS journal_kind ON journal(kind, id);
    `);
  }
  get(key, fallback) {
    const row = this.db.prepare('SELECT value FROM state WHERE key = ?').get(key);
    return row ? JSON.parse(row.value) : fallback;
  }
  set(key, value) {
    this.db.prepare('INSERT OR REPLACE INTO state VALUES (?, ?, ?)').run(key, JSON.stringify(value), Date.now());
  }
  remove(key) {
    this.db.prepare('DELETE FROM state WHERE key = ?').run(key);
  }
  list(prefix) {
    return this.db.prepare('SELECT key, value FROM state WHERE key LIKE ?').all(prefix + '%')
      .map(row => [row.key, JSON.parse(row.value)]);
  }
  trim(prefix, age) {
    this.db.prepare('DELETE FROM state WHERE key LIKE ? AND updated < ?').run(prefix + '%', Date.now() - age);
  }
  log(kind, event) {
    const { lastInsertRowid } = this.db.prepare('INSERT INTO journal(kind, event) VALUES (?, ?)').run(kind, JSON.stringify(event));
    this.db.prepare('DELETE FROM journal WHERE kind = ? AND id <= (SELECT id FROM journal WHERE kind = ? ORDER BY id DESC LIMIT 1 OFFSET 1999)')
      .run(kind, kind);
    return Number(lastInsertRowid);
  }
  recent(kind, limit = 100) {
    return this.db.prepare('SELECT id, event FROM journal WHERE kind = ? ORDER BY id DESC LIMIT ?').all(kind, limit)
      .map(row => ({ id: row.id, ...JSON.parse(row.event) }));
  }
}
