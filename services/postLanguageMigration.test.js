const test = require('node:test');
const assert = require('node:assert/strict');
const {
  applyLanguageUpdates,
  ensureLanguageColumn,
  ensureLanguageIndex,
  migratePostsLanguage,
  planLanguageUpdates,
} = require('./postLanguageMigration');

const englishBody = [
  'The government announced a new education program during a meeting.',
  'Officials said the project will support families and services across the district.',
  'The minister said the national policy will improve schools and public health.',
].join(' ');

const kinyarwandaBody = [
  'Abaturage bo mu karere bavuga ko uburezi n’ubuzima bigomba kunozwa.',
  'Umuyobozi w’akarere yatangaje ko ubuyobozi buzashyigikira abaturage.',
  'Abanyamakuru bavuze ko iki gihugu gikomeje gutera imbere muri uyu mwaka.',
].join(' ');

test('language migration only backfills reliable body evidence', () => {
  const plan = planLanguageUpdates([
    { id: 1, title: 'English headline only', description: 'English headline only' },
    { id: 2, description: englishBody },
    { id: 3, description: kinyarwandaBody },
  ]);

  assert.deepEqual(plan.updates, [
    { id: 2, language: 'en' },
    { id: 3, language: 'rw' },
  ]);
  assert.deepEqual(plan.manualReviewIds, [1]);
  assert.equal(plan.counts.unknown, 1);
});

test('existing values are never overwritten and conflicts are flagged', () => {
  const plan = planLanguageUpdates([
    { id: 4, language: 'en', description: kinyarwandaBody },
    { id: 5, language: 'rw', description: englishBody },
    { id: 6, language: 'fr', description: englishBody },
  ]);

  assert.deepEqual(plan.updates, []);
  assert.deepEqual(plan.manualReviewIds, [4, 5, 6]);
  assert.equal(plan.counts.existingEn, 1);
  assert.equal(plan.counts.existingRw, 1);
  assert.equal(plan.counts.conflicting, 2);
  assert.equal(plan.counts.invalid, 1);
});

test('adding the language column is idempotent and uses NULL for legacy rows', async () => {
  let exists = false;
  const statements = [];
  const pool = {
    async query(sql) {
      statements.push(sql);
      if (sql.includes('information_schema.COLUMNS')) {
        return [[{ total: exists ? 1 : 0 }]];
      }
      if (sql.startsWith('ALTER TABLE')) {
        exists = true;
        return [{ affectedRows: 0 }];
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
  };

  const first = await ensureLanguageColumn(pool, { execute: true, log() {} });
  const second = await ensureLanguageColumn(pool, { execute: true, log() {} });

  assert.deepEqual(first, { hasLanguage: true, added: true });
  assert.deepEqual(second, { hasLanguage: true, added: false });
  assert.equal(statements.filter((sql) => sql.startsWith('ALTER TABLE')).length, 1);
  assert.match(statements.find((sql) => sql.startsWith('ALTER TABLE')), /VARCHAR\(2\) NULL DEFAULT NULL/);
});

test('backfill updates only still-unclassified rows', async () => {
  let updateSql = '';
  let updateParams = [];
  const pool = {
    async query(sql, params) {
      updateSql = sql;
      updateParams = params;
      return [{ affectedRows: 1 }];
    },
  };

  const affected = await applyLanguageUpdates(pool, [
    { id: 10, language: 'en' },
  ]);

  assert.equal(affected, 1);
  assert.match(updateSql, /WHERE language IS NULL/);
  assert.deepEqual(updateParams, [10, 'en', 10]);
});

test('language index creation is idempotent', async () => {
  let indexExists = false;
  const statements = [];
  const pool = {
    async query(sql) {
      statements.push(sql);
      if (sql.includes('information_schema.STATISTICS')) {
        return [[{ total: indexExists ? 1 : 0 }]];
      }
      if (sql.startsWith('CREATE INDEX')) {
        indexExists = true;
        return [{ affectedRows: 0 }];
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
  };

  assert.equal(await ensureLanguageIndex(pool, { execute: true, log() {} }), true);
  assert.equal(await ensureLanguageIndex(pool, { execute: true, log() {} }), false);
  assert.equal(statements.filter((sql) => sql.startsWith('CREATE INDEX')).length, 1);
});

test('running the migration twice preserves data and only backfills once', async () => {
  let languageExists = false;
  let indexExists = false;
  const posts = [{ id: 20, language: null, description: englishBody }];
  const statements = [];
  const pool = {
    async query(sql, params = []) {
      statements.push(sql);
      if (sql.includes('information_schema.COLUMNS')) {
        return [[{ total: languageExists ? 1 : 0 }]];
      }
      if (sql.includes('information_schema.STATISTICS')) {
        return [[{ total: indexExists ? 1 : 0 }]];
      }
      if (sql.startsWith('ALTER TABLE posts ADD COLUMN language')) {
        languageExists = true;
        return [{ affectedRows: 0 }];
      }
      if (sql.startsWith('CREATE INDEX')) {
        indexExists = true;
        return [{ affectedRows: 0 }];
      }
      if (sql.startsWith('SELECT id, summary')) {
        return [posts.map((post) => ({ ...post }))];
      }
      if (sql.startsWith('UPDATE posts SET language')) {
        const id = params[0];
        const language = params[1];
        const post = posts.find((row) => row.id === id);
        const affectedRows = post && post.language === null ? 1 : 0;
        if (affectedRows) post.language = language;
        return [{ affectedRows }];
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
  };

  const first = await migratePostsLanguage({ pool, execute: true, log() {} });
  const second = await migratePostsLanguage({ pool, execute: true, log() {} });

  assert.equal(first.addedColumn, true);
  assert.equal(first.addedIndex, true);
  assert.equal(first.affectedRows, 1);
  assert.equal(second.addedColumn, false);
  assert.equal(second.addedIndex, false);
  assert.equal(second.affectedRows, 0);
  assert.equal(posts[0].language, 'en');
  assert.equal(statements.filter((sql) => sql.startsWith('ALTER TABLE')).length, 1);
  assert.equal(statements.filter((sql) => sql.startsWith('CREATE INDEX')).length, 1);
});

test('dry run performs reads only', async () => {
  const statements = [];
  const pool = {
    async query(sql) {
      statements.push(sql);
      if (sql.includes('information_schema.COLUMNS')) {
        return [[{ total: 0 }]];
      }
      if (sql.startsWith('SELECT id, summary')) {
        return [[{ id: 21, description: englishBody }]];
      }
      if (/^(ALTER|CREATE|UPDATE|DELETE|INSERT|DROP)\b/i.test(sql.trim())) {
        throw new Error(`Dry run attempted a write: ${sql}`);
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
  };

  const result = await migratePostsLanguage({ pool, execute: false, log() {} });

  assert.equal(result.updates.length, 1);
  assert.equal(result.updates[0].language, 'en');
  assert.equal(result.affectedRows, 0);
  assert.ok(statements.every((sql) => sql.trim().startsWith('SELECT')));
});
