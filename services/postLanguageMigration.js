const {
  normalizeArticleLanguage,
  classifyPostLanguage,
} = require('./articleLanguage');

async function columnExists(pool) {
  const [rows] = await pool.query(
    `SELECT COUNT(*) AS total
     FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'posts' AND COLUMN_NAME = 'language'`
  );
  return Number(rows[0]?.total || 0) > 0;
}

async function ensureLanguageColumn(pool, { execute = false, log = console.log } = {}) {
  if (await columnExists(pool)) {
    return { hasLanguage: true, added: false };
  }

  if (!execute) {
    log('[posts-language] DRY RUN: add posts.language VARCHAR(2) NULL DEFAULT NULL');
    return { hasLanguage: false, added: false };
  }

  await pool.query(
    'ALTER TABLE posts ADD COLUMN language VARCHAR(2) NULL DEFAULT NULL'
  );
  log('[posts-language] Added posts.language as nullable; existing rows remain unclassified.');
  return { hasLanguage: true, added: true };
}

async function ensureLanguageIndex(
  pool,
  { execute = false, hasLanguage = true, log = console.log } = {}
) {
  if (!hasLanguage) {
    log('[posts-language] Language index will be created after the column is added.');
    return false;
  }

  const [rows] = await pool.query(
    `SELECT COUNT(*) AS total
     FROM information_schema.STATISTICS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'posts'
       AND INDEX_NAME = 'idx_posts_status_language_created'`
  );
  if (Number(rows[0]?.total || 0) > 0) {
    return false;
  }

  if (!execute) {
    log('[posts-language] DRY RUN: create idx_posts_status_language_created');
    return false;
  }

  await pool.query(
    'CREATE INDEX idx_posts_status_language_created ON posts (status, language, createdDate, id)'
  );
  log('[posts-language] Created idx_posts_status_language_created.');
  return true;
}

function planLanguageUpdates(rows) {
  const updates = [];
  const manualReviewIds = [];
  const counts = {
    existingRw: 0,
    existingEn: 0,
    backfillRw: 0,
    backfillEn: 0,
    invalid: 0,
    conflicting: 0,
    unknown: 0,
  };

  rows.forEach((row) => {
    const rawLanguage = row.language;
    const current = normalizeArticleLanguage(rawLanguage, null);
    const hasStoredValue = rawLanguage !== null &&
      rawLanguage !== undefined &&
      String(rawLanguage).trim() !== '';

    if (current) {
      counts[current === 'rw' ? 'existingRw' : 'existingEn'] += 1;
      const classified = classifyPostLanguage(row);
      if (classified && classified !== current) {
        counts.conflicting += 1;
        manualReviewIds.push(row.id);
      }
      return;
    }

    if (hasStoredValue) {
      counts.invalid += 1;
      manualReviewIds.push(row.id);
      return;
    }

    const classified = classifyPostLanguage(row);
    if (!classified) {
      counts.unknown += 1;
      manualReviewIds.push(row.id);
      return;
    }

    updates.push({ id: row.id, language: classified });
    counts[classified === 'rw' ? 'backfillRw' : 'backfillEn'] += 1;
  });

  return { updates, manualReviewIds, counts };
}

async function applyLanguageUpdates(pool, updates, chunkSize = 100) {
  let affectedRows = 0;

  for (let index = 0; index < updates.length; index += chunkSize) {
    const group = updates.slice(index, index + chunkSize);
    if (!group.length) continue;

    const cases = group.map(() => 'WHEN ? THEN ?').join(' ');
    const ids = group.map((update) => update.id);
    const values = group.flatMap((update) => [update.id, update.language]);
    const [result] = await pool.query(
      `UPDATE posts SET language = CASE id ${cases} END
       WHERE language IS NULL AND id IN (${ids.map(() => '?').join(', ')})`,
      [...values, ...ids]
    );
    affectedRows += Number(result.affectedRows || 0);
  }

  return affectedRows;
}

async function migratePostsLanguage({ pool, execute = false, log = console.log }) {
  const column = await ensureLanguageColumn(pool, { execute, log });
  const addedIndex = await ensureLanguageIndex(pool, {
    execute,
    hasLanguage: column.hasLanguage,
    log,
  });
  const languageColumn = column.hasLanguage ? ', language' : '';
  const [rows] = await pool.query(
    `SELECT id, summary, description, seo_description, content_blocks${languageColumn} FROM posts`
  );
  const plan = planLanguageUpdates(rows);

  log(`[posts-language] Rows scanned: ${rows.length}`);
  log(`[posts-language] Existing RW preserved: ${plan.counts.existingRw}`);
  log(`[posts-language] Existing EN preserved: ${plan.counts.existingEn}`);
  log(`[posts-language] Reliable RW backfills: ${plan.counts.backfillRw}`);
  log(`[posts-language] Reliable EN backfills: ${plan.counts.backfillEn}`);
  log(`[posts-language] Invalid stored values: ${plan.counts.invalid}`);
  log(`[posts-language] Conflicting evidence: ${plan.counts.conflicting}`);
  log(`[posts-language] Manual review required: ${plan.manualReviewIds.length}`);

  if (plan.manualReviewIds.length) {
    log(`[posts-language] Manual review post IDs: ${plan.manualReviewIds.join(', ')}`);
  }

  if (!execute) {
    log('[posts-language] DRY RUN only. No schema or article rows were changed.');
    return { ...plan, addedColumn: false, addedIndex: false, affectedRows: 0 };
  }

  const affectedRows = await applyLanguageUpdates(pool, plan.updates);
  log(`[posts-language] Updated ${affectedRows} article rows.`);
  return {
    ...plan,
    addedColumn: column.added,
    addedIndex,
    affectedRows,
  };
}

module.exports = {
  columnExists,
  ensureLanguageColumn,
  ensureLanguageIndex,
  planLanguageUpdates,
  applyLanguageUpdates,
  migratePostsLanguage,
};
