const { createDatabasePool, closePool } = require('../database/db');
const {
  normalizeArticleLanguage,
  classifyPostLanguage,
} = require('../services/articleLanguage');

const execute = process.argv.includes('--execute');
const approved = String(process.env.ALLOW_POST_LANGUAGE_MIGRATION || '').toLowerCase() === 'true';

function chunk(list, size) {
  const result = [];
  for (let index = 0; index < list.length; index += size) {
    result.push(list.slice(index, index + size));
  }
  return result;
}

async function columnExists(pool, column) {
  const [rows] = await pool.query(
    `SELECT COUNT(*) AS total
     FROM information_schema.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'posts' AND COLUMN_NAME = ?`,
    [column]
  );
  return Number(rows[0]?.total || 0) > 0;
}

async function main() {
  if (execute && !approved) {
    throw new Error(
      'Set ALLOW_POST_LANGUAGE_MIGRATION=true and pass --execute only after approving the database change.'
    );
  }

  const pool = await createDatabasePool();

  try {
    const hasLanguage = await columnExists(pool, 'language');

    if (!hasLanguage) {
      if (!execute) {
        console.log('[posts-language] DRY RUN: add posts.language VARCHAR(2) NOT NULL DEFAULT rw');
      } else {
        await pool.query(
          'ALTER TABLE posts ADD COLUMN language VARCHAR(2) NOT NULL DEFAULT rw'
        );
        console.log('[posts-language] Added posts.language.');
      }
    } else {
      console.log('[posts-language] posts.language already exists.');
    }

    const [rows] = await pool.query(
      'SELECT id, title, summary, description, seo_description, content_blocks, language FROM posts'
    );

    const changes = [];
    let detectedRw = 0;
    let detectedEn = 0;
    let unknown = 0;

    rows.forEach((row) => {
      const current = normalizeArticleLanguage(row.language, 'rw');
      const classified = classifyPostLanguage(row);
      const detected = classified || 'rw';

      if (detected === 'rw') detectedRw += 1;
      if (detected === 'en') detectedEn += 1;
      if (!classified) unknown += 1;

      if (current !== detected) {
        changes.push({ id: row.id, from: current, to: detected, title: row.title });
      }
    });

    console.log(`[posts-language] Rows scanned: ${rows.length}`);
    console.log(`[posts-language] Kinyarwanda detected: ${detectedRw}`);
    console.log(`[posts-language] English detected: ${detectedEn}`);
    console.log(`[posts-language] Unknown fallback to rw: ${unknown}`);
    console.log(`[posts-language] Pending updates: ${changes.length}`);

    if (!execute) {
      console.log('[posts-language] DRY RUN only. No article rows were changed.');
      return;
    }

    for (const group of chunk(changes, 100)) {
      const cases = group.map(() => 'WHEN ? THEN ?').join(' ');
      const ids = group.map((change) => change.id);
      const values = group.flatMap((change) => [change.id, change.to]);
      await pool.query(
        `UPDATE posts SET language = CASE id ${cases} END WHERE id IN (${ids.map(() => '?').join(', ')})`,
        [...values, ...ids]
      );
    }

    console.log(`[posts-language] Updated ${changes.length} article rows.`);
  } finally {
    await closePool();
  }
}

main().catch((error) => {
  console.error(`[posts-language] ${error.message}`);
  process.exitCode = 1;
});
