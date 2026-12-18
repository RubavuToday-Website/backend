const { createDatabasePool } = require('./database/db');

(async () => {
  let pool;

  try {
    pool = await createDatabasePool();

    const [a] = await pool.query(`
      SELECT
        COUNT(*) AS total_posts,
        COUNT(DISTINCT slug) AS distinct_slugs,
        SUM(slug IS NULL OR TRIM(slug) = '') AS missing_slugs
      FROM posts
    `);

    const [b] = await pool.query(`
      SELECT COUNT(*) AS duplicate_groups
      FROM (
        SELECT slug
        FROM posts
        WHERE slug IS NOT NULL AND TRIM(slug) <> ''
        GROUP BY slug
        HAVING COUNT(*) > 1
      ) d
    `);

    console.table(a);
    console.table(b);
  } catch (e) {
    console.error(e.code, e.message);
  } finally {
    if (pool) await pool.end();
  }
})();