const test = require('node:test');
const assert = require('node:assert/strict');
const { createPostListQuery } = require('./postListQuery');

test('count and page queries share the language filter and pagination totals', async () => {
  const calls = [];
  const pool = {
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.includes('COUNT(*)')) {
        return [[{ total: 3 }]];
      }
      return [[{ id: 8, language: 'en' }]];
    },
  };
  const queryPostList = createPostListQuery({
    getPool: () => pool,
    buildMixedFeed: (rows) => rows,
  });

  const result = await queryPostList({
    fixedWhere: "p.status = 'approved'",
    filters: { language: 'en', hasPaging: true, page: 2, limit: 1 },
    selectFields: 'p.id, p.language AS language',
  });

  assert.match(calls[0].sql, /p\.language = \?/);
  assert.match(calls[1].sql, /p\.language = \?/);
  const countWhere = calls[0].sql.split('WHERE ')[1].trim();
  const pageWhere = calls[1].sql.split('WHERE ')[1].split('ORDER BY')[0].trim();
  assert.equal(countWhere, pageWhere);
  assert.deepEqual(calls[0].params, ['en']);
  assert.deepEqual(calls[1].params, ['en', 1, 1]);
  assert.equal(result.total, 3);
  assert.equal(result.page, 2);
  assert.equal(result.limit, 1);
  assert.deepEqual(result.rows, [{ id: 8, language: 'en' }]);
});
