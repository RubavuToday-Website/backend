const test = require('node:test');
const assert = require('node:assert/strict');
const {
  PUBLIC_POST_SELECT_FIELDS,
  buildPublicPostsCacheKey,
  createPublicPostsHandler,
  parsePublicArticleLanguage,
} = require('./publicPostsFeed');

function createHarness() {
  const records = [
    { id: 1, language: 'en', category: 'News' },
    { id: 2, language: 'rw', category: 'News' },
    { id: 3, language: 'en', category: 'Sports' },
    { id: 4, language: 'rw', category: 'Sports' },
  ];
  const cache = new Map();
  const cacheKeys = [];
  const queries = [];
  const handler = createPublicPostsHandler({
    parsePostListFilters(req) {
      return {
        hasPaging: req.query.page !== undefined,
        page: Math.max(Number(req.query.page) || 1, 1),
        limit: Math.max(Number(req.query.limit) || 2, 1),
        category: req.query.category || '',
      };
    },
    addMaxRowsFilter(filters) {
      return { ...filters, publicFeed: true, maxRows: 100 };
    },
    async queryPostList({ filters, selectFields }) {
      queries.push({ filters, selectFields });
      const matching = records.filter((post) =>
        post.language === filters.language &&
        (!filters.category || post.category === filters.category)
      );
      if (filters.hasPaging) {
        const start = (filters.page - 1) * filters.limit;
        return {
          rows: matching.slice(start, start + filters.limit),
          total: matching.length,
          page: filters.page,
          limit: filters.limit,
        };
      }
      return { rows: matching, total: matching.length };
    },
    async attachPostAuthors(posts) {
      return posts;
    },
    async withCache(key, _ttl, loader) {
      cacheKeys.push(key);
      if (!cache.has(key)) {
        cache.set(key, await loader());
      }
      return cache.get(key);
    },
    cacheTtl: 30,
    setPublicCacheHeaders() {},
    logger: { error() {} },
  });

  return { handler, cacheKeys, queries };
}

function createResponse() {
  return {
    statusCode: 200,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
}

test('English requests return only English posts with language metadata', async () => {
  const { handler, queries } = createHarness();
  const res = createResponse();

  await handler({ query: { language: 'en', feedVersion: '2' } }, res);

  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body.map((post) => post.language), ['en', 'en']);
  assert.match(queries[0].selectFields, /p\.language AS language/);
});

test('Kinyarwanda requests return only Kinyarwanda posts', async () => {
  const { handler } = createHarness();
  const res = createResponse();

  await handler({ query: { language: 'rw', feedVersion: '2' } }, res);

  assert.deepEqual(res.body.map((post) => post.language), ['rw', 'rw']);
});

test('language pagination preserves the filtered total and page metadata', async () => {
  const { handler } = createHarness();
  const res = createResponse();

  await handler({
    query: { language: 'en', page: '2', limit: '1', feedVersion: '2' },
  }, res);

  assert.equal(res.body.total, 2);
  assert.equal(res.body.page, 2);
  assert.equal(res.body.pageCount, 2);
  assert.deepEqual(res.body.posts.map((post) => post.language), ['en']);
});

test('feed cache entries separate languages and request versions', async () => {
  const { handler, cacheKeys } = createHarness();
  const enResponse = createResponse();
  const rwResponse = createResponse();
  const versionOneResponse = createResponse();

  await handler({ query: { language: 'en', feedVersion: '2' } }, enResponse);
  await handler({ query: { language: 'rw', feedVersion: '2' } }, rwResponse);
  await handler({ query: { language: 'en' } }, versionOneResponse);

  assert.equal(new Set(cacheKeys).size, 3);
  assert.notDeepEqual(enResponse.body, rwResponse.body);
  assert.equal(buildPublicPostsCacheKey(
    {
      language: 'en',
      hasPaging: true,
      page: 1,
      limit: 10,
      category: 'News',
      search: 'election',
      author: 'Reporter',
      from: '2026-01-01',
      to: '2026-01-31',
    },
    '2'
  ) === buildPublicPostsCacheKey(
    {
      language: 'rw',
      hasPaging: true,
      page: 1,
      limit: 10,
      category: 'News',
      search: 'election',
      author: 'Reporter',
      from: '2026-01-01',
      to: '2026-01-31',
    },
    '2'
  ), false);
  assert.notEqual(
    buildPublicPostsCacheKey(
      { language: 'en', hasPaging: true, page: 1, limit: 10 },
      '2'
    ),
    buildPublicPostsCacheKey(
      { language: 'en', hasPaging: true, page: 2, limit: 10 },
      '2'
    )
  );
  assert.notEqual(
    buildPublicPostsCacheKey(
      { language: 'en', hasPaging: true, page: 1, limit: 10, category: 'News' },
      '2'
    ),
    buildPublicPostsCacheKey(
      { language: 'en', hasPaging: true, page: 1, limit: 10, category: 'Sports' },
      '2'
    )
  );
});

test('unsupported language values are rejected instead of returning mixed posts', async () => {
  const { handler, queries } = createHarness();
  const res = createResponse();

  await handler({ query: { language: 'fr' } }, res);

  assert.equal(res.statusCode, 400);
  assert.deepEqual(queries, []);
});

test('an omitted language retains the Kinyarwanda default', () => {
  assert.deepEqual(parsePublicArticleLanguage(undefined), { language: 'rw' });
  assert.match(PUBLIC_POST_SELECT_FIELDS, /p\.language AS language/);
});
