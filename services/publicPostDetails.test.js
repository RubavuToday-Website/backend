const test = require('node:test');
const assert = require('node:assert/strict');
const {
  PUBLIC_POST_DETAIL_FIELDS,
  PUBLIC_POST_DETAIL_CACHE_VERSION,
  createPublicPostDetailHandlers,
} = require('./publicPostDetails');

const posts = [
  {
    id: 1016,
    slug: 'uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law',
    language: 'en',
    status: 'approved',
    views: 4,
  },
  { id: 28, slug: 'inkuru-y-ikinyarwanda', language: 'rw', status: 'approved', views: 7 },
];

function createHarness() {
  const cache = new Map();
  const cacheKeys = [];
  const queries = [];
  const pool = {
    async query(sql, values) {
      queries.push({ sql, values });
      const [identifier, language] = values;
      const key = sql.includes('WHERE slug = ?') ? 'slug' : 'id';
      const post = posts.find((item) =>
        String(item[key]) === String(identifier) &&
        item.language === language &&
        item.status === 'approved'
      );
      return [post ? [{ ...post }] : []];
    },
    async execute() {
      return [{ affectedRows: 1 }];
    },
  };
  const handlers = createPublicPostDetailHandlers({
    getPool: () => pool,
    async withCache(key, _ttl, loader) {
      cacheKeys.push(key);
      if (!cache.has(key)) cache.set(key, await loader());
      return cache.get(key);
    },
    cacheTtl: 600,
    async attachPostAuthors(rows) {
      return rows;
    },
    setPublicCacheHeaders() {},
    logger: { warn() {}, error() {} },
  });

  return { ...handlers, cacheKeys, queries };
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

test('ID detail endpoint returns the English database language', async () => {
  const { byId, queries } = createHarness();
  const res = createResponse();

  await byId({ params: { id: '1016' }, query: { language: 'en' } }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(res.body.id, 1016);
  assert.equal(res.body.language, 'en');
  assert.match(queries[0].sql, /language, description/);
  assert.match(queries[0].sql, /AND language = \?/);
  assert.deepEqual(queries[0].values, ['1016', 'en']);
});

test('slug detail endpoint returns English by canonical slug with an .html suffix', async () => {
  const { bySlug, queries } = createHarness();
  const res = createResponse();

  await bySlug({
    params: {
      slug: 'uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law.html',
    },
    query: { language: 'en' },
  }, res);

  assert.equal(res.statusCode, 200);
  assert.equal(
    res.body.slug,
    'uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law'
  );
  assert.equal(res.body.language, 'en');
  assert.match(queries[0].sql, /AND language = \?/);
  assert.deepEqual(queries[0].values, [
    'uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law',
    'en',
  ]);
});

test('ID and slug detail endpoints continue returning Kinyarwanda articles', async () => {
  const { byId, bySlug } = createHarness();
  const idResponse = createResponse();
  const slugResponse = createResponse();

  await byId({ params: { id: '28' }, query: { language: 'rw' } }, idResponse);
  await bySlug({
    params: { slug: 'inkuru-y-ikinyarwanda' },
    query: { language: 'rw' },
  }, slugResponse);

  assert.equal(idResponse.body.language, 'rw');
  assert.equal(slugResponse.body.language, 'rw');
});

test('incorrect-language requests consistently return 404', async () => {
  const { byId, bySlug } = createHarness();
  const idResponse = createResponse();
  const slugResponse = createResponse();

  await byId({ params: { id: '1016' }, query: { language: 'rw' } }, idResponse);
  await bySlug({
    params: {
      slug: 'uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law',
    },
    query: { language: 'rw' },
  }, slugResponse);

  assert.equal(idResponse.statusCode, 404);
  assert.equal(slugResponse.statusCode, 404);
});

test('detail cache keys are versioned and separated by language and identifier', async () => {
  const { byId, bySlug, cacheKeys } = createHarness();

  await byId({ params: { id: '1016' }, query: { language: 'en' } }, createResponse());
  await byId({ params: { id: '1016' }, query: { language: 'rw' } }, createResponse());
  await bySlug({
    params: {
      slug: 'uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law',
    },
    query: { language: 'en' },
  }, createResponse());

  assert.equal(PUBLIC_POST_DETAIL_CACHE_VERSION, 'v2');
  assert.equal(new Set(cacheKeys).size, 3);
  assert.ok(cacheKeys.every((key) => key.includes(':v2:')));
  assert.ok(cacheKeys.some((key) => key === 'pub:post:id:v2:en:1016'));
  assert.ok(cacheKeys.some((key) => key === 'pub:post:id:v2:rw:1016'));
  assert.ok(cacheKeys.some((key) =>
    key === 'pub:post:slug:v2:en:uganda-general-muhoozi-says-jesus-told-him-to-repeal-anti-homosexuality-law'
  ));
  assert.match(PUBLIC_POST_DETAIL_FIELDS, /\blanguage\b/);
});
