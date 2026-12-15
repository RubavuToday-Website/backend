const test = require("node:test");
const assert = require("node:assert/strict");
const {
  planPostSlugUpdates,
  findPostSlugCollisions,
  resolvePostSlugCollisions,
  applyPostSlugUpdates,
} = require("./postSlugNormalization");

const publicUpdates = (plan) =>
  plan.updates.map(({ id, slug }) => ({ id, slug }));

test("preserves existing unique slugs even when they differ from titles", () => {
  const plan = planPostSlugUpdates([
    { id: 1, title: "Daily News", slug: "custom-news-url" },
    { id: 2, title: "Sports", slug: "sports-report" },
  ]);

  assert.deepEqual(publicUpdates(plan), []);
});

test("keeps the lowest-ID slug and repairs duplicate slugs deterministically", () => {
  const plan = planPostSlugUpdates([
    {
      id: 2,
      title: "Second Headline",
      slug: "shared-url",
      duplicate_slug_keeper_id: 1,
    },
    {
      id: 1,
      title: "First Headline",
      slug: "shared-url",
      duplicate_slug_keeper_id: 1,
    },
  ]);

  assert.deepEqual(publicUpdates(plan), [
    { id: 2, slug: "second-headline" },
  ]);
});

test("creates a deterministic slug for a missing slug without replacing existing values", () => {
  const plan = planPostSlugUpdates([
    { id: 1, title: "News", slug: "original-custom-url" },
    { id: 2, title: "News", slug: null },
  ]);

  assert.deepEqual(publicUpdates(plan), [
    { id: 2, slug: "news" },
  ]);
});

test("avoids a slug already stored on another post", () => {
  const plan = planPostSlugUpdates([
    { id: 1, title: "News", slug: "news" },
    { id: 2, title: "News", slug: null },
  ]);

  assert.deepEqual(publicUpdates(plan), [
    { id: 2, slug: "news-2-1" },
  ]);
});

test("checks candidate collisions in bounded batches", async () => {
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      return [[{ post_id: 2 }], []];
    },
  };
  const updates = [
    { id: 1, slug: "one" },
    { id: 2, slug: "two" },
    { id: 3, slug: "three" },
  ];

  const collisions = await findPostSlugCollisions(pool, updates, 2);

  assert.deepEqual([...collisions], ["2"]);
  assert.equal(calls.length, 2);
  assert.match(calls[0].sql, /INNER JOIN posts AS existing/);
  assert.equal(calls[0].values.length, 4);
  assert.equal(calls[1].values.length, 2);
});

test("retries database-confirmed collisions without per-post queries", async () => {
  let calls = 0;
  const pool = {
    async query() {
      calls += 1;
      return calls === 1 ? [[{ post_id: 2 }], []] : [[], []];
    },
  };
  const plan = planPostSlugUpdates([
    { id: 1, title: "News", slug: "news" },
    { id: 2, title: "News", slug: null },
  ]);

  await resolvePostSlugCollisions(pool, plan, 2, { log: () => {} });

  assert.equal(calls, 2);
  assert.deepEqual(publicUpdates(plan), [
    { id: 2, slug: "news-2-2" },
  ]);
});

test("applies repairs with bounded CASE updates", async () => {
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      return [{ affectedRows: 1 }, []];
    },
  };

  const affectedRows = await applyPostSlugUpdates(
    pool,
    [
      { id: 1, slug: "one" },
      { id: 2, slug: "two" },
      { id: 3, slug: "three" },
    ],
    { batchSize: 2, log: () => {} }
  );

  assert.equal(affectedRows, 2);
  assert.equal(calls.length, 2);
  assert.match(calls[0].sql, /SET slug = CASE id/);
  assert.equal(calls[0].values.length, 6);
  assert.equal(calls[1].values.length, 3);
});

test("slug planning is idempotent after repairs", () => {
  const original = [
    { id: 1, title: "News", slug: "news", duplicate_slug_keeper_id: null },
    { id: 2, title: "News", slug: null, duplicate_slug_keeper_id: null },
  ];
  const firstPlan = planPostSlugUpdates(original);
  const repaired = original.map((post) => {
    const update = firstPlan.updates.find((item) => item.id === post.id);
    return {
      ...post,
      slug: update ? update.slug : post.slug,
      duplicate_slug_keeper_id: null,
    };
  });

  assert.deepEqual(publicUpdates(planPostSlugUpdates(repaired)), []);
});
