const DEFAULT_BATCH_SIZE = 250;
const MAX_SLUG_LENGTH = 500;

function slugKey(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function hasStoredSlug(post) {
  return post.slug !== null &&
    post.slug !== undefined &&
    String(post.slug).trim() !== "";
}

function slugBase(title, id) {
  const base = String(title || "")
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/&/g, " and ")
    .replace(/[^a-z0-9\s-]/g, " ")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");

  return base || `post-${id}`;
}

function slugWithRepairSuffix(base, id, suffixNumber) {
  const suffix = `-${id}-${suffixNumber}`;
  const prefix = base
    .slice(0, MAX_SLUG_LENGTH - suffix.length)
    .replace(/-+$/g, "");
  return `${prefix}${suffix}`;
}

function nextCandidate(update, occupiedSlugs) {
  let suffixNumber = update.collisionAttempt || 0;
  let candidate;

  do {
    suffixNumber += 1;
    candidate = slugWithRepairSuffix(
      update.baseSlug,
      update.id,
      suffixNumber
    );
  } while (occupiedSlugs.has(slugKey(candidate)));

  update.collisionAttempt = suffixNumber;
  update.slug = candidate;
  occupiedSlugs.add(slugKey(candidate));
}

function planPostSlugUpdates(posts) {
  const orderedPosts = [...posts].sort(
    (left, right) => Number(left.id) - Number(right.id)
  );
  const occupiedSlugs = new Set(
    orderedPosts
      .filter(hasStoredSlug)
      .map((post) => slugKey(post.slug))
  );
  const updates = [];

  for (const post of orderedPosts) {
    const hasSlug = hasStoredSlug(post);
    const duplicateKeeperId = post.duplicate_slug_keeper_id;
    const isDuplicateLoser =
      duplicateKeeperId !== null &&
      duplicateKeeperId !== undefined &&
      Number(duplicateKeeperId) !== Number(post.id);

    if (hasSlug && !isDuplicateLoser) {
      continue;
    }

    const update = {
      id: post.id,
      baseSlug: slugBase(post.title, post.id),
      collisionAttempt: 0,
      slug: "",
    };
    const baseCandidate = update.baseSlug.slice(0, MAX_SLUG_LENGTH);

    if (occupiedSlugs.has(slugKey(baseCandidate))) {
      nextCandidate(update, occupiedSlugs);
    } else {
      update.slug = baseCandidate;
      occupiedSlugs.add(slugKey(baseCandidate));
    }

    updates.push(update);
  }

  return { updates, occupiedSlugs };
}

async function findPostSlugCollisions(
  pool,
  updates,
  batchSize = DEFAULT_BATCH_SIZE
) {
  const size = Math.max(1, Math.floor(Number(batchSize) || DEFAULT_BATCH_SIZE));
  const collisions = new Set();

  for (let start = 0; start < updates.length; start += size) {
    const batch = updates.slice(start, start + size);
    const candidatesSql = batch
      .map(() => "SELECT ? AS post_id, ? AS candidate_slug")
      .join(" UNION ALL ");
    const values = batch.flatMap((update) => [update.id, update.slug]);
    const [rows] = await pool.query(
      `
        WITH candidates AS (${candidatesSql})
        SELECT DISTINCT collisions.post_id
        FROM (
          SELECT candidates.post_id
          FROM candidates
          INNER JOIN posts AS existing
            ON existing.slug = candidates.candidate_slug
          UNION ALL
          SELECT later.post_id
          FROM candidates AS earlier
          INNER JOIN candidates AS later
            ON earlier.candidate_slug = later.candidate_slug
            AND earlier.post_id < later.post_id
        ) AS collisions
      `,
      values
    );

    for (const row of rows) {
      collisions.add(String(row.post_id));
    }
  }

  return collisions;
}

async function resolvePostSlugCollisions(
  pool,
  plan,
  postCount,
  { batchSize = DEFAULT_BATCH_SIZE, log = console.log } = {}
) {
  if (plan.updates.length === 0) return;

  const maxAttempts = Math.max(1, Number(postCount) + 1);

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const collisions = await findPostSlugCollisions(
      pool,
      plan.updates,
      batchSize
    );

    if (collisions.size === 0) return;

    log(
      `[database] Slug collision check ${attempt + 1}: resolving ${collisions.size} generated slugs.`
    );

    for (const update of plan.updates) {
      if (collisions.has(String(update.id))) {
        plan.occupiedSlugs.add(slugKey(update.slug));
        nextCandidate(update, plan.occupiedSlugs);
      }
    }
  }

  throw new Error(
    `Could not generate collision-free slugs after ${maxAttempts} batch checks.`
  );
}

async function applyPostSlugUpdates(
  pool,
  updates,
  { batchSize = DEFAULT_BATCH_SIZE, log = console.log } = {}
) {
  const size = Math.max(1, Math.floor(Number(batchSize) || DEFAULT_BATCH_SIZE));
  let affectedRows = 0;

  for (let start = 0; start < updates.length; start += size) {
    const batch = updates.slice(start, start + size);
    const cases = batch.map(() => "WHEN ? THEN ?").join(" ");
    const ids = batch.map((update) => update.id);
    const values = batch.flatMap((update) => [update.id, update.slug]);
    const [result] = await pool.query(
      `
        UPDATE posts
        SET slug = CASE id ${cases} ELSE slug END
        WHERE id IN (${ids.map(() => "?").join(", ")})
      `,
      [...values, ...ids]
    );

    affectedRows += Number(result.affectedRows || 0);
    const processed = Math.min(start + batch.length, updates.length);
    log(
      `[database] Post slug normalization progress: ${processed}/${updates.length} repairs applied.`
    );
  }

  return affectedRows;
}

module.exports = {
  planPostSlugUpdates,
  findPostSlugCollisions,
  resolvePostSlugCollisions,
  applyPostSlugUpdates,
};
