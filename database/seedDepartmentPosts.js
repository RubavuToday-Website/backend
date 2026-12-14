/* Seed the eight Amakuru department posts (visual + content).
 *
 * Reads the prepared content in /content/<slug>/, copies each visual into
 * backend/uploads/departments/ (served at /uploads/departments/...), and
 * inserts an approved post per department. Idempotent: a post whose slug
 * already exists is skipped.
 *
 * Run from the backend folder:  node database/seedDepartmentPosts.js
 */
const fs = require("fs");
const path = require("path");
const db = require("./db");

const CONTENT_DIR = path.resolve(__dirname, "..", "..", "content");
const UPLOAD_DIR = path.resolve(__dirname, "..", "uploads", "departments");

const DEPARTMENTS = [
  "ubuzima",
  "iyobokamana",
  "poritike",
  "ikoranabuhanga",
  "mu-karere",
  "mu-mahanga",
  "ubuvumbuzi",
  "uburezi",
];

function slugifyTitle(value) {
  const normalized = String(value || "")
    .replace(/&/g, " and ")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[’'`]/g, "")
    .replace(/[^\p{L}\p{N}\s-]/gu, " ")
    .replace(/[\s_]+/g, " ")
    .trim();

  if (!normalized) return "";

  return normalized
    .split(" ")
    .filter(Boolean)
    .join("-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
}

async function ensureUniqueSlug(pool, title, fallbackId) {
  const base = slugifyTitle(title) || `post-${fallbackId || Date.now()}`;
  let slug = base;
  let counter = 2;

  while (true) {
    const [rows] = await pool.query(
      `SELECT id FROM posts WHERE slug = ? LIMIT 1`,
      [slug]
    );

    if (!rows.length) return slug;

    slug = `${base}-${counter}`;
    counter += 1;
  }
}

async function main() {
  if (!fs.existsSync(CONTENT_DIR)) {
    console.error(`[seed] Content directory not found: ${CONTENT_DIR}`);
    process.exit(1);
  }

  fs.mkdirSync(UPLOAD_DIR, { recursive: true });

  const pool = await db.init();
  const now = new Date();
  let inserted = 0;
  let skipped = 0;

  for (const slug of DEPARTMENTS) {
    const dir = path.join(CONTENT_DIR, slug);
    const postFile = path.join(dir, "post.json");

    if (!fs.existsSync(postFile)) {
      console.warn(`[seed] Missing post.json for ${slug}; skipping.`);
      continue;
    }

    const post = JSON.parse(fs.readFileSync(postFile, "utf8"));
    const department = post.amakuru_department;

    const visualFile = fs
      .readdirSync(dir)
      .find((file) => file.endsWith("-visual.svg"));

    let image = null;

    if (visualFile) {
      fs.copyFileSync(path.join(dir, visualFile), path.join(UPLOAD_DIR, visualFile));
      image = `/uploads/departments/${visualFile}`;
    }

    const title = String(post.title || "").trim();
    const existingSlug = slugifyTitle(title);

    if (existingSlug) {
      const [existing] = await pool.query(
        `SELECT id FROM posts WHERE slug = ? LIMIT 1`,
        [existingSlug]
      );

      if (existing.length) {
        console.log(`[seed] ${department}: already exists (id ${existing[0].id}); skipping.`);
        skipped += 1;
        continue;
      }
    }

    const description = post.description || post.summary || "";
    const contentBlocks = Array.isArray(post.content_blocks)
      ? JSON.stringify(post.content_blocks)
      : null;

    const [result] = await pool.execute(
      `
        INSERT INTO posts
        (
          title, slug, category, amakuru_department, description,
          image, content_blocks, createdDate, Author, status,
          tags, location, summary, subtitle, excerpt,
          seo_title, seo_description, seo_keywords,
          published_at, approved_by, approved_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `,
      [
        title,
        "",
        post.category || "Amakuru",
        department,
        description,
        image,
        contentBlocks,
        now,
        post.author || "Rubavu Today",
        "approved",
        post.tags ? String(post.tags).slice(0, 500) : null,
        post.location ? String(post.location).slice(0, 255) : null,
        post.summary ? String(post.summary).slice(0, 2000) : null,
        post.subtitle ? String(post.subtitle).slice(0, 500) : null,
        post.excerpt ? String(post.excerpt).slice(0, 2000) : null,
        post.seo_title ? String(post.seo_title).slice(0, 255) : null,
        post.seo_description ? String(post.seo_description).slice(0, 2000) : null,
        post.seo_keywords ? String(post.seo_keywords).slice(0, 500) : null,
        now,
        post.author || "Rubavu Today",
        now,
      ]
    );

    const slug = await ensureUniqueSlug(pool, title, result.insertId);

    await pool.execute(`UPDATE posts SET slug = ? WHERE id = ?`, [
      slug,
      result.insertId,
    ]);

    console.log(`[seed] ${department}: inserted id ${result.insertId} (${slug}).`);
    inserted += 1;
  }

  console.log(`[seed] Done. Inserted ${inserted}, skipped ${skipped}.`);

  await db.closePool();
}

main().catch((error) => {
  console.error("[seed] Failed:", error);
  process.exit(1);
});