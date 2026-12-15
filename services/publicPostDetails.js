const { normalizeArticleLanguage } = require('./articleLanguage');

const PUBLIC_POST_DETAIL_FIELDS = `
  id, title, slug, category, language, description, summary, subtitle, excerpt,
  image, images, content_blocks, createdDate, published_at, youtube_url, youtube_urls,
  Author, author_profile_image, author_profile_image_url, tags, location,
  views, seo_title, seo_description, seo_keywords, status
`;

const PUBLIC_POST_DETAIL_CACHE_VERSION = 'v2';

function createPublicPostDetailHandlers({
  getPool,
  withCache,
  cacheTtl,
  attachPostAuthors,
  setPublicCacheHeaders,
  logger = console,
}) {
  async function fetchPost(req, res, type) {
    try {
      const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');
      const identifier = type === 'slug'
        ? String(req.params.slug || '').replace(/\.html$/i, '')
        : String(req.params.id);
      const cacheKey = type === 'slug'
        ? `pub:post:slug:${PUBLIC_POST_DETAIL_CACHE_VERSION}:${articleLanguage}:${identifier}`
        : `pub:post:id:${PUBLIC_POST_DETAIL_CACHE_VERSION}:${articleLanguage}:${identifier}`;

      const post = await withCache(
        cacheKey,
        cacheTtl,
        async () => {
          const [rows] = await getPool().query(
            `
              SELECT ${PUBLIC_POST_DETAIL_FIELDS}
              FROM posts
              WHERE ${type === 'slug' ? 'slug' : 'id'} = ?
                AND status = 'approved'
                AND language = ?
              ${type === 'slug' ? 'LIMIT 1' : ''}
            `,
            [identifier, articleLanguage]
          );

          if (!rows.length) return null;

          try {
            await getPool().execute(
              `
                UPDATE posts
                SET views = views + 1
                WHERE id = ?
              `,
              [rows[0].id]
            );
          } catch (error) {
            logger.warn('[posts] View counter update failed:', error.message);
          }

          const row = rows[0];
          row.views = Number(row.views || 0) + 1;
          return (await attachPostAuthors([row]))[0];
        }
      );

      if (!post) {
        return res.status(404).json({ error: 'Post not found.' });
      }

      setPublicCacheHeaders(res, {
        maxAge: 300,
        sMaxAge: 600,
        swr: 86400,
      });

      return res.json(post);
    } catch (error) {
      logger.error(
        type === 'slug' ? 'Fetch post by slug error:' : 'Fetch post error:',
        error
      );
      return res.status(500).json({
        error: 'Unable to fetch post.',
      });
    }
  }

  return {
    byId: (req, res) => fetchPost(req, res, 'id'),
    bySlug: (req, res) => fetchPost(req, res, 'slug'),
  };
}

module.exports = {
  PUBLIC_POST_DETAIL_FIELDS,
  PUBLIC_POST_DETAIL_CACHE_VERSION,
  createPublicPostDetailHandlers,
};
