const { normalizeArticleLanguage } = require('./articleLanguage');

const PUBLIC_POST_SELECT_FIELDS = `
  p.id,
  p.title,
  p.slug,
  p.category,
  p.language AS language,
  p.amakuru_department,
  p.image,
  p.createdDate,
  p.youtube_url,
  p.youtube_urls,
  p.Author,
  p.author_profile_image,
  p.status,
  SUBSTRING(p.description, 1, 400) AS description
`;

function parsePublicArticleLanguage(value) {
  if (value === undefined) {
    return { language: 'rw' };
  }

  const language = normalizeArticleLanguage(value, null);
  return language
    ? { language }
    : { error: 'Unsupported language. Use "rw" or "en".' };
}

function buildPublicPostsCacheKey(filters, feedVersion) {
  return `pub:posts:list:v8:${JSON.stringify({
    feedVersion,
    status: filters.status || '',
    language: filters.language,
    search: filters.search || '',
    category: filters.category || '',
    department: filters.department || '',
    author: filters.author || '',
    from: filters.from || '',
    to: filters.to || '',
    hasPaging: Boolean(filters.hasPaging),
    page: filters.hasPaging ? filters.page : null,
    limit: filters.hasPaging ? filters.limit : null,
    publicFeed: Boolean(filters.publicFeed),
    maxRows: filters.maxRows || null,
  })}`;
}

function createPublicPostsHandler({
  parsePostListFilters,
  addMaxRowsFilter,
  queryPostList,
  attachPostAuthors,
  withCache,
  cacheTtl,
  setPublicCacheHeaders,
  logger = console,
}) {
  return async function publicPostsHandler(req, res) {
    const languageResult = parsePublicArticleLanguage(req.query.language);
    if (languageResult.error) {
      return res.status(400).json({ error: languageResult.error });
    }

    try {
      let filters = {
        ...parsePostListFilters(req),
        language: languageResult.language,
      };

      if (!filters.hasPaging) {
        filters = addMaxRowsFilter(filters);
      }

      const feedVersion = req.query.feedVersion === '2' ? '2' : 'legacy';
      const cacheKey = buildPublicPostsCacheKey(filters, feedVersion);
      const body = await withCache(
        cacheKey,
        cacheTtl,
        async () => {
          const { rows, total, page, limit } = await queryPostList({
            fixedWhere: "p.status = 'approved'",
            filters,
            selectFields: PUBLIC_POST_SELECT_FIELDS,
          });
          const enriched = await attachPostAuthors(rows);

          if (filters.hasPaging) {
            return {
              posts: enriched,
              total,
              page,
              pageCount: Math.ceil(total / limit),
              limit,
            };
          }

          return enriched;
        }
      );

      setPublicCacheHeaders(res, {
        maxAge: 30,
        sMaxAge: 60,
        swr: 120,
      });

      return res.json(body);
    } catch (error) {
      logger.error('Fetch public posts error:', error);
      return res.status(500).json({ error: 'Unable to fetch posts.' });
    }
  };
}

module.exports = {
  PUBLIC_POST_SELECT_FIELDS,
  parsePublicArticleLanguage,
  buildPublicPostsCacheKey,
  createPublicPostsHandler,
};
