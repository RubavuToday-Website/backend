function buildPostListWhere({ fixedWhere, fixedParams, filters }) {
  const conditions = [fixedWhere];
  const params = [...fixedParams];

  if (filters.status) {
    conditions.push('p.status = ?');
    params.push(filters.status);
  }
  if (filters.language) {
    conditions.push('p.language = ?');
    params.push(filters.language);
  }
  if (filters.category) {
    conditions.push('p.category = ?');
    params.push(filters.category);
  }
  if (filters.department) {
    conditions.push('LOWER(p.amakuru_department) = LOWER(?)');
    params.push(filters.department);
  }
  if (filters.author) {
    conditions.push('p.Author LIKE ?');
    params.push(`%${filters.author}%`);
  }
  if (filters.search) {
    conditions.push('(p.title LIKE ? OR p.description LIKE ? OR p.Author LIKE ? OR p.category LIKE ? OR p.amakuru_department LIKE ?)');
    const like = `%${filters.search}%`;
    params.push(like, like, like, like, like);
  }
  if (filters.from) {
    conditions.push('p.createdDate >= ?');
    params.push(`${filters.from} 00:00:00`);
  }
  if (filters.to) {
    conditions.push('p.createdDate <= ?');
    params.push(`${filters.to} 23:59:59`);
  }

  return {
    whereSql: conditions.join(' AND '),
    params,
  };
}

function createPostListQuery({ getPool, buildMixedFeed }) {
  return async function queryPostList({
    fixedWhere = '1=1',
    fixedParams = [],
    filters = {},
    selectFields = 'p.*, p.Author AS author_name',
  }) {
    const { whereSql, params } = buildPostListWhere({
      fixedWhere,
      fixedParams,
      filters,
    });

    const [[countRow]] = await getPool().query(
      `SELECT COUNT(*) AS total FROM posts p WHERE ${whereSql}`,
      params
    );
    const total = Number(countRow.total || 0);

    let rows;
    if (filters.hasPaging) {
      const offset = (filters.page - 1) * filters.limit;
      const [result] = await getPool().query(
        `
          SELECT ${selectFields}
          FROM posts p
          WHERE ${whereSql}
          ORDER BY p.id DESC
          LIMIT ? OFFSET ?
        `,
        [...params, filters.limit, offset]
      );
      rows = result;
    } else if (filters.maxRows) {
      const fetchLimit = Math.max(filters.maxRows * 10, 200);
      const [result] = await getPool().query(
        `
          SELECT ${selectFields}
          FROM posts p
          WHERE ${whereSql}
          ORDER BY p.createdDate DESC, p.id DESC
          LIMIT ?
        `,
        [...params, fetchLimit]
      );
      rows = buildMixedFeed(result, filters.maxRows);
    } else if (filters.publicFeed) {
      const [result] = await getPool().query(
        `
          SELECT ${selectFields}
          FROM posts p
          WHERE ${whereSql}
          ORDER BY p.createdDate DESC, p.id DESC
        `,
        params
      );
      rows = result;
    } else {
      const [result] = await getPool().query(
        `
          SELECT ${selectFields}
          FROM posts p
          WHERE ${whereSql}
          ORDER BY
            CASE
              WHEN p.status = 'pending' THEN 1
              WHEN p.status = 'approved' THEN 2
              WHEN p.status = 'rejected' THEN 3
              ELSE 4
            END,
            p.id DESC
        `,
        params
      );
      rows = result;
    }

    return { rows, total, page: filters.page, limit: filters.limit };
  };
}

module.exports = {
  buildPostListWhere,
  createPostListQuery,
};
