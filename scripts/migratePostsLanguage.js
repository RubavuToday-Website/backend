const { createDatabasePool } = require('../database/db');
const { migratePostsLanguage } = require('../services/postLanguageMigration');

async function main() {
  const execute = process.argv.includes('--execute');
  const approved = String(
    process.env.ALLOW_POST_LANGUAGE_MIGRATION || ''
  ).toLowerCase() === 'true';

  if (execute && !approved) {
    throw new Error(
      'Set ALLOW_POST_LANGUAGE_MIGRATION=true and pass --execute only after reviewing the migration.'
    );
  }

  const pool = await createDatabasePool();
  try {
    await migratePostsLanguage({ pool, execute });
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`[posts-language] ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { main };
