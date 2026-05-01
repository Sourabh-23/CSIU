require("dotenv").config();
const path = require('path');

module.exports = {
  main_db: {
    client: process.env.DB_DIALECT || "pg",
    connection: {
      host: process.env.DB_HOST || "localhost",
      port: parseInt(process.env.DB_PORT) || 3306,
      database: process.env.MAIN_DB_NAME || "loco",
      user: process.env.MAIN_DB_USER || "root",
      password: process.env.MAIN_DB_PASSWORD || "",
    },
    migrations: {
      directory: path.resolve(__dirname, 'app/database/migrations')
    },
    pool: { min: 0, max: 250, idleTimeoutMillis: 30000 },
    debug: false,
  },
};
