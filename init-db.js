import "dotenv/config";
import { pool } from "./db.js";
import { ensureSchema } from "./schema.js";

ensureSchema()
  .then(() => console.log("Tables ready!"))
  .catch((err) => { console.error(err); process.exitCode = 1; })
  .finally(() => pool.end());
