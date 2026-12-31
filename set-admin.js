// Company admin ka username/password banane ya badalne ke liye:
//   npm run set-admin -- <username> <password>
import "dotenv/config";
import { pool } from "./db.js";
import { ensureSchema, setAdmin } from "./schema.js";

const [username, password] = process.argv.slice(2);
ensureSchema()
  .then(() => setAdmin(username, password))
  .then((name) => console.log(`Company admin set: ${name}`))
  .catch((err) => { console.error(err.message); process.exitCode = 1; })
  .finally(() => pool.end());
