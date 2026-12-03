/* Create expenses.db with sample data. No real people, no real money. */
const Database = require('better-sqlite3');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const file = process.env.APP_DB || path.join(__dirname, 'expenses.db');
// eslint-disable-next-line security/detect-non-literal-fs-filename -- `file` is process.env.APP_DB or a fixed __dirname path; this script only ever runs locally via `npm run seed`, never over HTTP. Reviewed 2026-12-03.
if (fs.existsSync(file)) fs.unlinkSync(file);
const db = new Database(file);
db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, name TEXT, role TEXT);
         CREATE TABLE claims (id INTEGER PRIMARY KEY, user_id INTEGER, merchant TEXT,
                              amount REAL, note TEXT, status TEXT);`);
const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');
[['jdoe','password1','Jane Doe','staff'],['rsmith','letmein','Rob Smith','staff'],
 ['achen','Summer2026','Ada Chen','finance'],['admin','admin','System Admin','admin']]
  .forEach(([u,p,n,r]) => db.prepare('INSERT INTO users (username,password,name,role) VALUES (?,?,?,?)').run(u, md5(p), n, r));
[[1,'Dublin Coach',24.5,'Client visit'],[1,'Aer Lingus',310,'Conference travel'],
 [2,'Tesco',18.2,'Team lunch'],[3,'Hotel Riu',480,'Offsite accommodation'],
 [4,'Amazon',129.99,'Spare laptop charger']]
  .forEach((c) => db.prepare("INSERT INTO claims (user_id,merchant,amount,note,status) VALUES (?,?,?,?,'pending')").run(...c));
fs.mkdirSync(path.join(__dirname, 'receipts'), { recursive: true });
for (let i = 1; i <= 5; i++)
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- loop index is a hardcoded 1..5, not user input. Reviewed 2026-12-03.
  fs.writeFileSync(path.join(__dirname, 'receipts', `claim-${i}.txt`),
    `Meridian Expenses — receipt for claim ${i}\nSample data. Not a real receipt.\n`);
console.log('seeded:', file);
