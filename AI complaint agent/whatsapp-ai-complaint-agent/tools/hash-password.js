// Makes a password hash for ADMIN_PASSWORD or USERS_JSON, so the plain password is not stored anywhere.
// Usage:  npm run hash-password      (then type the password; it is not shown on screen)
"use strict";
const crypto = require("crypto");
const readline = require("readline");
const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
rl._writeToOutput = function (s) { if (!rl.muted) rl.output.write(s); };
process.stdout.write("Password: ");
rl.muted = true;
rl.question("", (pw) => {
  rl.close();
  process.stdout.write("\n");
  if (!pw || pw.length < 10) { console.error("Use at least 10 characters."); process.exit(1); }
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 32, { N: 16384 });
  console.log("\nCopy this whole line into Railway as the password value:\n");
  console.log("scrypt$16384$" + salt.toString("base64") + "$" + hash.toString("base64"));
});
