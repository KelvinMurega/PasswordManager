// Usage: node extract_passwords.js passwords.db.json
// This script reads the encrypted password database file and prints its contents.

const fs = require('fs');

if (process.argv.length < 3) {
  console.error('Usage: node extract_passwords.js <encrypted_db_file.json>');
  process.exit(1);
}

const filePath = process.argv[2];

try {
  const data = fs.readFileSync(filePath, 'utf8');
  console.log('--- Encrypted Password Database Content ---');
  console.log(data);
  console.log('------------------------------------------');
} catch (err) {
  console.error('Error reading file:', err.message);
  process.exit(1);
}
