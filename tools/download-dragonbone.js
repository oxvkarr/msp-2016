'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const DRAGONBONE_SRC = 'C:/Users/oskar/AppData/Local/Temp/opencode/msp2016_extracted/MSP2016/app/public/swf/dragonbone_faceparts';

let S3Client, PutObjectCommand;
try {
  ({ S3Client, PutObjectCommand } = require('@aws-sdk/client-s3'));
} catch (e) {
  console.error('AWS SDK not found');
  process.exit(1);
}

const endpoint = process.env.R2_ENDPOINT;
const accessKeyId = process.env.R2_ACCESS_KEY_ID;
const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY;
const bucket = process.env.R2_BUCKET || 'msp-assets';

if (!endpoint || !accessKeyId || !secretAccessKey) {
  console.error('Missing R2 credentials');
  process.exit(1);
}

const client = new S3Client({ region: 'auto', endpoint, credentials: { accessKeyId, secretAccessKey } });

function walkDir(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walkDir(full));
    else files.push(full);
  }
  return files;
}

async function main() {
  if (!fs.existsSync(DRAGONBONE_SRC)) {
    console.error('DragonBones source not found: ' + DRAGONBONE_SRC);
    process.exit(1);
  }
  const files = walkDir(DRAGONBONE_SRC);
  console.log('[DB] found ' + files.length + ' DragonBones files to upload');
  let uploaded = 0;
  let failed = 0;
  for (const f of files) {
    const relative = path.relative(DRAGONBONE_SRC, f).replace(/\\/g, '/');
    const r2Key = '2016/swf/dragonbone_faceparts/' + relative;
    try {
      const body = fs.readFileSync(f);
      await client.send(new PutObjectCommand({ Bucket: bucket, Key: r2Key, Body: body }));
      uploaded++;
      console.log('[OK] ' + r2Key + ' (' + body.length + ' bytes)');
    } catch (e) {
      failed++;
      console.log('[FAIL] ' + r2Key + ': ' + e.message);
    }
  }
  console.log('\nDone: uploaded=' + uploaded + ', failed=' + failed);
}

main().catch(e => { console.error(e); process.exit(1); });
