import { describe, publicJson, readConfig } from './config.js';
import { isolated } from './jobs.js';
import { readArchive } from './verifyProofs.js';
import { verifyWrites } from './writeProof.js';

async function main() {
  const { config } = readConfig(process.argv.slice(2));
  const writes = verifyWrites(readArchive('testnet-write-proof.json'));
  const result = await isolated({ type: 'receipts', config, writes });
  console.log(publicJson(result, true));
  return result.passed ? 0 : 1;
}

process.exit(await main().catch(error => {
  console.error(publicJson({ passed: false, failure: describe(error) }, true));
  return 1;
}));
