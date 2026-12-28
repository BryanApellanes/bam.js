// Node only: a body given as a Buffer, whose slice() is a view of the same memory rather than a copy.
import { test } from 'node:test';
import { ClientStatementMemory, createServiceClient, isVerifiedClientStatement, verifyClientStatement } from '../../src/index.js';
import { assert } from '../support/harness.js';
import { AUDIENCE, bodyOf, optionsFor, statementVectors } from '../support/statements.js';

const item = statementVectors.accepted[0];
const SIGNED = 'Bam.Sample.SampleService';
const SWAPPED = 'Bam.Fabrik.SampleService';

class StandInActor {
  constructor() {
    this.origin = AUDIENCE;
    this.operations = [];
  }

  async invoke(operation) {
    this.operations.push(operation);
    return 'ok';
  }
}

/** Replaces every SIGNED in bytes with SWAPPED, which is the same length, in place. */
function swap(bytes) {
  const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
  assert.ok(text.includes(SIGNED));
  Buffer.from(text.split(SIGNED).join(SWAPPED), 'latin1').copy(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength));
}

const verify = (body) => verifyClientStatement({ ...optionsFor(item.client, new ClientStatementMemory()), header: item.header, body });

async function echoedOperation(result) {
  const actor = new StandInActor();
  const client = await createServiceClient(actor, result);
  await client.Echo('hello');
  return actor.operations[0];
}

test('statement: a Buffer body changed after it was checked does not change the verified bytes', async () => {
  const signed = bodyOf(item.body);
  const buffer = Buffer.from(signed);
  const result = await verify(buffer);
  swap(buffer);
  assert.ok(isVerifiedClientStatement(result));
  assert.equal(result.body, signed);
  assert.equal(result.body instanceof Buffer, false);
  assert.ok((await echoedOperation(result)).startsWith(SIGNED + '+'));
});

test('statement: a Buffer body changed while the check is awaited does not change the verified bytes', async () => {
  const signed = bodyOf(item.body);
  const buffer = Buffer.from(signed);
  const verifying = verify(buffer);
  swap(buffer);
  const result = await verifying;
  assert.equal(result.body, signed);
  assert.ok((await echoedOperation(result)).startsWith(SIGNED + '+'));
});

test('statement: changing result.body from a Buffer body does not change the verified bytes', async () => {
  const signed = bodyOf(item.body);
  const result = await verify(Buffer.from(signed));
  const handedOut = result.body;
  swap(handedOut);
  handedOut[0] ^= 1;
  assert.equal(result.body, signed);
  assert.ok((await echoedOperation(result)).startsWith(SIGNED + '+'));
});
