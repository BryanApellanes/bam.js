// createServiceClient: clients built from a checked bam-service-description/1, calling through ActorClient.invoke.
import {
  ActorClient, BamError, ClientStatementMemory, ClientStatementRefusal, MemoryActorKeyStore, RESERVED_NAMES, Response,
  ServiceDescriptionRefusal, b64Decode, b64urlEncode, createServiceClient, isUsableName, loadServiceClient, pageStatementMemory,
  serviceClientInfo, utf8, verifyClientStatement,
} from '../src/index.js';
import { Clock, assert, test } from './support/harness.js';
import { StandInHost } from './support/standin.js';
import {
  AUDIENCE, HOST_PIN, NOW, SERVICE, bodyOf, descriptionVectors, hostKeys, sha256Hex, signStatement, statementVectors,
} from './support/statements.js';

const D = descriptionVectors;
const served = () => D.documents.find((document) => document.name === 'served');
const text = (bytes) => new TextDecoder().decode(bytes);
const ID = (method) => `Bam.Sample.SampleService+${method}, Bam.Sample`;

/** An actor that records what it is asked to invoke and answers from a function. */
class StandInActor {
  constructor(answer = () => null, origin = AUDIENCE) {
    this.origin = origin;
    this.calls = [];
    this.answer = answer;
  }

  async invoke(operation, parameters, options) {
    this.calls.push({ operation, parameters: JSON.parse(JSON.stringify(parameters)), options });
    return this.answer(operation, parameters);
  }
}

async function verified(body, options = {}) {
  const { memory = new ClientStatementMemory(), expectedList = null, ...lines } = options;
  return verifyClientStatement({
    header: await signStatement(body, lines), body, hostKeys, pins: [HOST_PIN], audience: AUDIENCE, service: lines.service ?? SERVICE,
    language: lines.language ?? 'json', expectedList, clock: () => NOW, memory,
  });
}

const bytesOf = (description) => utf8(JSON.stringify(description));
const describe = (change) => {
  const description = JSON.parse(JSON.stringify(served().description));
  change(description);
  return bytesOf(description);
};

async function refusalOf(promise) {
  const error = await assert.rejects(promise);
  assert.ok(error instanceof ServiceDescriptionRefusal || error instanceof ClientStatementRefusal, `got ${error?.stack ?? error}`);
  return error;
}

test('description vectors: the file is the one these tests were written for', () => {
  assert.equal([D.format, D.wireFormat], ['bam-service-description/1', 'bam-wire/1']);
  assert.equal(D.documents.map((document) => document.name), ['served', 'fromAssembly', 'previous', 'servedSpaced']);
  assert.equal(D.refused.length, 9);
});

for (const document of D.documents) {
  test(`description vectors: ${document.name} verifies and builds a client`, async () => {
    const body = b64Decode(document.bodyBase64);
    // servedSpaced is the served object written as other bytes; it carries no description of its own.
    const expected = document.description ?? served().description;
    assert.equal(JSON.parse(text(body)), expected);
    assert.equal(await sha256Hex(body), document.sha256);
    const client = await createServiceClient(new StandInActor(), await verified(body));
    assert.equal(Object.keys(client), expected.operations.map((operation) => operation.name));
    assert.equal(serviceClientInfo(client).description, expected);
    assert.equal(serviceClientInfo(client).list, 'Execute');
  });
}

test('description vectors: the accepted statement vectors build a client from their bodies', async () => {
  for (const item of statementVectors.accepted.filter((entry) => entry.client.askedLanguage === 'json')) {
    const client = await createServiceClient(new StandInActor(), {
      header: item.header, body: bodyOf(item.body), hostKeys, pins: item.client.pinnedFingerprints, service: item.client.askedService,
      expectedList: item.client.expectedList, clock: () => item.client.nowUnixSeconds, memory: new ClientStatementMemory(),
    });
    assert.equal(serviceClientInfo(client).list, item.reportedList, item.name);
  }
});

test('description vectors: each refused description is refused for its reason, though its statement verifies', async () => {
  const client = D.refusedStatementClient;
  // Only the documents a JavaScript client must refuse; another client's names may be fine here.
  const forJs = D.refused.filter((item) => item.languages.includes('js'));
  assert.equal(forJs.length, 9);
  for (const item of forJs) {
    const body = b64Decode(item.bodyBase64);
    const options = {
      header: item.statement, body, hostKeys, pins: client.pinnedFingerprints, service: client.askedService,
      expectedList: client.expectedList, clock: () => client.nowUnixSeconds,
    };
    // The statement itself is good.
    await verifyClientStatement({ ...options, audience: client.configuredAudience, language: 'json', memory: new ClientStatementMemory() });
    const refusal = await refusalOf(createServiceClient(new StandInActor(), { ...options, memory: new ClientStatementMemory() }));
    assert.ok(refusal instanceof ServiceDescriptionRefusal, item.name);
    assert.equal(refusal.reason, item.reason, `${item.name}: ${refusal.message}`);
  }
});

test('description: peer is refused with a message saying peer clients are not supported yet', async () => {
  const refusal = await refusalOf(createServiceClient(new StandInActor(), await verified(describe((d) => {
    d.kind = 'peer';
    d.transports = ['tcp', 'udp'];
  }))));
  assert.equal(refusal.reason, 'kind');
  assert.ok(refusal.message.includes('Peer clients aren\'t supported yet'), refusal.message);
  assert.equal((await refusalOf(createServiceClient(new StandInActor(), await verified(describe((d) => {
    d.kind = 'grpc';
  }))))).reason, 'kind');
});

test('description: an unknown format or wire format is refused', async () => {
  for (const [field, value, reason] of [['format', 'bam-service-description/2', 'format'], ['format', undefined, 'format'],
    ['wireFormat', 'bam-wire/2', 'wire-format']]) {
    const refusal = await refusalOf(createServiceClient(new StandInActor(), await verified(describe((d) => {
      d[field] = value;
    }))));
    assert.equal(refusal.reason, reason, `${field}=${value}`);
  }
});

test('description: an operation id must name this service and this method, for every operation', async () => {
  const cases = [
    (d) => { d.operations[1].operationIdentifier = ID('Echo'); },
    (d) => { d.operations[0].operationIdentifier = 'Bam.Sample.AdminService+Echo, Bam.Sample'; },
    (d) => { d.operations[0].operationIdentifier = 'Bam.Sample.SampleService+Echo, Bam.Other'; },
    (d) => { d.operations[2].operationIdentifier = 'Bam.Other.SampleService+ListOrders, Bam.Sample'; },
    (d) => { d.operations[0].operationIdentifier = 'Bam.Sample.SampleService+Echo,Bam.Sample'; },
    (d) => { d.operations[0].operationIdentifier = 'Bam.Sample.SampleService+Echo'; },
    (d) => { d.operations[0].operationIdentifier = 'Bam.Sample.SampleServiceX+Echo, Bam.Sample'; },
    (d) => { d.operations[0].operationIdentifier = 7; },
  ];
  for (const [index, change] of cases.entries()) {
    assert.equal((await refusalOf(createServiceClient(new StandInActor(), await verified(describe(change))))).reason,
      'operation-identifier', `case ${index}`);
  }
  // A nested type is fine when its own name is the service's.
  const nested = describe((d) => {
    for (const operation of d.operations) operation.operationIdentifier = `Bam.Sample.Outer+SampleService+${operation.name}, Bam.Sample`;
  });
  await createServiceClient(new StandInActor(), await verified(nested));
});

test('description: a description for another service than the statement names is refused', async () => {
  const body = describe((d) => {
    d.name = 'AdminService';
  });
  assert.equal((await refusalOf(createServiceClient(new StandInActor(), await verified(body)))).reason, 'name');
});

test('description: reserved names are refused wherever a name is used', async () => {
  for (const name of ['then', 'constructor', '__proto__', 'toString', 'class', 'arguments']) {
    const cases = {
      operation: (d) => {
        d.operations[0].name = name;
        d.operations[0].operationIdentifier = ID(name);
      },
      parameter: (d) => { d.operations[0].parameters[0].name = name; },
      type: (d) => {
        d.types[0].name = name;
        d.operations[4].parameters[0].type.type = name;
        for (const member of d.types[1].members.filter((item) => item.type.type === 'Address')) member.type.type = name;
      },
      member: (d) => { d.types[0].members[0].name = name; },
    };
    for (const [where, change] of Object.entries(cases)) {
      const refusal = await refusalOf(createServiceClient(new StandInActor(), await verified(describe(change))));
      assert.equal(refusal.reason, 'identifier', `${name} as ${where}: ${refusal.message}`);
    }
  }
  for (const name of ['then', 'constructor', '__proto__']) assert.ok(RESERVED_NAMES.includes(name));
  assert.equal([isUsableName('Echo'), isUsableName('get_order$2'), isUsableName('2x'), isUsableName('café'), isUsableName('a​b')],
    [true, true, false, false, false]);
});

test('description: the audience must be the origin the actor calls', async () => {
  const body = bodyOf('served');
  const elsewhere = new StandInActor(() => null, 'https://other.example.test');
  // A statement checked for one host can't build a client for another.
  const refusal = await refusalOf(createServiceClient(elsewhere, await verified(body)));
  assert.equal(refusal.reason, 'audience');
  // Checked here against the actor's origin, the statement's own audience is refused.
  const raw = { header: await signStatement(body), body, hostKeys, pins: [HOST_PIN], service: SERVICE, clock: () => NOW,
    memory: new ClientStatementMemory() };
  assert.equal((await refusalOf(createServiceClient(elsewhere, raw))).reason, 'audience');
  // The same origin written another way is the same origin.
  await createServiceClient(new StandInActor(() => null, 'https://API.example.test:443'), await verified(body));
});

test('description: there is no path that builds from a parsed object', async () => {
  const actor = new StandInActor();
  const result = await verified(bodyOf('served'));
  await assert.rejects(createServiceClient(actor, served().description));
  await assert.rejects(createServiceClient(actor, JSON.parse(text(bodyOf('served')))));
  // A copy of a verified result is not one: it is checked again, and has no header or pins to check with.
  await assert.rejects(createServiceClient(actor, { ...result, body: result.body, header: undefined }));
  const copied = { ...result, body: result.body, header: undefined, hostKeys, pins: [HOST_PIN], clock: () => NOW };
  assert.equal((await refusalOf(createServiceClient(actor, copied))).reason, 'missing-statement');
  await assert.rejects(createServiceClient(actor, bodyOf('served')));
  // A statement over a source file is not a description.
  const js = bodyOf('illustrative js source');
  assert.equal((await refusalOf(createServiceClient(actor, await verified(js, { language: 'js', descriptionHash: 'a'.repeat(64) })))).reason,
    'language');
});

test('description: a list other than the one expected is refused; otherwise it is reported', async () => {
  const body = bodyOf('served');
  const memory = new ClientStatementMemory();
  const raw = async (list, expectedList) => ({ header: await signStatement(body, { list }), body, hostKeys, pins: [HOST_PIN],
    service: SERVICE, clock: () => NOW, memory, expectedList });
  const refusal = await refusalOf(createServiceClient(new StandInActor(), await raw('Execute', 'Read')));
  assert.equal(refusal.reason, 'list');
  const read = await createServiceClient(new StandInActor(), await raw('Read', null));
  assert.equal([serviceClientInfo(read).list, serviceClientInfo(read).listChange], ['Read', null]);
  const execute = await createServiceClient(new StandInActor(), await raw('Execute', null));
  assert.equal(serviceClientInfo(execute).listChange, { from: 'Read', to: 'Execute' });
});

test('client: a method per operation, calling actor.invoke with the operation id, named arguments and bam-wire/1', async () => {
  const actor = new StandInActor((operation, parameters) => (operation === ID('Echo') ? parameters.message : null));
  const client = await createServiceClient(actor, await verified(bodyOf('served')));
  assert.equal(await client.Echo('hi'), 'hi');
  assert.equal(actor.calls, [{ operation: ID('Echo'), parameters: { message: 'hi' }, options: { format: 'bam-wire/1', requireBody: true } }]);
  assert.equal(await client.MarkShipped(5n), undefined);
  assert.equal(actor.calls[1].parameters, { number: '5' });
  assert.ok(Object.isFrozen(client));
  assert.equal(Object.getPrototypeOf(client), null);
  // The client is not taken for a promise.
  assert.equal(await Promise.resolve(client), client);
  await assert.rejects(client.Echo('a', 'b'));
  await assert.rejects(client.Echo());
  assert.equal(actor.calls.length, 2, 'nothing is sent for arguments that are refused');
});

const ORDER = {
  id: 'o-1', number: '9007199254740993', ledgerKey: '340282366920938463463374607431768211455', status: 'Shipped', flags: ['Gift', 'Express'],
  shipTo: { line1: '1 Main St', line2: null, city: 'Contoso', postalCode: '98000' }, billTo: null,
  lines: [{ sku: 'A-1', quantity: 2, unitPrice: '19.99' }], placedAt: '2026-12-27T10:00:00.0000000+00:00', shippedAt: null,
  tags: { gift: 'yes' }, note: null,
};

test('client: results are read in bam-wire/1: 64-bit integers as bigint, decimal as text', async () => {
  const reply = JSON.parse('{"id":"o-1","number":"9007199254740993","ledgerKey":"340282366920938463463374607431768211455",' +
    '"status":"Shipped","flags":["Express","Gift"],' +
    '"shipTo":{"line1":"1 Main St","line2":null,"city":"Contoso","postalCode":"98000"},"billTo":null,' +
    '"lines":[{"sku":"A-1","quantity":2,"unitPrice":"19.99"}],"placedAt":"2026-12-27T10:00:00.0000000+00:00","shippedAt":null,' +
    '"tags":{"__proto__":"kept as data","gift":"yes"},"note":null,"extra":"left out"}');
  const actor = new StandInActor(() => reply);
  const client = await createServiceClient(actor, await verified(bodyOf('served')));
  const order = await client.GetOrder(9007199254740993n);
  assert.equal(actor.calls[0].parameters, { number: '9007199254740993' });
  assert.equal(order.number, 9007199254740993n);
  assert.equal(order.lines[0].unitPrice, '19.99');
  assert.equal(order.ledgerKey, 2n ** 128n - 1n);
  // Flags read in declaration order.
  assert.equal(order.flags, ['Gift', 'Express']);
  assert.equal('extra' in order, false);
  assert.equal(Object.getPrototypeOf(order.tags), Object.prototype);
  assert.equal(Object.keys(order.tags), ['__proto__', 'gift']);
  assert.equal(order.tags.gift, 'yes');
  assert.equal(await (await createServiceClient(new StandInActor(() => null), await verified(bodyOf('served')))).GetOrder(1), null);
});

test('client: a reply that does not match the description is an error that says the operation may have run', async () => {
  const cases = [
    { ...ORDER, number: 9007199254740993 },
    { ...ORDER, status: 'Lost' },
    { ...ORDER, lines: [{ sku: 'A-1', quantity: 2, unitPrice: 19.99 }] },
    { ...ORDER, shipTo: null },
    { ...ORDER, number: '-1.5' },
    { ...ORDER, number: '+1' },
    { ...ORDER, number: '1e3' },
    { ...ORDER, ledgerKey: '-1' },
    { ...ORDER, ledgerKey: 1 },
    { ...ORDER, flags: ['Gift', 'Gift'] },
    { ...ORDER, flags: ['None'] },
    { ...ORDER, status: 1 },
  ];
  for (const [index, reply] of cases.entries()) {
    const client = await createServiceClient(new StandInActor(() => reply), await verified(bodyOf('served')));
    const error = await assert.rejects(client.GetOrder(1n));
    assert.ok(error instanceof BamError && error.mayHaveRun && error.status === 200, `case ${index}: ${error}`);
  }
});

test('client: arguments are checked against the description before anything is sent', async () => {
  const actor = new StandInActor(() => ORDER);
  const client = await createServiceClient(actor, await verified(bodyOf('served')));
  const address = { line1: '1 Main St', line2: null, city: 'Contoso', postalCode: '98000' };
  const line = { sku: 'A-1', quantity: 2, unitPrice: '19.99' };
  await client.PlaceOrder(address, [line], ['Express', 'Gift'], undefined);
  // A flags value goes as its single-bit names in declaration order.
  assert.equal(actor.calls[0].parameters, { shipTo: address, lines: [line], flags: ['Gift', 'Express'], note: null });
  await client.PlaceOrder(address, [line], [], null);
  assert.equal(actor.calls[1].parameters.flags, []);
  actor.calls.length = 1;
  const refused = [
    () => client.GetOrder(9007199254740993),
    () => client.GetOrder(2n ** 63n),
    () => client.GetOrder('12a'),
    () => client.GetOrder(1.5),
    () => client.ListOrders('Lost', 1),
    () => client.ListOrders(null, 2 ** 31),
    () => client.PlaceOrder({ ...address, line3: 'x' }, [line], [], null),
    () => client.PlaceOrder({ ...address, city: undefined }, [line], [], null),
    () => client.PlaceOrder(address, [{ ...line, unitPrice: 19.99 }], [], null),
    () => client.PlaceOrder(address, [line], ['Gift', 'Gift'], null),
    () => client.PlaceOrder(address, line, [], null),
    () => client.PlaceOrder(address, [line], ['None'], null),
    () => client.PlaceOrder(address, [line], 3, null),
    () => client.ListOrders(1, 1),
    () => client.GetOrder('+1'),
    () => client.GetOrder('1e3'),
  ];
  for (const [index, call] of refused.entries()) assert.ok((await assert.rejects(call())) instanceof TypeError, `case ${index}`);
  assert.equal(actor.calls.length, 1);
  await client.GetOrder(-(2n ** 63n));
  await client.GetOrder('-9223372036854775808');
  await client.GetOrder(42);
  assert.equal(actor.calls.slice(1).map((call) => call.parameters.number), ['-9223372036854775808', '-9223372036854775808', '42']);
});

test('client: a Map, a Date or a class instance for an object or a map argument is refused before anything is sent', async () => {
  const actor = new StandInActor((operation) => (operation === ID('PlaceOrder') ? ORDER : null));
  const description = describe((d) => {
    d.operations.push({ name: 'Tag', operationIdentifier: ID('Tag'), access: 'Write', proof: 'required',
      parameters: [{ name: 'tags', type: { kind: 'map', nullable: false, value: { kind: 'primitive', type: 'string', nullable: false } } }],
      returns: null });
  });
  const client = await createServiceClient(actor, await verified(description));
  class Fabrikam {
    constructor() {
      this.line1 = '1 Main St';
      this.line2 = null;
      this.city = 'Fabrikam';
      this.postalCode = '98000';
    }
  }
  const line = { sku: 'A-1', quantity: 2, unitPrice: '19.99' };
  const refused = [
    () => client.Tag(new Map([['a', '1']])),
    () => client.Tag(new Date()),
    () => client.Tag(new Fabrikam()),
    () => client.Tag(new Set(['a'])),
    () => client.PlaceOrder(new Map([['city', 'Contoso']]), [line], [], null),
    () => client.PlaceOrder(new Date(), [line], [], null),
    () => client.PlaceOrder(new Fabrikam(), [line], [], null),
  ];
  for (const [index, call] of refused.entries()) {
    const error = await assert.rejects(call());
    assert.ok(error instanceof TypeError && /plain object/.test(error.message), `case ${index}: ${error}`);
  }
  assert.equal(actor.calls.length, 0);
  // A plain object, or one with no prototype, is sent.
  await client.Tag({ a: '1' });
  await client.Tag(Object.assign(Object.create(null), { b: '2' }));
  await client.PlaceOrder({ ...new Fabrikam() }, [line], [], null);
  assert.equal(actor.calls.map((call) => call.parameters.tags ?? call.parameters.shipTo.city), [{ a: '1' }, { b: '2' }, 'Fabrikam']);
});

test('client: a hole in an array argument is checked as a missing item, not sent as null', async () => {
  const actor = new StandInActor(() => ORDER);
  const client = await createServiceClient(actor, await verified(bodyOf('served')));
  const address = { line1: '1 Main St', line2: null, city: 'Contoso', postalCode: '98000' };
  assert.ok((await assert.rejects(client.PlaceOrder(address, new Array(2), [], null))) instanceof TypeError);
  assert.equal(actor.calls.length, 0);
});

test('client: integer text longer than any described integer needs is refused before it becomes a BigInt', async () => {
  const actor = new StandInActor(() => ORDER);
  const client = await createServiceClient(actor, await verified(bodyOf('served')));
  assert.ok((await assert.rejects(client.GetOrder('1'.repeat(41)))) instanceof TypeError);
  assert.ok((await assert.rejects(client.GetOrder('9'.repeat(100000)))) instanceof TypeError);
  assert.equal(actor.calls.length, 0);
  const replying = await createServiceClient(new StandInActor(() => ({ ...ORDER, number: '1'.repeat(41) })), await verified(bodyOf('served')));
  const error = await assert.rejects(replying.GetOrder(1n));
  assert.ok(error instanceof BamError && error.mayHaveRun, String(error));
});

// Every primitive the vectors name, in one operation, to pin each one's JavaScript form.
const ALL = ['string', 'bool', 'char', 'byte', 'sbyte', 'short', 'ushort', 'int', 'uint', 'long', 'ulong', 'int128', 'uint128', 'float',
  'double', 'decimal', 'dateTime', 'dateTimeOffset', 'dateOnly', 'timeOnly', 'guid', 'uri', 'timeSpan', 'bytes'];
const everyPrimitive = () => bytesOf({
  name: SERVICE, kind: 'web', transports: ['http'], format: 'bam-service-description/1', wireFormat: 'bam-wire/1',
  operations: [{
    name: 'Mirror', operationIdentifier: ID('Mirror'), access: 'Read', proof: 'not-required',
    parameters: [{ name: 'value', type: { kind: 'object', type: 'Everything', nullable: false } }],
    returns: { kind: 'object', type: 'Everything', nullable: false },
  }],
  types: [{ name: 'Everything', kind: 'object', members: ALL.map((type) => ({ name: type + 'Value', type: { kind: 'primitive', type, nullable: false } })) }],
});

test('client: every bam-wire/1 primitive, both ways', async () => {
  const actor = new StandInActor((operation, parameters) => JSON.parse(JSON.stringify(parameters.value)));
  const client = await createServiceClient(actor, await verified(everyPrimitive()));
  const value = {
    stringValue: 's', boolValue: true, charValue: 'c', byteValue: 255, sbyteValue: -128, shortValue: -32768, ushortValue: 65535,
    intValue: -2147483648, uintValue: 4294967295, longValue: -(2n ** 63n), ulongValue: 2n ** 64n - 1n, int128Value: -(2n ** 127n),
    uint128Value: 2n ** 128n - 1n, floatValue: 1.5, doubleValue: -0.25, decimalValue: '-79228162514264337593543950335',
    dateTimeValue: '2026-12-27T10:00:00.0000000Z', dateTimeOffsetValue: '2026-12-27T10:00:00.0000000+00:00', dateOnlyValue: '2026-12-27',
    timeOnlyValue: '10:00:00', guidValue: '6f9619ff-8b86-d011-b42d-00cf4fc964ff', uriValue: 'https://contoso.example/',
    timeSpanValue: '1.02:03:04', bytesValue: new Uint8Array([0, 1, 254, 255]),
  };
  const back = await client.Mirror(value);
  const wire = actor.calls[0].parameters.value;
  assert.equal([wire.longValue, wire.ulongValue, wire.int128Value, wire.uint128Value],
    ['-9223372036854775808', '18446744073709551615', '-170141183460469231731687303715884105728', '340282366920938463463374607431768211455']);
  assert.equal(wire.bytesValue, 'AAH+/w==');
  assert.equal(wire.decimalValue, '-79228162514264337593543950335');
  assert.equal(back, value);
  assert.equal(typeof back.uint128Value, 'bigint');
  // Each type's range, sign and form.
  const refused = {
    byteValue: 256, sbyteValue: -129, ushortValue: -1, uintValue: 2 ** 32, ulongValue: -1n, uint128Value: -1n,
    longValue: 2n ** 63n, int128Value: 2n ** 127n, uint128Value2: 2n ** 128n, decimalValue: 1.5, charValue: 'ab',
    floatValue: Infinity, boolValue: 1, bytesValue: [1], stringValue: 1, ulongValue2: '-0', longValue2: '01', decimalValue2: '012.5', int128Value2: '+1',
  };
  for (const [member, bad] of Object.entries(refused)) {
    const name = member.replace(/2$/, '');
    assert.ok((await assert.rejects(client.Mirror({ ...value, [name]: bad }))) instanceof TypeError, `${member} = ${String(bad)}`);
  }
  // The same rules read results.
  for (const [member, bad] of [['ulongValue', '-1'], ['uint128Value', '-1'], ['longValue', 1], ['int128Value', '1e3'],
    ['uint128Value', (2n ** 128n).toString()], ['bytesValue', 'AAH+/w'], ['decimalValue', 1.5]]) {
    const wrong = new StandInActor(() => ({ ...JSON.parse(JSON.stringify(actor.calls[0].parameters.value)), [member]: bad }));
    const error = await assert.rejects((await createServiceClient(wrong, await verified(everyPrimitive()))).Mirror(value));
    assert.ok(error instanceof BamError && error.mayHaveRun, `${member} = ${bad}`);
  }
  // A negative int128 is a value; a negative uint128 is not.
  await client.Mirror({ ...value, int128Value: -1n });
  // A decimal keeps its scale.
  assert.equal((await client.Mirror({ ...value, decimalValue: '12.50' })).decimalValue, '12.50');
});

test('client: an unknown primitive or an undescribed type is refused', async () => {
  for (const change of [
    (d) => { d.types[0].members[0].type.type = 'half'; },
    (d) => { d.types[0].members[0].type = { kind: 'object', type: 'Nowhere', nullable: false }; },
    (d) => { d.types[0].members[0].type = { kind: 'enum', type: 'Address', nullable: false }; },
    (d) => { delete d.types[0].members[0].type.nullable; },
    (d) => { d.types[0].members[0].type = { kind: 'array', nullable: false }; },
  ]) {
    assert.equal((await refusalOf(createServiceClient(new StandInActor(), await verified(describe(change))))).reason, 'malformed');
  }
});

// The fixture service on the stand-in host, answering in bam-wire/1 as the design says /invoke does when asked.
function sampleService(host, { wireHeader = 'bam-wire/1' } = {}) {
  host.envelopes = [];
  host.routes.set('/invoke', async ({ body, actor }) => {
    const envelope = JSON.parse(text(body));
    host.envelopes.push(envelope);
    if (envelope.Format !== 'bam-wire/1') return { status: 400, body: { detail: 'Unknown format.' } };
    const headers = wireHeader === null ? {} : { 'Bam-Wire-Format': wireHeader };
    const number = envelope.Arguments.number;
    switch (envelope.OperationIdentifier) {
      case ID('Echo'):
        return { status: 200, body: JSON.stringify(`${envelope.Arguments.message}, from ${actor}`), headers };
      case ID('GetOrder'):
        // A JSON number for a 64-bit member is refused, naming it.
        if (typeof number !== 'string') return { status: 400, body: { detail: 'number: a 64-bit integer is text in bam-wire/1.' } };
        return { status: 200, body: { ...ORDER, number }, headers };
      case ID('CancelOrder'):
        return { status: 403, body: { detail: 'The actor may not cancel orders.' }, contentType: 'application/problem+json' };
      case ID('MarkShipped'):
        return { status: 503, body: 'down for maintenance', contentType: 'text/plain' };
      default:
        return { status: 461, body: { detail: 'The operation is not available.' } };
    }
  });
}

async function liveClient({ wireHeader, admitted = true } = {}) {
  const clock = new Clock();
  const host = new StandInHost({ clock: clock.read, admitEveryone: admitted });
  sampleService(host, { wireHeader });
  const actor = new ActorClient(AUDIENCE, 'ada', await MemoryActorKeyStore.create(),
    { audience: host.audience, clock: clock.read, transport: host.transport() });
  await actor.register();
  const description = describe((d) => {
    d.operations.push({ name: 'CancelOrder', operationIdentifier: ID('CancelOrder'), access: 'Write', proof: 'required',
      parameters: [{ name: 'number', type: { kind: 'primitive', type: 'long', nullable: false } }], returns: null });
  });
  return { host, actor, client: await createServiceClient(actor, await verified(description)) };
}

test('live: a generated call goes through ActorClient.invoke, with a token and a request proof the host accepts', async () => {
  const { host, client } = await liveClient();
  assert.equal(await client.Echo('hello'), 'hello, from ada');
  const order = await client.GetOrder(9007199254740993n);
  assert.equal(order.number, 9007199254740993n);
  assert.equal(host.envelopes.map((envelope) => envelope.Format), ['bam-wire/1', 'bam-wire/1']);
  assert.equal(host.envelopes[1], { OperationIdentifier: ID('GetOrder'), Arguments: { number: '9007199254740993' }, Format: 'bam-wire/1' });
  assert.equal(host.tokensIssued, 1);
});

test('live: a refusal reaches the caller with the host\'s status and reason, without the format header', async () => {
  const { host, client } = await liveClient();
  const forbidden = await assert.rejects(client.CancelOrder(1n));
  assert.ok(forbidden instanceof BamError);
  assert.equal([forbidden.status, forbidden.detail, forbidden.mayHaveRun], [403, 'The actor may not cancel orders.', false]);
  const down = await assert.rejects(client.MarkShipped(1n));
  assert.equal([down.status, down.detail, down.mayHaveRun], [503, 'down for maintenance', false]);
  assert.equal(host.envelopes.length, 2);
});

test('live: a 200 without Bam-Wire-Format: bam-wire/1 may have run, and is not tried again', async () => {
  for (const wireHeader of [null, 'bam-wire/2', 'BAM-WIRE/1']) {
    const { host, client } = await liveClient({ wireHeader });
    const error = await assert.rejects(client.Echo('hello'));
    assert.ok(error instanceof BamError, String(error));
    assert.equal([error.status, error.mayHaveRun], [200, true], String(wireHeader));
    assert.ok(error.detail.includes('may have run'), error.detail);
    assert.equal(host.envelopes.length, 1, 'sent once');
  }
});

test('live: a 200 in bam-wire/1 that can\'t be read as JSON may have run, and is not tried again', async () => {
  for (const body of [utf8('{"trunc'), new Uint8Array([0x22, 0xff, 0xfe, 0x22]), utf8('not json')]) {
    const transport = { sent: 0, async send() {
      this.sent += 1;
      return new Response(200, { 'content-type': 'application/json', 'bam-wire-format': 'bam-wire/1' }, body);
    } };
    const actor = new ActorClient(AUDIENCE, 'ada', await MemoryActorKeyStore.create(), { serverTokens: false, audience: AUDIENCE, transport });
    const error = await assert.rejects(actor.invoke(ID('PlaceOrder'), {}, { format: 'bam-wire/1' }));
    assert.ok(error instanceof BamError, String(error));
    assert.equal([error.status, error.mayHaveRun], [200, true], text(body));
    assert.ok(error.detail.includes('may have run'), error.detail);
    assert.equal(transport.sent, 1, 'sent once');
  }
});

test('live: an empty 200 in bam-wire/1 is unreadable where a result is described, and nothing where none is', async () => {
  const transport = { sent: 0, async send() {
    this.sent += 1;
    return new Response(200, { 'content-type': 'application/json', 'bam-wire-format': 'bam-wire/1' }, new Uint8Array(0));
  } };
  const actor = new ActorClient(AUDIENCE, 'ada', await MemoryActorKeyStore.create(), { serverTokens: false, audience: AUDIENCE, transport });
  const client = await createServiceClient(actor, await verified(bodyOf('served')));
  // GetOrder's result is nullable, so an emptied reply must not read as "no order".
  for (const call of [() => client.GetOrder(1n), () => client.Echo('hello')]) {
    const error = await assert.rejects(call());
    assert.ok(error instanceof BamError, String(error));
    assert.equal([error.status, error.mayHaveRun], [200, true]);
  }
  assert.equal(transport.sent, 2, 'each sent once');
  // MarkShipped describes no result, so an empty answer is its answer.
  assert.equal(await client.MarkShipped(1n), undefined);
  // invoke itself still reads an empty 200 as null unless asked otherwise.
  assert.equal(await actor.invoke(ID('Echo'), {}, { format: 'bam-wire/1' }), null);
});

test('live: invoke without a format is unchanged', async () => {
  const transport = { sent: [], async send(method, target, headers, body) {
    this.sent.push(JSON.parse(text(body)));
    return new Response(200, { 'content-type': 'application/json' }, utf8('{"a":1}'));
  } };
  const actor = new ActorClient(AUDIENCE, 'ada', await MemoryActorKeyStore.create(), { serverTokens: false, audience: AUDIENCE, transport });
  assert.equal(await actor.invoke('Sample.Greeter+Greet, Sample', { name: 'Ada' }), { a: 1 });
  assert.equal(transport.sent[0], { OperationIdentifier: 'Sample.Greeter+Greet, Sample', Arguments: { name: 'Ada' } });
  await assert.rejects(actor.invoke('x', {}, { format: '' }));
  assert.equal(actor.origin, AUDIENCE);
});

test('live: loadServiceClient fetches the host keys and the description, checks it, and builds the client', async () => {
  const clock = new Clock();
  const host = new StandInHost({ clock: clock.read, admitEveryone: true });
  sampleService(host);
  const item = statementVectors.accepted[0];
  const [current] = statementVectors.keys;
  host.publicRoutes.set('/actor/server-key', async () => ({ status: 200,
    body: { current: { publicKey: b64urlEncode(b64Decode(current.spkiNamedCurveBase64)), fingerprint: current.fingerprint } } }));
  let asked = null;
  host.routes.set('/clients/SampleService.json', async ({ method, actor }) => {
    asked = [method, actor];
    return { status: 200, body: bodyOf(item.body), headers: { 'Bam-Client-Statement': item.header } };
  });
  const actor = new ActorClient(AUDIENCE, 'ada', await MemoryActorKeyStore.create(), { audience: host.audience, clock: clock.read,
    transport: host.transport() });
  await actor.register();
  const memory = new ClientStatementMemory();
  const client = await loadServiceClient(actor, { service: SERVICE, pins: [HOST_PIN], clock: clock.read, memory });
  assert.equal(asked, ['GET', 'ada']);
  assert.equal(serviceClientInfo(client).list, 'Execute');
  assert.equal(await client.Echo('hi'), 'hi, from ada');
  // Another pin refuses it, and so does a name that isn't a service name.
  const refusal = await assert.rejects(loadServiceClient(actor, { service: SERVICE, pins: ['0'.repeat(64)], clock: clock.read, memory }));
  assert.equal(refusal.reason, 'signature');
  await assert.rejects(loadServiceClient(actor, { service: '../admin', pins: [HOST_PIN], clock: clock.read, memory }));
  // A missing service is the host's 404.
  host.routes.set('/clients/Other.json', async () => ({ status: 404, body: { detail: 'Not found.' } }));
  const missing = await assert.rejects(loadServiceClient(actor, { service: 'Other', pins: [HOST_PIN], clock: clock.read, memory }));
  assert.equal(missing.status, 404);
  pageStatementMemory.forget();
});
