// Typed service clients built at run time from a bam-service-description/1 document.
//
// A page fetches GET /clients/{service}.json with its actor token, checks the host's BAM-CLIENT-STATEMENT-1 over the
// bytes it received, and builds a client from the checked description. No downloaded code runs. See "The .js file"
// and "Data types (bam-wire/1)" in the generated service clients design (threeheadz-tracker#63).
import { BamError, refusalOf } from './client.js';
import { canonicalOrigin } from './canonical.js';
import {
  CLIENT_STATEMENT_HEADER, isVerifiedClientStatement, pageStatementMemory, readHostKeys, verifyClientStatement,
} from './client-statement.js';
import { b64Decode, b64Encode, fromUtf8 } from './encoding.js';

export const DESCRIPTION_FORMAT = 'bam-service-description/1';
export const WIRE_FORMAT = 'bam-wire/1';
export const WIRE_FORMAT_HEADER = 'Bam-Wire-Format';

/**
 * Names a description may not use for a service, operation, parameter, type or member. JavaScript's reserved words
 * and literals, names strict code can't bind, the members every object inherits, and then (an object with a then
 * method is taken for a promise). bam.generators#65's JavaScript IdentifierPolicy is meant to use the same list, so a
 * service that builds here also generates there, and the other way round.
 */
export const RESERVED_NAMES = Object.freeze([
  // Reserved words and literals (ECMAScript, strict mode included).
  'await', 'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger', 'default', 'delete', 'do', 'else', 'enum',
  'export', 'extends', 'false', 'finally', 'for', 'function', 'if', 'implements', 'import', 'in', 'instanceof',
  'interface', 'let', 'new', 'null', 'package', 'private', 'protected', 'public', 'return', 'static', 'super', 'switch',
  'this', 'throw', 'true', 'try', 'typeof', 'var', 'void', 'while', 'with', 'yield',
  // Names strict code can't bind, and globals a module must not shadow.
  'arguments', 'eval', 'undefined', 'NaN', 'Infinity',
  // What every object inherits.
  'constructor', 'prototype', '__proto__', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString',
  'toString', 'valueOf', '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__',
  // An object with a then method is taken for a promise (catch and finally are reserved words above).
  'then',
]);
const RESERVED = new Set(RESERVED_NAMES);
const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/** Whether a name from a description may be used: plain ASCII identifier characters, and not in RESERVED_NAMES. */
export function isUsableName(name) {
  return typeof name === 'string' && IDENTIFIER.test(name) && !RESERVED.has(name);
}

/**
 * A description the client will not build from. reason names why: format, kind, wire-format, name,
 * operation-identifier, identifier, audience, language or malformed.
 */
export class ServiceDescriptionRefusal extends Error {
  constructor(reason, message) {
    super(message);
    this.name = 'ServiceDescriptionRefusal';
    this.reason = reason;
  }
}

const refuse = (reason, message) => {
  throw new ServiceDescriptionRefusal(reason, message);
};

// The bam-wire/1 primitives. Integers that fit a JavaScript number exactly travel as JSON numbers; 64-bit and wider
// integers travel as decimal text and are bigint here; decimal travels as text and stays text.
const SMALL_INTEGERS = {
  byte: [0, 255], sbyte: [-128, 127], short: [-32768, 32767], ushort: [0, 65535],
  int: [-2147483648, 2147483647], uint: [0, 4294967295],
};
const BIG_INTEGERS = {
  long: [-(2n ** 63n), 2n ** 63n - 1n], ulong: [0n, 2n ** 64n - 1n],
  int128: [-(2n ** 127n), 2n ** 127n - 1n], uint128: [0n, 2n ** 128n - 1n],
};
const TEXT = ['string', 'dateTime', 'dateTimeOffset', 'dateOnly', 'timeOnly', 'guid', 'uri', 'timeSpan'];
const PRIMITIVES = new Set([
  ...Object.keys(SMALL_INTEGERS), ...Object.keys(BIG_INTEGERS), ...TEXT, 'bool', 'char', 'float', 'double', 'decimal', 'bytes',
]);
const INTEGER_TEXT = /^(0|-?[1-9][0-9]*)$/;
// As .NET's invariant ToString writes them: an optional '-', no '+', no leading zeros, no exponent; a decimal keeps its
// scale ("12.50").
const DECIMAL_TEXT = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?$/;

const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Uint8Array);
// An argument for an object or a map is a plain object. A Map, a Date or a class instance would otherwise go as its
// own enumerable properties, usually {}, with no error.
const isPlainObject = (value) => {
  if (value === null || typeof value !== 'object') return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
};
// The longest decimal text any described integer can need: int128's minimum, with its sign, is 40 characters.
// Longer text is refused before it is turned into a BigInt, which costs time in its length.
const MAX_INTEGER_TEXT = 40;
const isIntegerText = (value) => typeof value === 'string' && value.length <= MAX_INTEGER_TEXT && INTEGER_TEXT.test(value);
const own = (value, name) => Object.prototype.hasOwnProperty.call(value, name);
// Defines rather than assigns, so a key such as __proto__ from data is an ordinary property.
const put = (target, name, value) => Object.defineProperty(target, name, { value, enumerable: true, writable: true, configurable: true });

function readTypeReference(reference, types, where) {
  if (!isRecord(reference) || typeof reference.nullable !== 'boolean') refuse('malformed', `${where}: not a type reference.`);
  switch (reference.kind) {
    case 'primitive':
      if (!PRIMITIVES.has(reference.type)) refuse('malformed', `${where}: ${JSON.stringify(reference.type)} is not a bam-wire/1 type.`);
      break;
    case 'object':
    case 'enum':
    case 'flags':
      if (types.get(reference.type)?.kind !== reference.kind) {
        refuse('malformed', `${where}: ${JSON.stringify(reference.type)} is not a described ${reference.kind} type.`);
      }
      break;
    case 'array':
      readTypeReference(reference.element, types, `${where} element`);
      break;
    case 'map':
      readTypeReference(reference.value, types, `${where} value`);
      break;
    default:
      refuse('malformed', `${where}: ${JSON.stringify(reference.kind)} is not a kind of type.`);
  }
}

function checkName(name, what) {
  if (!isUsableName(name)) refuse('identifier', `The ${what} name ${JSON.stringify(name)} can't be used in JavaScript.`);
}

// "<namespace>.<type>+<method>, <assembly>", as /invoke reads it.
const OPERATION_IDENTIFIER = /^([^\s,+]+(?:\+[^\s,+]+)*)\+([^\s,+.]+), ([^\s,]+)$/;

/** Checks a parsed description and returns it frozen, or throws ServiceDescriptionRefusal. */
function readDescription(description, service) {
  if (!isRecord(description)) refuse('malformed', 'The description is not a JSON object.');
  if (description.format !== DESCRIPTION_FORMAT) {
    refuse('format', `The description's format is ${JSON.stringify(description.format)}, not ${DESCRIPTION_FORMAT}.`);
  }
  if (description.kind === 'peer') refuse('kind', 'Peer clients aren\'t supported yet: only a description of kind web builds a client.');
  if (description.kind !== 'web') refuse('kind', `The description's kind is ${JSON.stringify(description.kind)}, not web.`);
  if (description.wireFormat !== WIRE_FORMAT) {
    refuse('wire-format', `The description's wire format is ${JSON.stringify(description.wireFormat)}, not ${WIRE_FORMAT}.`);
  }
  if (description.name !== service) refuse('name', `The description is for ${JSON.stringify(description.name)}, not ${service}.`);
  checkName(description.name, 'service');
  if (!Array.isArray(description.types) || !Array.isArray(description.operations)) {
    refuse('malformed', 'The description has no types or no operations.');
  }

  const types = new Map();
  for (const type of description.types) {
    if (!isRecord(type)) refuse('malformed', 'A type is not an object.');
    checkName(type.name, 'type');
    if (types.has(type.name)) refuse('malformed', `The type ${type.name} is described twice.`);
    types.set(type.name, type);
  }
  for (const type of description.types) {
    if (type.kind === 'object') {
      if (!Array.isArray(type.members)) refuse('malformed', `The type ${type.name} has no members.`);
      const names = new Set();
      for (const member of type.members) {
        checkName(member?.name, `member (of ${type.name})`);
        if (names.has(member.name)) refuse('malformed', `${type.name}.${member.name} is described twice.`);
        names.add(member.name);
        readTypeReference(member.type, types, `${type.name}.${member.name}`);
      }
    } else if (type.kind === 'enum' || type.kind === 'flags') {
      if (!Array.isArray(type.values) || type.values.some((value) => typeof value !== 'string' || !value) ||
          new Set(type.values).size !== type.values.length) {
        refuse('malformed', `The ${type.kind} ${type.name} has no list of distinct names.`);
      }
    } else {
      refuse('malformed', `${JSON.stringify(type.kind)} is not a kind of described type.`);
    }
  }

  let target = null;
  const operations = new Set();
  for (const operation of description.operations) {
    if (!isRecord(operation)) refuse('malformed', 'An operation is not an object.');
    checkName(operation.name, 'operation');
    if (operations.has(operation.name)) refuse('malformed', `The operation ${operation.name} is described twice.`);
    operations.add(operation.name);
    const parsed = typeof operation.operationIdentifier === 'string' ? OPERATION_IDENTIFIER.exec(operation.operationIdentifier) : null;
    const typeName = parsed?.[1].split(/[.+]/).at(-1);
    const where = parsed ? `${parsed[1]}, ${parsed[3]}` : null;
    if (parsed === null || typeName !== description.name || parsed[2] !== operation.name || (target !== null && where !== target)) {
      refuse('operation-identifier', `The operation ${operation.name} is described as ${JSON.stringify(operation.operationIdentifier)}, ` +
        `which does not name ${description.name}'s method ${operation.name}.`);
    }
    target = where;
    if (!Array.isArray(operation.parameters)) refuse('malformed', `The operation ${operation.name} has no parameters list.`);
    const parameters = new Set();
    for (const parameter of operation.parameters) {
      checkName(parameter?.name, `parameter (of ${operation.name})`);
      if (parameters.has(parameter.name)) refuse('malformed', `${operation.name} has two parameters named ${parameter.name}.`);
      parameters.add(parameter.name);
      readTypeReference(parameter.type, types, `${operation.name}(${parameter.name})`);
    }
    if (operation.returns !== null) readTypeReference(operation.returns, types, `${operation.name} returns`);
  }
  return { description: deepFreeze(description), types };
}

function deepFreeze(value) {
  if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

/** A value of a type, written for bam-wire/1. Throws TypeError, naming where, when value isn't one. */
function toWire(reference, value, types, where) {
  if (value === null || value === undefined) {
    if (reference.nullable) return null;
    throw new TypeError(`${where} is required.`);
  }
  const wrong = (what) => new TypeError(`${where} is ${what}.`);
  switch (reference.kind) {
    case 'primitive': {
      const name = reference.type;
      if (name in BIG_INTEGERS) {
        let number;
        if (typeof value === 'bigint') number = value;
        else if (typeof value === 'number' && Number.isSafeInteger(value)) number = BigInt(value);
        else if (isIntegerText(value)) number = BigInt(value);
        else throw wrong(`a ${name}: a bigint, a safe integer or decimal digits`);
        const [low, high] = BIG_INTEGERS[name];
        if (number < low || number > high) throw wrong(`out of range for a ${name}`);
        return number.toString();
      }
      if (name in SMALL_INTEGERS) {
        const [low, high] = SMALL_INTEGERS[name];
        if (!Number.isInteger(value) || value < low || value > high) throw wrong(`a ${name} (a whole number from ${low} to ${high})`);
        return value;
      }
      if (name === 'float' || name === 'double') {
        if (typeof value !== 'number' || !Number.isFinite(value)) throw wrong(`a ${name} (a finite number)`);
        return value;
      }
      if (name === 'decimal') {
        // Never a number: a number has already lost what a decimal keeps.
        if (typeof value === 'bigint') return value.toString();
        if (typeof value !== 'string' || !DECIMAL_TEXT.test(value)) throw wrong('a decimal (text such as "12.50")');
        return value;
      }
      if (name === 'bool') {
        if (typeof value !== 'boolean') throw wrong('a boolean');
        return value;
      }
      if (name === 'char') {
        if (typeof value !== 'string' || value.length !== 1) throw wrong('one character');
        return value;
      }
      if (name === 'bytes') {
        if (!(value instanceof Uint8Array)) throw wrong('a Uint8Array');
        return b64Encode(value);
      }
      if (typeof value !== 'string') throw wrong('a string');
      return value;
    }
    case 'enum': {
      if (!types.get(reference.type).values.includes(value)) throw wrong(`one of ${reference.type}'s names`);
      return value;
    }
    case 'flags': {
      const names = types.get(reference.type).values;
      if (!Array.isArray(value) || value.some((item) => !names.includes(item)) || new Set(value).size !== value.length) {
        throw wrong(`a list of ${reference.type}'s names`);
      }
      // A flags value is its single-bit names in declaration order; none set is [].
      return names.filter((name) => value.includes(name));
    }
    case 'array':
      if (!Array.isArray(value)) throw wrong('an array');
      // Array.from visits holes too, so new Array(2) is checked as two missing items rather than sent as [null, null].
      return Array.from(value, (item, index) => toWire(reference.element, item, types, `${where}[${index}]`));
    case 'map': {
      if (!isPlainObject(value)) throw wrong('a plain object (not a Map or a class instance)');
      const out = {};
      for (const [name, item] of Object.entries(value)) put(out, name, toWire(reference.value, item, types, `${where}[${JSON.stringify(name)}]`));
      return out;
    }
    default: {
      if (!isPlainObject(value)) throw wrong(`a ${reference.type}: a plain object (not a Map or a class instance)`);
      const members = types.get(reference.type).members;
      const known = new Set(members.map((member) => member.name));
      const unknown = Object.keys(value).find((name) => !known.has(name));
      if (unknown !== undefined) throw new TypeError(`${where} has ${JSON.stringify(unknown)}, which ${reference.type} doesn't.`);
      const out = {};
      for (const member of members) {
        put(out, member.name, toWire(member.type, own(value, member.name) ? value[member.name] : undefined, types, `${where}.${member.name}`));
      }
      return out;
    }
  }
}

/** A bam-wire/1 value read as a type. Throws Error, naming where, when the value doesn't match. */
function fromWire(reference, value, types, where) {
  const wrong = (what) => new Error(`${where} is not ${what}.`);
  if (value === null || value === undefined) {
    if (reference.nullable) return null;
    throw wrong('there');
  }
  switch (reference.kind) {
    case 'primitive': {
      const name = reference.type;
      if (name in BIG_INTEGERS) {
        // bam-wire/1 writes these as text; a JSON number here has already been rounded by JSON.parse.
        if (!isIntegerText(value)) throw wrong(`a ${name} written as decimal text`);
        const number = BigInt(value);
        const [low, high] = BIG_INTEGERS[name];
        if (number < low || number > high) throw wrong(`in range for a ${name}`);
        return number;
      }
      if (name in SMALL_INTEGERS) {
        const [low, high] = SMALL_INTEGERS[name];
        if (!Number.isInteger(value) || value < low || value > high) throw wrong(`a ${name}`);
        return value;
      }
      if (name === 'float' || name === 'double') {
        if (typeof value !== 'number') throw wrong(`a ${name}`);
        return value;
      }
      if (name === 'decimal') {
        if (typeof value !== 'string' || !DECIMAL_TEXT.test(value)) throw wrong('a decimal written as text');
        return value;
      }
      if (name === 'bool') {
        if (typeof value !== 'boolean') throw wrong('a boolean');
        return value;
      }
      if (name === 'char') {
        if (typeof value !== 'string' || value.length !== 1) throw wrong('one character');
        return value;
      }
      if (name === 'bytes') {
        try {
          return b64Decode(value);
        } catch {
          throw wrong('base64');
        }
      }
      if (typeof value !== 'string') throw wrong('a string');
      return value;
    }
    case 'enum':
      if (!types.get(reference.type).values.includes(value)) throw wrong(`one of ${reference.type}'s names`);
      return value;
    case 'flags': {
      const names = types.get(reference.type).values;
      if (!Array.isArray(value) || value.some((item) => !names.includes(item)) || new Set(value).size !== value.length) {
        throw wrong(`a list of ${reference.type}'s names`);
      }
      return names.filter((name) => value.includes(name));
    }
    case 'array':
      if (!Array.isArray(value)) throw wrong('an array');
      return value.map((item, index) => fromWire(reference.element, item, types, `${where}[${index}]`));
    case 'map': {
      if (!isPlainObject(value)) throw wrong('a plain object (not a Map or a class instance)');
      const out = {};
      for (const [name, item] of Object.entries(value)) put(out, name, fromWire(reference.value, item, types, `${where}[${JSON.stringify(name)}]`));
      return out;
    }
    default: {
      if (!isPlainObject(value)) throw wrong(`a ${reference.type}: a plain object (not a Map or a class instance)`);
      const out = {};
      // Members the description doesn't name are left out.
      for (const member of types.get(reference.type).members) {
        put(out, member.name, fromWire(member.type, own(value, member.name) ? value[member.name] : undefined, types, `${where}.${member.name}`));
      }
      return out;
    }
  }
}

const descriptions = new WeakMap();

/** What a client from createServiceClient was built from: { description, list, listChange, signedAt }. */
export function serviceClientInfo(client) {
  return descriptions.get(client) ?? null;
}

function originOf(actor) {
  if (actor === null || typeof actor !== 'object' || typeof actor.invoke !== 'function') {
    throw new TypeError('actor is an ActorClient.');
  }
  return canonicalOrigin(actor.origin);
}

/**
 * Builds a typed client for one service from a description that passed the statement check.
 *
 * verified is either what verifyClientStatement returned for a json description, or everything that check needs:
 * { body, header, hostKeys, pins, service, expectedList?, clock?, memory? }, whose audience is the actor's origin.
 * There is no way to build from a parsed object.
 *
 * The client has one async method per operation, named as the operation is, taking the parameters in order. Each call
 * goes through actor.invoke with Format: bam-wire/1, and a reply without Bam-Wire-Format: bam-wire/1 is refused.
 * 64-bit and wider integers are bigint both ways (a safe integer or decimal digits are accepted as arguments);
 * decimal is text; bytes are a Uint8Array; enums are their names, and flags a list of single-bit names, in
 * declaration order, [] for none; dates, guids, URIs and time spans are text.
 */
export async function createServiceClient(actor, verified) {
  const origin = originOf(actor);
  let statement = verified;
  if (!isVerifiedClientStatement(verified)) {
    if (!isRecord(verified) || verified instanceof Uint8Array || !('header' in verified) || !('body' in verified)) {
      throw new TypeError('createServiceClient takes what verifyClientStatement returned, or the body, header, host keys and pins ' +
        'to check. It never takes a parsed description.');
    }
    const { body, header, hostKeys, pins, service, expectedList = null, clock, memory = pageStatementMemory } = verified;
    statement = await verifyClientStatement({
      header, body, hostKeys, pins, audience: origin, service, language: 'json', expectedList, memory,
      ...(clock ? { clock } : {}),
    });
  }
  if (statement.language !== 'json') refuse('language', `The statement is for ${statement.language}, not a json description.`);
  if (statement.audience !== origin) {
    refuse('audience', `The description was checked for ${statement.audience}, but this actor calls ${origin}.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fromUtf8(statement.body));
  } catch {
    refuse('malformed', 'The description is not JSON in UTF-8.');
  }
  const { description, types } = readDescription(parsed, statement.service);

  const client = Object.create(null);
  for (const operation of description.operations) {
    const { name, operationIdentifier, parameters, returns } = operation;
    const call = async (...values) => {
      if (values.length > parameters.length) {
        throw new TypeError(`${name} takes ${parameters.length} argument${parameters.length === 1 ? '' : 's'}, not ${values.length}.`);
      }
      const wire = {};
      parameters.forEach((parameter, index) => {
        put(wire, parameter.name, toWire(parameter.type, values[index], types, `${name}(${parameter.name})`));
      });
      const result = await actor.invoke(operationIdentifier, wire, { format: WIRE_FORMAT, requireBody: returns !== null });
      if (returns === null) return undefined;
      try {
        return fromWire(returns, result, types, `${name}'s result`);
      } catch (error) {
        // The host answered 200 in bam-wire/1, so the operation ran; its result just isn't what was described.
        throw new BamError(200, `The reply doesn't match the description: ${error.message}`, null, { mayHaveRun: true });
      }
    };
    Object.defineProperty(call, 'name', { value: name });
    Object.defineProperty(client, name, { value: call, enumerable: true });
  }
  Object.freeze(client);
  descriptions.set(client, Object.freeze({
    description, list: statement.list, listChange: statement.listChange, signedAt: statement.signedAt,
  }));
  return client;
}

/**
 * Fetches a service's description from the host the actor calls, checks its statement, and builds the client.
 *
 * pins are the host key fingerprints the operator gave. hostKeys, when not given, are read from GET
 * /actor/server-key; a key is used only when its own fingerprint is pinned. path is where the host serves clients.
 */
export async function loadServiceClient(actor, {
  service, pins, hostKeys, expectedList = null, clock, memory = pageStatementMemory, path = '/clients',
} = {}) {
  originOf(actor);
  checkName(service, 'service');
  let keys = hostKeys;
  if (keys === undefined) {
    const answer = await actor.send('GET', '/actor/server-key', { proof: false });
    if (answer.status !== 200) throw refusalOf(answer);
    try {
      keys = readHostKeys(JSON.parse(fromUtf8(answer.body)));
    } catch {
      throw new BamError(answer.status, 'The host\'s answer to /actor/server-key could not be read.');
    }
  }
  const answer = await actor.send('GET', `${path}/${service}.json`, { headers: { Accept: 'application/json' } });
  if (answer.status !== 200) throw refusalOf(answer);
  return createServiceClient(actor, {
    body: answer.body, header: answer.header(CLIENT_STATEMENT_HEADER) ?? null, hostKeys: keys, pins, service, expectedList,
    clock, memory,
  });
}
