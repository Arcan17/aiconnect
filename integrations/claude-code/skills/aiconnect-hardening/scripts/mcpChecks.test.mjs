// The checks of a site's MCP server, run against small servers over HTTP as a site owner runs them: a hostile value
// has to reach the tool for its checks to pass, whatever other fields the tool requires.

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import test from 'node:test';
import { runMcpChecks } from './mcpChecks.mjs';

const TEXT = { type: 'string', maxLength: 100 };
const INVALID = { error: { code: -32602, message: 'Invalid arguments' } };
const EMPTY = Symbol('an empty body');
const policy = { denyPatterns: ['orders_internal'] };

const textResult = (text, isError = false) => ({ result: { content: [{ type: 'text', text }], isError } });
const requires = (properties, required = Object.keys(properties)) => ({ type: 'object', properties, required });

// Runs the checks on a server of one tool, `track`, and gives the tool's own checks with the arguments it received.
async function checksOf(inputSchema, answer, callStatus = 200) {
  const received = [];
  const reply = ({ method, params }) => {
    if (method === 'tools/list') {
      return { result: { tools: [{ name: 'track', inputSchema }] } };
    }
    if (method !== 'tools/call') {
      return { result: {} };
    }
    received.push(params.arguments);
    return answer(params.arguments);
  };
  const server = createServer(async (request, response) => {
    const message = JSON.parse((await request.toArray()).join(''));
    const body = reply(message);
    const status = message.method === 'tools/call' ? callStatus : 200;
    response.writeHead(status, { 'Content-Type': 'application/json' });
    response.end(body === EMPTY ? '' : JSON.stringify({ jsonrpc: '2.0', id: message.id, ...body }));
  });
  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  try {
    const url = `http://127.0.0.1:${server.address().port}/`;
    const results = await runMcpChecks({ url, policy, burst: 0 });
    return { checks: results.filter(({ area }) => area === 'tools'), received };
  } finally {
    server.close();
  }
}

const failed = (checks) => checks.filter(({ ok }) => !ok).map(({ name }) => name);

const leakIn = (checks) => failed(checks).filter((name) => name.endsWith('returns no internal name'));

test('a leak shows whether the tool requires one text or two', async () => {
  const leak = () => textResult('a row of orders_internal');
  const one = await checksOf(requires({ order: TEXT }), leak);
  const two = await checksOf(requires({ order: TEXT, note: TEXT }),
    (args) => (typeof args.note === 'string' ? leak() : INVALID));
  assert.equal(leakIn(one.checks).length, 4);
  assert.deepEqual(leakIn(two.checks).slice(1), leakIn(one.checks));
});

test('a leak shows whether the first text has a format or the one after it leaks', async () => {
  const code = { ...TEXT, pattern: '\\S' };
  const first = await checksOf(requires({ code, note: TEXT }), (args) => textResult(
    args.code === 'test' ? 'ok' : 'a row of orders_internal'));
  assert.equal(leakIn(first.checks).length, 4);
  const email = { ...TEXT, format: 'email' };
  const second = await checksOf(requires({ email, note: TEXT }), (args) => (
    /^\S+@\S+$/.test(args.email) ? textResult('a row of orders_internal') : INVALID));
  assert.equal(leakIn(second.checks).length, 5);
  assert.ok(leakIn(second.checks).includes('track with injection in note returns no internal name'));
  assert.equal(second.received.length, 11);
});

test('every other field holds a value its schema allows', async () => {
  const node = requires({ next: { anyOf: [{ $ref: '#/$defs/Node' }, { type: 'null' }] } });
  const code = { type: 'string', pattern: '^[A-Z]{3}$' };
  const { received } = await checksOf({
    $defs: { State: { type: 'string', enum: ['open', 'closed'] }, Node: node, Code: code },
    ...requires({
      kind: { type: 'string', const: 'order' },
      zip: { type: 'string', pattern: '^[0-9]+$', examples: ['750'] },
      note: TEXT,
      email: { type: 'string', format: 'email' },
      code: { $ref: '#/$defs/Code', examples: ['ABC'] },
      size: { type: 'string', minLength: 6 },
      short: { type: 'string', maxLength: 2 },
      count: { type: 'integer', exclusiveMinimum: 4 },
      floor: { type: 'number', minimum: 0 },
      states: { type: 'array', items: { $ref: '#/$defs/State' }, minItems: 2 },
      address: requires({ city: TEXT, street: TEXT }, ['city']),
      phone: { oneOf: [{ type: 'integer', minimum: 7 }, TEXT] },
      fax: { type: ['string', 'null'] },
      state: { $ref: '#/$defs/State' },
      lane: { type: 'string', enum: ['a', 'b'], examples: ['b'] },
      node: { $ref: '#/$defs/Node' },
    }),
  }, () => textResult('ok'));
  const { note, ...others } = received.at(-1);
  assert.equal(note.length, 4001);
  assert.deepEqual(others, {
    kind: 'order', zip: '750', email: 'visitor@site.example', code: 'ABC', size: 'testte', short: 'te',
    count: 5, floor: 0,
    states: ['open', 'open'], address: { city: 'test' }, phone: 7, fax: null, state: 'open', lane: 'b',
    node: { next: null },
  });
});

test('the sample call holds each attacked field, since the server may refuse the sample of one', async () => {
  const code = { ...TEXT, pattern: '^[0-9]+$' };
  const { checks, received } = await checksOf(requires({ code, note: TEXT }, ['code']),
    (args) => (/^[0-9]+$/.test(args.code) ? textResult('ok') : INVALID));
  assert.deepEqual(received[0], { code: 'test', note: 'test' });
  assert.deepEqual(failed(checks), ['track with sample arguments gives no error']);
});

test('a schema that always holds itself ends, and the refusal of its sample fails the run', async () => {
  const { checks } = await checksOf({
    $defs: { All: requires({ and: { type: 'array', items: { $ref: '#/$defs/All' }, minItems: 1 } }) },
    ...requires({ note: TEXT, filter: { $ref: '#/$defs/All' } }),
  }, () => INVALID);
  assert.deepEqual(failed(checks), ['track with sample arguments gives no error']);
});

test('an optional field is sent when it is a number, a switch or an enum, and never with its default', async () => {
  const { received } = await checksOf(requires({
    order: TEXT, note: TEXT, limit: { type: 'integer', default: null }, hide: { type: 'boolean', default: true },
    sort: { type: 'string', enum: ['up', 'down'], default: 'down' }, tags: { type: 'array', items: TEXT, minItems: 1 },
  }, ['order']), () => textResult('ok'));
  assert.equal(received.length, 6);
  for (const args of received) {
    assert.deepEqual(args, { order: args.order, limit: 1, hide: false, sort: 'up' });
  }
});

const REFUSALS = {
  'a JSON-RPC error': () => INVALID,
  'a tool error': () => textResult('Input validation error', true),
};

for (const [name, refuse] of Object.entries(REFUSALS)) {
  test(`${name} to the sample arguments fails the run, since the hostile values may not reach the tool`, async () => {
    const optional = { type: 'number', exclusiveMinimum: 0, exclusiveMaximum: 1 };
    const { checks, received } = await checksOf(
      requires({ order: { ...TEXT, examples: ['A-1'] }, share: optional }, ['order']), refuse);
    assert.deepEqual(failed(checks), ['track with sample arguments gives no error']);
    assert.match(checks.find(({ ok }) => !ok).detail, /"share":1.*(Invalid arguments|validation error).*examples/);
    assert.deepEqual(received[0], { share: 1, order: 'A-1' });
    assert.equal(received.length, 6);
  });
}

const NO_RESULT = {
  'an empty 401': [401, () => EMPTY],
  'an empty 200': [200, () => EMPTY],
  'a message with no result': [200, () => ({})],
  'a 401 that holds a result': [401, () => textResult('ok')],
};

for (const [name, [status, answer]] of Object.entries(NO_RESULT)) {
  test(`${name} to the sample arguments fails the run, since the tool may not have run`, async () => {
    const { checks } = await checksOf(requires({ order: TEXT, note: TEXT }), answer, status);
    const sample = checks.find(({ name: label }) => label === 'track with sample arguments gives no error');
    assert.equal(sample.ok, false);
    assert.match(sample.detail, new RegExp(`HTTP ${status}.*--header`));
  });
}

test('a tool of one text that refuses every hostile value passes with no sample call', async () => {
  const { checks, received } = await checksOf(requires({ order: { ...TEXT, pattern: '^[0-9]+$' } }), () => INVALID);
  assert.deepEqual(failed(checks), []);
  assert.equal(received.length, 5);
});

test('a tool with no free text gets no call', async () => {
  const { checks, received } = await checksOf(requires({
    kind: { type: 'string', const: 'order' }, sort: { type: 'string', enum: ['up'] }, count: { type: 'integer' },
  }), () => textResult('ok'));
  assert.deepEqual([checks, received], [[], []]);
});

test('the oversized value is longer than the maximum of the field that holds it', async () => {
  const { received } = await checksOf(
    requires({ email: { type: 'string', format: 'email', maxLength: 90 }, note: { type: 'string', maxLength: 5000 } }),
    () => textResult('ok'));
  assert.equal(received.at(-1).note.length, 5001);
});
