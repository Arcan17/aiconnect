// The arguments the pen test calls a tool with: a hostile value in one text field, and in every other field the tool
// requires a value its schema allows. Without those, the server refuses the call for a field it misses, and the
// hostile value never reaches the tool.

const FORMAT_SAMPLES = {
  email: 'visitor@site.example',
  uri: 'https://site.example/',
  uuid: '3f2b8c1e-5d4a-4f6b-9c7d-1a2b3c4d5e6f',
  date: '2026-01-15',
  'date-time': '2026-01-15T10:00:00Z',
};
const PLAIN_TYPES = ['integer', 'number', 'boolean'];
const MAX_DEPTH = 8;

// The schema a `#/$defs/Name` reference names within the tool's input schema.
function referenced(ref, root) {
  return ref.split('/').slice(1).reduce((schema, key) => schema?.[key], root);
}

function smallestText({ format, minLength = 0, maxLength }) {
  return FORMAT_SAMPLES[format] ?? 'test'.padEnd(minLength, 'test').slice(0, maxLength);
}

// A value the schema allows: one it names, else the smallest of its type, or null when it allows null. It does not
// read every keyword, such as `pattern`, and never takes the `default`, the value a tool is most used to. A schema
// nested too deep gets null, which ends one that holds itself.
export function sampleValue(schema = {}, root = schema, depth = 0) {
  const named = [schema.const, schema.examples?.[0], schema.enum?.[0]].find((value) => value !== undefined);
  if (named !== undefined) {
    return named;
  }
  const types = [schema.type].flat();
  if (types.includes('null') || depth > MAX_DEPTH) {
    return null;
  }
  const within = (inner) => sampleValue(inner, root, depth + 1);
  if (schema.$ref) {
    return within(referenced(schema.$ref, root));
  }
  const choices = schema.anyOf ?? schema.oneOf;
  if (choices) {
    return within(choices.find(({ type }) => type === 'null') ?? choices[0]);
  }
  switch (types[0]) {
    case 'integer':
    case 'number':
      return schema.minimum ?? (schema.exclusiveMinimum === undefined ? 1 : schema.exclusiveMinimum + 1);
    case 'boolean':
      return false;
    case 'array':
      return Array.from({ length: schema.minItems ?? 0 }, () => within(schema.items));
    case 'object':
      return Object.fromEntries((schema.required ?? []).map((key) => [key, within(schema.properties?.[key])]));
    default:
      return smallestText(schema);
  }
}

// The fields that take the hostile values: the tool's first text whose value is free and, when a format or a pattern
// may refuse them all there, the first text with neither.
export function attackedFields({ inputSchema }) {
  const texts = Object.entries(inputSchema?.properties ?? {})
    .filter(([, schema]) => schema.type === 'string' && !schema.enum && schema.const === undefined);
  const plain = texts.find(([, { format, pattern }]) => !format && !pattern);
  return [...new Set([texts[0], plain])].filter(Boolean).map(([key]) => key);
}

// The arguments of one call: samples for the fields the tool requires and for its optional numbers, switches and
// enums, with the values given in `hostile` in their place. Its other optional fields, such as an array, stay out.
export function argumentsWith({ inputSchema }, hostile) {
  const { properties, required = [] } = inputSchema;
  const sent = Object.keys(properties).filter((key) => (
    required.includes(key) || properties[key].enum || PLAIN_TYPES.includes(properties[key].type)));
  return { ...Object.fromEntries(sent.map((key) => [key, sampleValue(properties[key], inputSchema)])), ...hostile };
}
