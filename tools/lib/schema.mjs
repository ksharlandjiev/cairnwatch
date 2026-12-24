// Small JSON Schema validator for the subset used in schema/ (draft 2020-12 keywords).
// Supports: type (string or array), enum, const, pattern, minLength, maxLength, minItems, maxItems,
// uniqueItems, items, required, properties, additionalProperties:false, $ref to "#/$defs/..".
// Unknown keywords are ignored on purpose; the schemas in this repo only use the ones above.

function typeOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (Number.isInteger(v)) return 'integer';
  return typeof v;
}

function typeMatches(t, v) {
  const actual = typeOf(v);
  if (t === 'number') return actual === 'number' || actual === 'integer';
  return actual === t;
}

export function validateSchema(schema, data, root = schema, at = '$') {
  const errors = [];
  const fail = (msg) => errors.push(`${at}: ${msg}`);

  if (schema.$ref) {
    const m = /^#\/\$defs\/(.+)$/.exec(schema.$ref);
    const target = m && root.$defs && root.$defs[m[1]];
    if (!target) { fail(`unresolved $ref ${schema.$ref}`); return errors; }
    return validateSchema(target, data, root, at);
  }
  if ('const' in schema && JSON.stringify(schema.const) !== JSON.stringify(data)) fail(`must equal ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.some((e) => JSON.stringify(e) === JSON.stringify(data))) fail(`must be one of ${schema.enum.join(', ')} (got ${JSON.stringify(data)})`);
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => typeMatches(t, data))) { fail(`must be ${types.join(' or ')} (got ${typeOf(data)})`); return errors; }
  }
  if (typeof data === 'string') {
    if (schema.minLength !== undefined && data.length < schema.minLength) fail(`shorter than ${schema.minLength}`);
    if (schema.maxLength !== undefined && data.length > schema.maxLength) fail(`longer than ${schema.maxLength}`);
    if (schema.pattern && !new RegExp(schema.pattern, 'u').test(data)) fail(`does not match pattern ${schema.pattern}`);
  }
  if (Array.isArray(data)) {
    if (schema.minItems !== undefined && data.length < schema.minItems) fail(`needs at least ${schema.minItems} items`);
    if (schema.maxItems !== undefined && data.length > schema.maxItems) fail(`has more than ${schema.maxItems} items`);
    if (schema.uniqueItems && new Set(data.map((d) => JSON.stringify(d))).size !== data.length) fail('items must be unique');
    if (schema.items) data.forEach((item, i) => errors.push(...validateSchema(schema.items, item, root, `${at}[${i}]`)));
  }
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    for (const r of schema.required || []) if (!(r in data)) fail(`missing required property "${r}"`);
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(data)) {
      if (k in props) errors.push(...validateSchema(props[k], v, root, `${at}.${k}`));
      else if (schema.additionalProperties === false) fail(`unknown property "${k}"`);
    }
  }
  return errors;
}
