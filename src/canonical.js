// Canonical JSON (C1 3.2), byte for byte what OLaunch's Python writes with
// json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
// encoded as UTF-8:
//
// - keys sorted by Unicode code point (Python's str order), not by UTF-16 unit (JS's default
//   sort), which differ for characters outside the Basic Multilingual Plane;
// - strings escaped as Python escapes them with ensure_ascii=False: \" \\ \b \f \n \r \t and
//   \u00XX (lower-case hex) for the other control characters, everything else as is. That is
//   exactly JSON.stringify's escaping for well-formed strings; a lone surrogate, which Python
//   can't encode, is refused;
// - numbers: integers only by default (Python writes 1.0 as "1.0" where JS has lost the ".0", so a
//   float can't be reproduced). The 'js' mode writes any finite number as JSON.stringify does, for
//   values whose bytes only the relay itself compares (tools_hash).

export class CanonicalError extends TypeError {}

export function compareCodePoints(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ca = a.codePointAt(i);
    const cb = b.codePointAt(j);
    if (ca !== cb) return ca - cb;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  return (a.length - i) - (b.length - j);
}

function str(s) {
  if (!s.isWellFormed()) throw new CanonicalError('lone surrogate');
  return JSON.stringify(s);
}

function write(value, numbers, depth) {
  if (depth > 128) throw new CanonicalError('too deep');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return str(value);
    case 'number':
      if (numbers === 'js') {
        if (!Number.isFinite(value)) throw new CanonicalError('not finite');
        return JSON.stringify(value);
      }
      if (!Number.isSafeInteger(value)) throw new CanonicalError('not an integer');
      return String(value === 0 ? 0 : value);
    case 'object': {
      if (Array.isArray(value)) {
        return `[${value.map((v) => write(v, numbers, depth + 1)).join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) throw new CanonicalError('not a plain object');
      const keys = Object.keys(value).sort(compareCodePoints);
      const parts = [];
      for (const key of keys) {
        if (value[key] === undefined) throw new CanonicalError('undefined value');
        parts.push(`${str(key)}:${write(value[key], numbers, depth + 1)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new CanonicalError(`not JSON: ${typeof value}`);
  }
}

export function canonicalJson(value, { numbers = 'integer' } = {}) {
  return write(value, numbers, 0);
}

export function canonicalBytes(value, options) {
  return Buffer.from(canonicalJson(value, options), 'utf8');
}
