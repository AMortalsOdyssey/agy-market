/**
 * Strip single-line `//`, block `/* ... *\/` comments, and trailing commas from JSONC
 * while preserving strings accurately (including `", ]"` inside string values).
 * Matches Antigravity's JSONC plugin.json loader.
 */
export function parseJsonc(raw: string): unknown {
  let noComments = '';
  let i = 0;
  let inString = false;
  let escaped = false;

  while (i < raw.length) {
    const ch = raw[i]!;
    const next = raw[i + 1];
    if (inString) {
      noComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      noComments += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < raw.length && raw[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      let closed = false;
      while (i < raw.length) {
        if (raw[i] === '*' && raw[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new SyntaxError('Unterminated block comment in JSONC');
      }
      continue;
    }
    noComments += ch;
    i += 1;
  }

  // Strip trailing commas before } or ] ONLY outside string literals
  let cleaned = '';
  inString = false;
  escaped = false;
  for (let j = 0; j < noComments.length; j += 1) {
    const ch = noComments[j]!;
    if (inString) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < noComments.length && /\s/.test(noComments[k]!)) k += 1;
      const after = noComments[k];
      if (after === '}' || after === ']') {
        continue;
      }
    }
    cleaned += ch;
  }

  return JSON.parse(cleaned);
}
