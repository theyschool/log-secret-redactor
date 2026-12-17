// Fastest log secret redactor for make.fun.
// Semantics are exactly, in order:
//   s.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]')
//    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]')
//    .replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]')
// computed on the raw bytes. Every pattern names only ASCII and
// \b/\d are ASCII-only without the u flag, so a byte >= 128 behaves
// exactly like the non-ASCII character it encodes: never inside a
// match, never a word character. A latin1 view therefore gives the
// same matches as the decoded text, and untouched bytes copy across
// unchanged. The email regex is the slow pass (it retries its local
// part at every position of every long token), so emails are
// anchored at '@' instead; keys and cards use the native regex
// engine, with card matches then reconciled against the spans the
// first two passes replace.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const inDir = process.argv[2] || '/input';
const outDir = process.argv[3] || '/output';
const name = readdirSync(inDir).find((f) => f.endsWith('.in')) || readdirSync(inDir)[0];
const buf = readFileSync(inDir + '/' + name);
const n = buf.length;
const s = buf.toString('latin1');

// Character classes as bit flags.
const LOCAL = 1, DOMAIN = 2, LETTER = 4, WORD = 8;
const cls = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  if (alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) cls[c] |= LOCAL;
  if (alnum || c === 46 || c === 45) cls[c] |= DOMAIN;
  if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) cls[c] |= LETTER;
  if (alnum || c === 95) cls[c] |= WORD;
}
const RKEY = Buffer.from('[KEY]'), REMAIL = Buffer.from('[EMAIL]'), RCARD = Buffer.from('[CARD]');
const merge = (a, b) => {
  const out = [];
  let i = 0, j = 0;
  while (i < a.length && j < b.length) out.push(a[i][0] <= b[j][0] ? a[i++] : b[j++]);
  while (i < a.length) out.push(a[i++]);
  while (j < b.length) out.push(b[j++]);
  return out;
};

// Pass 1: keys.
const keys = [];
{
  const re = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
  let m;
  while ((m = re.exec(s)) !== null) keys.push([m.index, m.index + m[0].length, RKEY]);
}

// Pass 2: emails on the text with keys already replaced. A key span
// becomes "[KEY]", whose brackets break the local part (the run of
// LOCAL chars ending at '@', cut at the last key end inside it) and
// the domain (the run of DOMAIN chars after '@', cut at the first
// key start inside it). For a given '@' the regex takes the smallest
// local start, i.e. the whole run; the first '@' whose domain
// matches gives the leftmost match, because a match starting
// earlier would need an earlier '@' and a local part cannot contain
// '@'. Domain backtracking picks the rightmost dot preceded by at
// least one domain char and followed by >= 2 letters; the match
// ends after that letter run. Resume after the match.
const emails = [];
{
  let pos = 0; // resume point after the previous email match
  let ki = 0; // first key ending after the current '@'
  for (let a = buf.indexOf(64, 0); a !== -1; a = buf.indexOf(64, a + 1)) {
    if (a < pos) continue;
    while (ki < keys.length && keys[ki][1] <= a) ki++;
    let lo = a;
    while (lo > 0 && (cls[buf[lo - 1]] & LOCAL)) lo--;
    if (lo < pos) lo = pos;
    if (ki > 0 && keys[ki - 1][1] > lo && keys[ki - 1][0] < a) lo = keys[ki - 1][1];
    if (lo >= a) continue;
    let dEnd = a + 1;
    while (dEnd < n && (cls[buf[dEnd]] & DOMAIN)) dEnd++;
    if (ki < keys.length && keys[ki][0] < dEnd) dEnd = keys[ki][0];
    let end = -1;
    for (let d = dEnd - 1; d >= a + 2; d--) {
      if (buf[d] === 46 && d + 2 < dEnd &&
          (cls[buf[d + 1]] & LETTER) && (cls[buf[d + 2]] & LETTER)) {
        end = d + 3;
        while (end < dEnd && (cls[buf[end]] & LETTER)) end++;
        break;
      }
    }
    if (end === -1) continue;
    emails.push([lo, end, REMAIL]);
    pos = end;
  }
}

// Pass 3: cards on the text with keys and emails replaced. A card
// cannot span a replaced span ("[KEY]"/"[EMAIL]" hold no digit, '-'
// or space), so every card lies in a gap between spans, where the
// neighbouring bracket is a non-word character. Cards whose two
// boundaries already hold in the original text are exactly the card
// regex's matches that touch no span -- except that the regex,
// resuming after a match that does touch a span, can only skip a
// card whose boundary the replacement created: such a match lies
// inside a span's digit run (ending before the gap) or reaches into
// an email's local digits (overlapping only a card that ends at
// that email). Those boundary-created cards sit flush against a
// span, so they are parsed directly at each gap edge; all
// candidates are then taken leftmost-first, non-overlapping, as
// the regex pass would.
const spans = merge(keys, emails);
const cards = [];
{
  // Deterministic card parse at i, not crossing g1; end or -1.
  // (A separator, if present, must be taken: the next group cannot
  // start with it, so backtracking only retries the same failure.)
  const parseCard = (i, g1) => {
    let p = i;
    for (let g = 0; g < 4; g++) {
      for (let k = 0; k < 4; k++) {
        if (p >= g1 || buf[p] < 48 || buf[p] > 57) return -1;
        p++;
      }
      if (g < 3 && p < g1 && (buf[p] === 45 || buf[p] === 32)) p++;
    }
    return p === g1 || !(cls[buf[p]] & WORD) ? p : -1;
  };
  const found = [];
  const re = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;
  let m, si = 0;
  while ((m = re.exec(s)) !== null) {
    const a = m.index, b = a + m[0].length;
    while (si < spans.length && spans[si][1] <= a) si++;
    if (si < spans.length && spans[si][0] < b) continue; // touches a span
    found.push([a, b, RCARD]);
  }
  const edge = [];
  let g0 = 0;
  for (let i = 0; i <= spans.length; i++) {
    const g1 = i < spans.length ? spans[i][0] : n;
    if (g1 > g0) {
      // Card flush after the previous span (its ']' is the boundary).
      if (g0 > 0 && (cls[buf[g0 - 1]] & WORD) && buf[g0] >= 48 && buf[g0] <= 57) {
        const e = parseCard(g0, g1);
        if (e !== -1) edge.push([g0, e, RCARD]);
      }
      // Card flush before the next span (its '[' is the boundary).
      if (g1 < n && (cls[buf[g1]] & WORD)) {
        for (let st = Math.max(g0, g1 - 19); st <= g1 - 16; st++) {
          if (buf[st] >= 48 && buf[st] <= 57 &&
              (st === g0 || !(cls[buf[st - 1]] & WORD)) &&
              parseCard(st, g1) === g1) {
            edge.push([st, g1, RCARD]);
            break;
          }
        }
      }
    }
    if (i < spans.length) g0 = spans[i][1];
  }
  let lastEnd = -1;
  for (const c of merge(found, edge)) {
    if (c[0] >= lastEnd) {
      cards.push(c);
      lastEnd = c[1];
    }
  }
}

// Assemble: copy untouched bytes, splice in the replacements.
const all = merge(spans, cards);
let out = buf;
if (all.length !== 0) {
  let len = n;
  for (const [a, b, r] of all) len += r.length - (b - a);
  out = Buffer.allocUnsafe(len);
  let prev = 0, o = 0;
  for (const [a, b, r] of all) {
    o += buf.copy(out, o, prev, a);
    o += r.copy(out, o);
    prev = b;
  }
  buf.copy(out, o, prev, n);
}
mkdirSync(outDir, { recursive: true });
writeFileSync(outDir + '/' + (name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out'), out);
