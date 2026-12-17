# log-secret-redactor

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/theyschool/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/theyschool/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` (Node.js 22, standard library only) reads the log in
`/input/<id>.in` and writes the sanitized log to `/output/<id>.out`,
replacing, in this exact order:

1. every `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` with `[KEY]`
2. then every `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` with `[EMAIL]`
3. then every `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` with `[CARD]`

leaving every other byte exactly as it was.

## How it is fast

The three sequential `replace` passes are the semantics, but not the
implementation. All patterns name only ASCII and `\b`/`\d` are
ASCII-only without the `u` flag, so the program works on the raw
bytes (a latin1 view): non-ASCII bytes behave exactly like the
characters they encode, and untouched bytes copy across unchanged
with no UTF-8 decode/encode.

- Keys and cards use the native regex engine in `exec` loops.
- Emails are anchored at `@` (found with native `indexOf`) instead of
  running the email regex, which retries its local part at every
  position of every long token. For a given `@` the regex takes the
  whole local run, and the first `@` whose domain matches is the
  leftmost match; domain backtracking is the rightmost usable dot.
  Key spans already replaced break the local run and the domain run
  exactly where their `[KEY]` brackets would.
- Card matches that touch a replaced key/email span are dropped,
  and the boundary-created cards flush against a span (where the
  bracket supplies the `\b`) are parsed directly at each gap edge.
  Candidates are taken leftmost-first, non-overlapping.
- The output is assembled into one preallocated buffer with native
  copies.
