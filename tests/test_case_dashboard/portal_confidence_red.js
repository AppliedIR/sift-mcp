// A non-text confidence never breaks the Portal: a STATIC+EVAL check, not a browser run.
// Usage: node portal_confidence_red.js <index.html>
// Extracts every `<recv>.confidence` read in index.html that calls a string
// method, and the page's own safeStr(), then evaluates each extracted
// expression with the receiver's confidence set to a non-string (what
// `vhir approve --edit` stores for `confidence: yes` or `confidence: 2024`).
// Exit 1 (RED) if any expression throws.
const fs = require('fs');
const lines = fs.readFileSync(process.argv[2], 'utf8').split('\n');
const src = lines.join('\n');
const m = src.match(/function safeStr\(v, sep\) \{[\s\S]*?\n\}/);
if (!m) { console.log('CONTROL FAIL: safeStr not found'); process.exit(2); }
const safeStr = new Function(m[0] + '; return safeStr;')();
// (X.confidence || 'LIT').toUpperCase()  or  safeStr(X.confidence || 'LIT').toUpperCase()
const re = /(safeStr\()?\(?([A-Za-z_][\w.]*)\.confidence \|\| '([A-Za-z]*)'\)\.to(Upper|Lower)Case\(\)/g;
let sites = 0, throwing = 0, guarded = 0;
for (const value of [true, 2024]) {
  console.log(`-- confidence = ${JSON.stringify(value)}`);
  lines.forEach((line, i) => {
    let x;
    re.lastIndex = 0;
    while ((x = re.exec(line)) !== null) {
      const expr = x[0].startsWith('safeStr(') ? x[0] : x[0].replace(/^\(?/, '(');
      const recv = x[2].split('.')[0];
      const obj = {}; let cur = obj; const path = x[2].split('.').slice(1);
      for (const p of path) { cur[p] = {}; cur = cur[p]; }
      cur.confidence = value;
      let res;
      try {
        res = 'ok ' + JSON.stringify(new Function('safeStr', recv, 'return ' + expr)(safeStr, obj));
      } catch (e) { res = 'THROWS ' + e.constructor.name; if (value === true) throwing++; }
      if (value === true) { sites++; if (x[1]) guarded++; }
      console.log(`index.html:${i + 1}  ${expr}  -> ${res}`);
    }
  });
}
// control: a string confidence never throws, guarded or not
let ctl = 0;
lines.forEach((line) => { let x; re.lastIndex = 0; while ((x = re.exec(line)) !== null) {
  const expr = x[0].startsWith('safeStr(') ? x[0] : x[0].replace(/^\(?/, '(');
  const recv = x[2].split('.')[0]; const obj = {}; let cur = obj;
  for (const p of x[2].split('.').slice(1)) { cur[p] = {}; cur = cur[p]; }
  cur.confidence = 'high';
  try { new Function('safeStr', recv, 'return ' + expr)(safeStr, obj); } catch (e) { ctl++; }
}});
console.log(`SUMMARY sites=${sites} guarded=${guarded} throwing_on_bool=${throwing} control_throwing_on_string=${ctl}`);
if (sites === 0 || guarded === 0 || ctl !== 0) { console.log('CONTROL FAIL'); process.exit(2); }
process.exit(throwing ? 1 : 0);
