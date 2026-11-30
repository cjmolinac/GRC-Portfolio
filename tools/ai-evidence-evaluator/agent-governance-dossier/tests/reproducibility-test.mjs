#!/usr/bin/env node
// Reproducibility test for the GRC AI Evidence Evaluator (AI Governance mode).
// Runs the SAME case N times against the SAME model using the tool's own prompt
// (extracted from the HTML file, not re-typed) and reports score/verdict variance.
//
// Usage:
//   GROQ_API_KEY=... node reproducibility-test.mjs --html ../../tools/ai-evidence-evaluator/index.html \
//        --case cases/case-01.json --runs 5 [--model openai/gpt-oss-120b] [--base-url https://api.groq.com/openai/v1]
//
// Never hard-code the API key. It is read from the environment only.
import fs from 'node:fs';
import crypto from 'node:crypto';

const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > -1 ? process.argv[i + 1] : d; };
const htmlPath = arg('html'), casePath = arg('case');
const runs = parseInt(arg('runs', '5'), 10);
const baseUrl = arg('base-url', 'https://api.groq.com/openai/v1');
const key = process.env.GROQ_API_KEY || '';
if (!htmlPath || !casePath) { console.error('Missing --html or --case'); process.exit(2); }
if (!key) { console.error('Set GROQ_API_KEY in the environment (do not put it in files).'); process.exit(2); }

// --html may be a local file OR the URL of the published page (tests exactly what is live).
let rawHtml;
if (/^https?:\/\//i.test(htmlPath)) {
  const r = await fetch(htmlPath);
  if (!r.ok) { console.error('Could not download the page: HTTP ' + r.status); process.exit(2); }
  rawHtml = await r.text();
} else rawHtml = fs.readFileSync(htmlPath, 'utf8');
const htmlSha256 = crypto.createHash('sha256').update(rawHtml).digest('hex');
const html = rawHtml.replace(/\r\n/g, '\n'); // tolerate CRLF checkouts
const slice = (a, b, from = 0) => {
  const i = html.indexOf(a, from); const j = html.indexOf(b, i);
  if (i < 0 || j < 0) throw new Error('Marker not found: ' + a + ' / ' + b);
  return html.slice(i, j + b.length);
};
const helpers = slice('// <helpers>', '// </helpers>');
const safeParse = slice('function safeParseJSON', "throw new Error('Could not parse model response. (' + e.message + ')'); }\n  }");
const aiStart = html.indexOf('async function runEvalAI');
const promptCode = slice('const isEUAct', 'Evaluate this AI governance evidence.`;', aiStart);

const build = new Function(
  'c',
  helpers + '\n' + safeParse + '\n' +
  'const { systemType, govFramework, rmfComponent, riskLevel, evidenceType, systemDesc, evidence } = c;\n' +
  promptCode + '\n' +
  'return { systemPrompt, userPrompt, normalizeResult, safeParseJSON, PROMPT_VERSION, GROQ_MODEL_CANDIDATES };'
);

const c = JSON.parse(fs.readFileSync(casePath, 'utf8'));
const t = build(c);
const model = arg('model', t.GROQ_MODEL_CANDIDATES[0]);

async function once() {
  const r = await fetch(baseUrl + '/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key },
    body: JSON.stringify({ model, max_tokens: 2500, temperature: 0.0,
      messages: [{ role: 'system', content: t.systemPrompt }, { role: 'user', content: t.userPrompt }] })
  });
  if (!r.ok) { const e = new Error('HTTP ' + r.status + ' ' + (await r.text()).slice(0, 200)); e.status = r.status; e.retryAfterHeader = r.headers.get('retry-after'); throw e; }
  const d = await r.json();
  let res;
  try { res = t.normalizeResult(t.safeParseJSON(d.choices?.[0]?.message?.content || '')); }
  catch (e) { e.unparseable = true; throw e; }
  return { score: res.score, verdict: res.verdict, gaps: (res.gaps || []).length,
           critical: (res.gaps || []).filter(g => g.severity === 'critical').length, model: d.model || model };
}

// Pre-registered handling of runs that do not complete (see 03-validation-plan.md):
// network/rate-limit errors (429, 503) are retried; an unparseable response is an invalid run and is repeated;
// invalid attempts are counted and reported. Any other error ends that run without a result.
const MAX_ATTEMPTS = 3;            // invalid (unparseable) responses: repeated up to this many times
const MAX_RATE_RETRIES = 8;       // 429/503: retried up to this many times per run
const FALLBACK_WAIT_MS = 30000;   // used when the provider does not say how long to wait
// How long to wait after a 429/503: the provider's own hint (Retry-After header, or "try again in 2.5s" in the
// message) plus a margin, capped at 65 s; otherwise a fixed fallback. Waiting does not change the request.
function waitFor(e) {
  let ms = 0;
  const h = parseFloat(e.retryAfterHeader);
  if (!isNaN(h)) ms = h * 1000;
  else {
    const m = /try again in\s+(?:(\d+)m)?\s*([\d.]+)(ms|s)/i.exec(e.message || '');
    if (m) ms = ((m[1] ? +m[1] * 60 : 0) + (m[3].toLowerCase() === 'ms' ? +m[2] / 1000 : +m[2])) * 1000;
  }
  return ms > 0 ? Math.min(ms + 1000, 65000) : FALLBACK_WAIT_MS;
}
let invalidAttempts = 0, retriedAttempts = 0;
async function onceWithRetry() {
  let lastErr, invalidHere = 0, rateHere = 0;
  for (;;) {
    try { return await once(); }
    catch (e) {
      lastErr = e;
      if (e.unparseable) { invalidAttempts++; if (++invalidHere >= MAX_ATTEMPTS) throw lastErr; continue; }
      if (e.status === 429 || e.status === 503) {
        retriedAttempts++;
        if (++rateHere > MAX_RATE_RETRIES) throw lastErr;
        const w = waitFor(e);
        console.log(`  (HTTP ${e.status}, waiting ${Math.round(w / 1000)} s before retrying; retry ${rateHere}/${MAX_RATE_RETRIES})`);
        await new Promise(r => setTimeout(r, w)); continue;
      }
      throw e;
    }
  }
}

const out = [];
for (let i = 1; i <= runs; i++) {
  try { const x = await onceWithRetry(); out.push(x); console.log(`run ${i}: score ${x.score} · ${x.verdict} · gaps ${x.gaps} (critical ${x.critical})`); }
  catch (e) { console.log(`run ${i}: ERROR ${e.message}`); }
}
const s = out.map(x => x.score);
if (s.length) {
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  const sd = Math.sqrt(s.reduce((a, b) => a + (b - mean) ** 2, 0) / s.length);
  const verdicts = [...new Set(out.map(x => x.verdict))];
  const summary = { html_source: htmlPath, html_sha256: htmlSha256, case: casePath, model, prompt_version: t.PROMPT_VERSION, date: new Date().toISOString().slice(0, 10),
    runs_ok: s.length, runs_requested: runs, min: Math.min(...s), max: Math.max(...s), range: Math.max(...s) - Math.min(...s),
    mean: +mean.toFixed(1), sd: +sd.toFixed(1), distinct_verdicts: verdicts, verdict_stable: verdicts.length === 1,
    invalid_attempts: invalidAttempts, retried_attempts: retriedAttempts,
    // Pass rule: all requested runs completed AND the same verdict in every run. The score range is reported, not judged.
    pass: s.length === runs && verdicts.length === 1,
    models_seen: [...new Set(out.map(x => x.model))] };
  console.log('\nSUMMARY', JSON.stringify(summary, null, 2));
  console.log(summary.pass ? '\nRESULT: PASS (same verdict in every run)' : '\nRESULT: FAIL (' + (s.length < runs ? 'incomplete runs' : 'verdicts differ between runs') + ')');
  const outFile = arg('out');
  if (outFile) fs.writeFileSync(outFile, JSON.stringify({ summary, runs: out }, null, 2));
}
