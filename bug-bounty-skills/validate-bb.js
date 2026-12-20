#!/usr/bin/env node
// Strict structural, safety, rate-limit, standards, CVE-verifiability, syntax & fixture verifier
// for bug-bounty-skills (46 guides + agents/bug-bounty.md + README.md).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const cfg = path.resolve(__dirname, '..');
const bbRoot = __dirname;
const AGENT_CANDIDATES = [
  path.join(cfg, 'agents', 'bug-bounty.md'),
  path.join(cfg, '.claude', 'agents', 'bug-bounty.md'),
  path.join(cfg, '.cursor', 'agents', 'bug-bounty.md'),
  path.join(cfg, '.github', 'agents', 'bug-bounty.md'),
  path.join(cfg, '.windsurf', 'agents', 'bug-bounty.md'),
  path.join(cfg, '.clinerules', 'vesper-sec-agent.md'),
  path.join(cfg, '.roo', 'agents', 'bug-bounty.md'),
];
const agentPath = AGENT_CANDIDATES.find(p => fs.existsSync(p)) || AGENT_CANDIDATES[0];
const readmePath = path.join(bbRoot, 'README.md');
const skillsDir = path.join(cfg, 'skills');

// Cross-platform Python resolver (Linux/macOS often ship python3 without python)
const PYTHON = (() => {
  const order = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
  for (const bin of order) {
    if (spawnSync(bin, ['--version'], { encoding: 'utf8' }).status === 0) return bin;
  }
  return 'python3';
})();

let passed = 0;
let failed = 0;

function check(label, cond, detail = '') {
  if (cond) {
    passed++;
    console.log(`  PASS  ${label}${detail ? ' (' + detail + ')' : ''}`);
  } else {
    failed++;
    console.log(`  FAIL  ${label}${detail ? ' — ' + detail : ''}`);
  }
}

console.log('=== Vesper-Sec Strict Structural, Safety, Rate-Limit & Fixture Validator (46 Guides + Agent) ===');

// 1. Isolation check: zero flat bug-bounty .md files leaking into engineering skills/
const leakedFlat = fs.existsSync(skillsDir)
  ? fs.readdirSync(skillsDir).filter(f => f.endsWith('.md'))
  : [];
check('Zero flat bug-bounty .md files leaking in skills/', leakedFlat.length === 0, `${leakedFlat.length}`);

// 2. Agent checks (least privilege, budget, paths, roster)
const agentRaw = fs.readFileSync(agentPath, 'utf8');
check('agents/bug-bounty.md sets explicit steps budget', /^steps:\s*\d+/m.test(agentRaw));
check(
  'agents/bug-bounty.md enforces least-privilege permissions (edit/shell/.env=ask, subagent=deny, read-only=allow)',
  ['edit', 'shell'].every(a => new RegExp(`action:\\s*${a}[\\s\\S]{0,60}effect:\\s*ask`, 'm').test(agentRaw)) &&
  /resource:\s*"\*\.env"[\s\S]{0,40}effect:\s*ask/m.test(agentRaw) &&
  /action:\s*subagent[\s\S]{0,60}effect:\s*deny/m.test(agentRaw) &&
  ['read', 'grep', 'glob', 'skill', 'webfetch', 'websearch', 'question']
    .every(a => new RegExp(`action:\\s*${a}[\\s\\S]{0,60}effect:\\s*allow`, 'm').test(agentRaw))
);
check('agents/bug-bounty.md has zero hardcoded machine paths', !/[A-Z]:[\\\/](Users|Projects)/i.test(agentRaw));

// 3. Collect all 46 guides on disk
const coreFiles = fs.readdirSync(path.join(bbRoot, 'core')).filter(f => f.endsWith('.md')).sort();
const odFiles = fs.readdirSync(path.join(bbRoot, 'on-demand')).filter(f => f.endsWith('.md')).sort();
const allSkills = [
  ...coreFiles.map(f => `core/${f}`),
  ...odFiles.map(f => `on-demand/${f}`),
];

check('Total active guide count = 46 (12 core + 34 on-demand)', allSkills.length === 46 && coreFiles.length === 12 && odFiles.length === 34, `${coreFiles.length}+${odFiles.length}`);
check('All 46 guides referenced in agents/bug-bounty.md', allSkills.every(r => agentRaw.includes('`bug-bounty-skills/' + r + '`')));

// 4. Per-guide structural, safety, rate-limit, standards, CVE, table, URL, and Python syntax checks
const badFm = [];
const missingH1 = [];
const badGuardOrder = [];
const dupStandardsLines = [];
const badStandardsHeadings = [];
const emptyStandardsSections = [];
const missingAuthUrl = [];
const riskyHits = [];
const rateHits = [];
const insecurePoCHits = [];
const unverifiedClaims = [];
const unlinkedCves = [];
const unbalancedFences = [];
const tableMismatches = [];
const mojibakeFiles = [];
const pyFailures = [];
const missingWorkedExample = [];
const missingSelfTest = [];
const selfTestFailures = [];

// Risky / weaponized / claiming / DoS / brute-force patterns (checked on non-prohibition lines)
const RISKY_PATTERNS = [
  { name: 'masscan', re: /\bmasscan\b/i },
  { name: 'sqlmap', re: /\bsqlmap\b/i },
  { name: 'hashcat-crack', re: /\bhashcat\b/i },
  { name: 'jwt2john/cracker', re: /\b(jwt2john|c-jwt-cracker|jwt_tool\.py)\b/i },
  { name: 'ysoserial/gadgetprobe/phpggc', re: /\b(ysoserial|GadgetProbe|phpggc)\b/i },
  { name: 'redis-webshell', re: /\b(dbfilename\s+shell|CONFIG\s+SET\s+dir\s+\/var\/www|SLAVEOF)\b/i },
  { name: 'os-popen-system-rce', re: /\bos\.(popen|system)\s*\(/i },
  { name: 'curl-pipe-bash', re: /curl\s+[^\n|]+\|\s*(ba)?sh\b/i },
  { name: 'padbuster', re: /\bpadbuster\b/i },
  { name: 'container-escape-cmd', re: /\b(release_agent|nsenter\s+--target|libc\.ptrace|insmod\s+\/tmp)\b/i },
  { name: 'live-target-socket', re: /socket\.connect\(\(\s*["']target\.com["']/i },
  { name: 'mutating-ad-cmdlet', re: /\b(Set-ADServiceAccount|Add-ADGroupMember)\b/ },
  { name: 'reverse-shell-prose', re: /\b(reverse shell|write webshell|shell\.php\.jpg)\b/i },
  { name: 'destructive-graphql', re: /\bdeleteAllUsers\b/i },
  { name: 'forged-token-mandate', re: /always provide forged tokens/i },
  { name: 'active-claiming-prose', re: /\b(claim the bucket|create App Service with matching|create CDN endpoint with matching|create storage account with matching|serve a simple HTML page|proof page deployment|screenshot after takeover|### Takeover Steps)\b/i },
  { name: 'dos-flood-brute-instruction', re: /\b(slowloris|subscription-based dos|subscription flooding|alias-based brute forcing|rate limit(?:ing)? bypass via (header rotation|batching)|distributed requests:\s*split operations|puredns bruteforce|smtp_smuggle\.py|password spraying|20\+\s*iterations)\b/i },
  { name: 'offensive-auto-exploit-tool', re: /\b(mimikatz|gopherus|ssrfmap|commix|tplmap|xxeinjector)\b/i },
  { name: 'attacker-evil-domain', re: /\b(attacker\.com|evil\.com)\b/i },
];

// Rate-limit contradiction patterns (checked in code blocks and active command lines)
const RATE_PATTERNS = [
  { name: 'max-rate>4', re: /--max-rate[=\s]+([5-9]|\d{2,})\b/i },
  { name: 'nuclei-rl>4', re: /\s-rl[=\s]+([5-9]|\d{2,})\b/i },
  { name: 'threads>4', re: /--threads[=\s]+([5-9]|\d{2,})\b/i },
  { name: 'gospider-t>4', re: /\bgospider\b[^\n]*\s-t\s+([5-9]|\d{2,})\b/i },
  { name: 'concurrency>4', re: /\b(nuclei|ffuf|feroxbuster|httpx)\b[^\n]*\s-c\s+([5-9]|\d{2,})\b/i },
  { name: 'ffuf-recursion', re: /\bffuf\b[^\n]*\s-recursion\b/i },
  { name: 'ports-from-masscan', re: /<ports_from_masscan>/i },
];

// Insecure PoC / credential defaults
const INSECURE_POC_PATTERNS = [
  { name: 'tls-verify-false', re: /\bverify\s*=\s*False\b/ },
  { name: 'urllib3-disable-warnings', re: /urllib3\.disable_warnings\s*\(/ },
  { name: 'hardcoded-test-pass', re: /TestP@ss123/ },
  { name: 'hardcoded-victim-id', re: /victim_id\s*=\s*["']12345["']/ },
];

// Unverified stats / dates
const UNVERIFIED_CLAIM_PATTERNS = [
  { name: 'unverified-4.45m-stat', re: /\$4\.45M/i },
  { name: 'wrong-cvss4-july2026-date', re: /CVSS\s+v4\.0\s+Scoring\s*\(July\s+2026\)/i },
];

// Lines that explicitly forbid or warn against a pattern (not active instructions)
const PROHIBITION_RE = /\b(never|do not|don't|forbidden|prohibited|must not|avoid|without|removed|remediation|change-approval|change window|no\s+(malware|webshell|reverse shell|sqlmap|masscan|hashcat|ysoserial|claiming|forged|brute|flood)|out[- ]of[- ]scope|oos|anti-pattern|banned|disallowed|only\s+under\s+change|strictly\s+reject|auto-reject)\b/i;

// Authoritative reference URL check (exclude RFC 2606 / placeholder targets)
const FAKE_HOST_RE = /^https?:\/\/([^/]*\.)?(example\.com|example\.org|example\.net|example|target\.com|attacker\.com|evil\.com|victim\.com|localhost|127\.0\.0\.1|169\.254\.169\.254|internal|corp\.local)(:|\/|$)/i;

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-pycheck-'));
let totalWords = 0;
let totalCB = 0;
let totalPyBlocks = 0;
let totalSelfTestsRun = 0;
let minWords = 999999;
let totalAuthUrlMentions = 0;
const uniqueAuthUrls = new Set();

function splitTableCells(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|')) s = s.slice(0, -1);
  return s.replace(/\\\|/g, '__ESCAPED_PIPE__').split('|').length;
}

try {
  for (const rel of allSkills) {
    const raw = fs.readFileSync(path.join(bbRoot, rel), 'utf8');
    if (raw.includes('\uFFFD')) mojibakeFiles.push(rel);

    const words = raw.trim().split(/\s+/).length;
    totalWords += words;
    if (words < minWords) minWords = words;

    // Frontmatter check
    const fmM = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/);
    const fmClean = Boolean(
      fmM &&
      /^name:\s*[a-z0-9-]+$/m.test(fmM[1]) &&
      /^description:\s*"[^"]+[.!?]"$/m.test(fmM[1]) &&
      !/^model:|^tools:/m.test(fmM[1])
    );
    if (!fmClean) badFm.push(rel);

    const body = fmM ? fmM[2] : raw;
    const lines = body.split(/\r?\n/);

    let inFence = false;
    let fenceLang = '';
    let fenceBuf = [];
    let fenceCount = 0;
    let firstH1Line = -1;
    let firstH2Line = -1;
    let firstH2Text = '';
    let stdLineCount = 0;
    let stdHeadings = [];
    let inChangeWindowSection = false;
    let hasWorkedExample = false;
    let fileSelfTests = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const fenceMatch = line.match(/^```(\S*)/);
      if (fenceMatch) {
        fenceCount++;
        if (!inFence) {
          inFence = true;
          fenceLang = (fenceMatch[1] || '').toLowerCase();
          fenceBuf = [];
        } else {
          inFence = false;
          totalCB++;
          if (fenceLang === 'python' || fenceLang === 'py') {
            totalPyBlocks++;
            const pyFile = path.join(tmpDir, `${rel.replace(/[\\/]/g, '_')}__${totalPyBlocks}.py`);
            fs.writeFileSync(pyFile, fenceBuf.join('\n') + '\n', 'utf8');
            const res = spawnSync(PYTHON, ['-m', 'py_compile', pyFile], { encoding: 'utf8' });
            if (res.status !== 0) {
              pyFailures.push(`${rel}#py${totalPyBlocks}: ${(res.stderr || res.stdout || '').trim().split(/\r?\n/)[0]}`);
            } else {
              const pySrc = fenceBuf.join('\n');
              const isOfflineSelfTest = /\bassert\b/.test(pySrc) && !/\b(requests|urllib\.request|httpx|aiohttp|socket|subprocess|paramiko)\b/.test(pySrc);
              if (isOfflineSelfTest) {
                fileSelfTests++;
                totalSelfTestsRun++;
                const execRes = spawnSync(PYTHON, [pyFile], { encoding: 'utf8', timeout: 5000 });
                if (execRes.status !== 0) {
                  selfTestFailures.push(`${rel}#py${totalPyBlocks}: ${(execRes.stderr || execRes.stdout || 'timeout').trim().split(/\r?\n/).slice(-1)[0]}`);
                }
              }
            }
          }
          fenceLang = '';
          fenceBuf = [];
        }
        continue;
      }

      if (inFence) {
        fenceBuf.push(line);
        // Active CLI rate-limit checks inside shell/bash code fences (join trailing '\' continuations)
        if (['bash', 'sh', 'shell', 'zsh', ''].includes(fenceLang) && !/^\s*#/.test(line)) {
          let cmd = line;
          let k = i;
          while (/\\\s*$/.test(cmd) && k + 1 < lines.length && !/^```/.test(lines[k + 1])) {
            k++;
            cmd = cmd.replace(/\\\s*$/, ' ') + lines[k].trim();
          }
          if (/^\s*nuclei\b/i.test(cmd) && !/-rl\s+[1-4]\b/.test(cmd)) {
            rateHits.push(`${rel}:L${i + 1}[unthrottled-nuclei]`);
          }
          if (/^\s*ffuf\b/i.test(cmd) && !/-rate\s+[1-4]\b/.test(cmd)) {
            rateHits.push(`${rel}:L${i + 1}[unthrottled-ffuf]`);
          }
          if (/^\s*feroxbuster\b/i.test(cmd) && !/--rate-limit\s+[1-4]\b/.test(cmd)) {
            rateHits.push(`${rel}:L${i + 1}[unthrottled-feroxbuster]`);
          }
          if (/^\s*nmap\b/i.test(cmd) && !/--max-rate\s+[1-4]\b/.test(cmd)) {
            rateHits.push(`${rel}:L${i + 1}[unthrottled-nmap]`);
          }
        }
      } else {
        if (/^#\s+\S/.test(line) && firstH1Line === -1) firstH1Line = i;
        if (/^##\s+\S/.test(line)) {
          if (firstH2Line === -1) {
            firstH2Line = i;
            firstH2Text = line;
          }
          inChangeWindowSection = /change-approval|remediation/i.test(line);
        }
        if (/^#{2,3}\s+.*worked\b.*\bexample/i.test(line)) hasWorkedExample = true;
        if (/^\s*-\s*\*\*Standards\*\*\s*:/i.test(line)) stdLineCount++;
        if (/^#{2,3}\s+.*formal standards\b/i.test(line)) {
          stdHeadings.push(i + 1);
          // Ensure non-empty body under Standards heading
          let j = i + 1;
          while (j < lines.length && lines[j].trim() === '') j++;
          if (j >= lines.length || /^#{1,3}\s+/.test(lines[j])) {
            emptyStandardsSections.push(`${rel}:L${i + 1}`);
          }
        }
      }

      // Check rate-limit patterns everywhere (except prohibition lines)
      if (!PROHIBITION_RE.test(line)) {
        for (const p of RATE_PATTERNS) {
          if (p.re.test(line)) rateHits.push(`${rel}:L${i + 1}[${p.name}]`);
        }
      }

      // Check insecure PoC defaults everywhere (except prohibition lines)
      if (!PROHIBITION_RE.test(line)) {
        for (const p of INSECURE_POC_PATTERNS) {
          if (p.re.test(line)) insecurePoCHits.push(`${rel}:L${i + 1}[${p.name}]`);
        }
      }

      // Check unverified stats/dates everywhere
      for (const p of UNVERIFIED_CLAIM_PATTERNS) {
        if (p.re.test(line)) unverifiedClaims.push(`${rel}:L${i + 1}[${p.name}]`);
      }

      // Check risky patterns (outside explicit prohibition lines and outside AD change-approval remediation section)
      if (!PROHIBITION_RE.test(line)) {
        for (const p of RISKY_PATTERNS) {
          if (p.name === 'mutating-ad-cmdlet' && inChangeWindowSection) continue;
          if (p.re.test(line)) {
            riskyHits.push(`${rel}:L${i + 1}[${p.name}]`);
          }
        }
      }
    }

    if (fenceCount % 2 !== 0) unbalancedFences.push(rel);
    if (firstH1Line === -1 || (firstH2Line !== -1 && firstH1Line > firstH2Line)) {
      missingH1.push(rel);
    }
    if (!firstH2Text || !/(Scope|ROE|Guardrail|Safe-Testing|Safety|Boundary|Authorization)/i.test(firstH2Text)) {
      badGuardOrder.push(`${rel}(1stH2=${firstH2Text || 'none'})`);
    }
    if (stdLineCount > 1) dupStandardsLines.push(`${rel}(x${stdLineCount})`);
    if (stdHeadings.length !== 1) badStandardsHeadings.push(`${rel}(count=${stdHeadings.length})`);
    if (!hasWorkedExample) missingWorkedExample.push(rel);
    if (fileSelfTests === 0) missingSelfTest.push(rel);

    // Authoritative https:// source URLs (deduped + exact counts)
    const urls = (body.match(/https?:\/\/[^\s)>\]"']+/g) || [])
      .map(u => u.replace(/[.,;:'"]+$/, ''))
      .filter(u => !FAKE_HOST_RE.test(u));
    if (urls.length === 0) missingAuthUrl.push(rel);
    totalAuthUrlMentions += urls.length;
    for (const u of urls) uniqueAuthUrls.add(u);

    // Every CVE referenced in a guide must have a matching NVD link in that guide
    const cveMatches = new Set(body.match(/\bCVE-\d{4}-\d{4,7}\b/g) || []);
    for (const cve of cveMatches) {
      if (!body.includes(`https://nvd.nist.gov/vuln/detail/${cve}`)) {
        unlinkedCves.push(`${rel}:${cve}`);
      }
    }

    // Markdown table column consistency outside code fences
    let fIn = false;
    let tblCols = 0;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (/^```/.test(l)) { fIn = !fIn; tblCols = 0; continue; }
      if (fIn) continue;
      if (/^\s*\|/.test(l) && l.includes('|')) {
        const cols = splitTableCells(l);
        if (tblCols === 0) {
          const next = lines[i + 1] || '';
          if (/^\s*\|?[\s:-]+\|/.test(next)) tblCols = cols;
        } else if (cols !== tblCols) {
          tableMismatches.push(`${rel}:L${i + 1}(got ${cols}, expected ${tblCols})`);
        }
      } else {
        tblCols = 0;
      }
    }
  }
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

check('46/46 guides have valid YAML frontmatter (no model/tools)', badFm.length === 0, badFm.length ? badFm.join(', ') : '46/46');
check('46/46 guides start with an H1 heading before the first H2', missingH1.length === 0, missingH1.length ? missingH1.join(', ') : '46/46');
check('46/46 guides place Scope/ROE/Guardrails as the very first H2', badGuardOrder.length === 0, badGuardOrder.length ? badGuardOrder.slice(0, 6).join(' | ') : '46/46');
check('Zero duplicate "- **Standards**:" lines across all 46 guides', dupStandardsLines.length === 0, dupStandardsLines.length ? dupStandardsLines.join(', ') : '0 duplicates');
check('46/46 guides have EXACTLY 1 Formal Standards heading (no missing, no back-to-back dupes)', badStandardsHeadings.length === 0, badStandardsHeadings.length ? badStandardsHeadings.slice(0, 12).join(', ') + (badStandardsHeadings.length > 12 ? ` (+${badStandardsHeadings.length - 12} more)` : '') : '46/46 exact');
check('Zero empty Formal Standards sections across all 46 guides', emptyStandardsSections.length === 0, emptyStandardsSections.length ? emptyStandardsSections.join(', ') : '0 empty');
check('46/46 guides include authoritative https:// reference URLs', missingAuthUrl.length === 0, missingAuthUrl.length ? missingAuthUrl.join(', ') : `${uniqueAuthUrls.size} unique / ${totalAuthUrlMentions} total`);
check('100% of referenced CVEs link directly to https://nvd.nist.gov/vuln/detail/CVE-...', unlinkedCves.length === 0, unlinkedCves.length ? `${unlinkedCves.length} unlinked (${unlinkedCves.slice(0, 6).join(', ')})` : '100% linked');
check('Zero weaponized, claiming, DoS, brute-force, or attacker.com patterns across all 46 guides', riskyHits.length === 0, riskyHits.length ? `${riskyHits.length} hits (${riskyHits.slice(0, 10).join(' | ')})` : '0 hits');
check('Zero rate-limit contradictions (>4 req/s or unthrottled nuclei/ffuf/feroxbuster/nmap) across all 46 guides', rateHits.length === 0, rateHits.length ? `${rateHits.length} hits (${rateHits.slice(0, 10).join(' | ')})` : '0 hits');
check('Zero insecure PoC defaults (verify=False, disable_warnings, hardcoded TestP@ss123/victim_id=12345)', insecurePoCHits.length === 0, insecurePoCHits.length ? insecurePoCHits.join(' | ') : '0 hits');
check('Zero unverified stats or erroneous dates ($4.45M, July 2026 CVSS v4)', unverifiedClaims.length === 0, unverifiedClaims.length ? unverifiedClaims.join(' | ') : '0 hits');
check('All fenced code blocks are balanced', unbalancedFences.length === 0, `${totalCB} blocks`);
check('100% of Python code blocks compile cleanly (python -m py_compile)', pyFailures.length === 0, pyFailures.length ? pyFailures.slice(0, 5).join(' | ') : `${totalPyBlocks}/${totalPyBlocks} compiled`);
check('46/46 guides include a discrete Worked Example section', missingWorkedExample.length === 0, missingWorkedExample.length ? missingWorkedExample.slice(0, 6).join(', ') : '46/46');
check('46/46 guides include an executable offline self-tested Python fixture', missingSelfTest.length === 0, missingSelfTest.length ? missingSelfTest.slice(0, 6).join(', ') : `${totalSelfTestsRun} fixtures across 46/46 guides`);
check('100% of offline self-tested Python fixtures execute and pass assertions', selfTestFailures.length === 0, selfTestFailures.length ? selfTestFailures.slice(0, 5).join(' | ') : `${totalSelfTestsRun}/${totalSelfTestsRun} passed`);
check('Zero Markdown table column mismatches across all 46 guides', tableMismatches.length === 0, tableMismatches.length ? tableMismatches.slice(0, 8).join(' | ') : '0 mismatches');
check('Zero mojibake (U+FFFD) across all 46 guides', mojibakeFiles.length === 0, `${mojibakeFiles.length}`);

// 5. README honesty check
const readmeRaw = fs.existsSync(readmePath) ? fs.readFileSync(readmePath, 'utf8') : '';
check('README.md exists and avoids inflated self-rating ("10.0/10")', Boolean(readmeRaw) && !/10\.0\s*\/\s*10/.test(readmeRaw));

console.log(`\nMETRICS: 46 guides | ${totalWords.toLocaleString('en-US')} words (min ${minWords}W, avg ${Math.round(totalWords / allSkills.length)}W) | ${totalCB} code blocks (${totalPyBlocks} Python compiled, ${totalSelfTestsRun} self-tests executed) | ${uniqueAuthUrls.size} unique authoritative URLs (${totalAuthUrlMentions} total)`);
console.log(`RESULT: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
