#!/usr/bin/env node
// Structural, safety & syntax verification validator for bug-bounty-skills (46 guides + agents/bug-bounty.md)
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const cfg = path.resolve(__dirname, '..');
const bbRoot = __dirname;
const agentPath = path.join(cfg, 'agents', 'bug-bounty.md');
const readmePath = path.join(bbRoot, 'README.md');
const skillsDir = path.join(cfg, 'skills');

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

console.log('=== Bug Bounty Structural, Safety & Syntax Validator (46 Guides + Agent) ===');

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

// 4. Per-guide structural, safety, table, URL, and Python syntax checks
const badFm = [];
const missingH1 = [];
const badGuardOrder = [];
const dupStandards = [];
const missingAuthUrl = [];
const riskyHits = [];
const unbalancedFences = [];
const tableMismatches = [];
const mojibakeFiles = [];
const pyFailures = [];
const missingWorkedExample = [];
const missingSelfTest = [];
const selfTestFailures = [];

// Risky / weaponized command or exploit-chain patterns (checked only on non-prohibition lines)
const RISKY_PATTERNS = [
  { name: 'masscan', re: /\bmasscan\b/i },
  { name: 'sqlmap', re: /\bsqlmap\b/i },
  { name: 'hashcat-crack', re: /\bhashcat\b/i },
  { name: 'jwt2john/cracker', re: /\b(jwt2john|c-jwt-cracker)\b/i },
  { name: 'ysoserial/gadgetprobe/phpggc', re: /\b(ysoserial|GadgetProbe|phpggc)\b/i },
  { name: 'redis-webshell', re: /\b(dbfilename\s+shell|CONFIG\s+SET\s+dir\s+\/var\/www|SLAVEOF)\b/i },
  { name: 'os-popen-system-rce', re: /\bos\.(popen|system)\s*\(/i },
  { name: 'curl-pipe-bash', re: /curl\s+[^\n|]+\|\s*(ba)?sh\b/i },
  { name: 'padbuster', re: /\bpadbuster\b/i },
  { name: 'container-escape-cmd', re: /\b(release_agent|nsenter\s+--target|libc\.ptrace|insmod\s+\/tmp)\b/i },
  { name: 'live-target-socket', re: /socket\.connect\(\(\s*["']target\.com["']/i },
  { name: 'mutating-ad-cmdlet', re: /\b(Set-ADServiceAccount|Add-ADGroupMember)\b/ },
  { name: 'reverse-shell-prose', re: /\b(reverse shell|write webshell|shell\.php\.jpg)\b/i },
];

// Lines that explicitly forbid or warn against a pattern (not active instructions)
const PROHIBITION_RE = /\b(never|do not|don't|forbidden|prohibited|must not|avoid|without|removed|remediation|change-approval|change window|no\s+(malware|webshell|reverse shell|sqlmap|masscan|hashcat|ysoserial)|out[- ]of[- ]scope|oos|anti-pattern|banned|disallowed|forbidden|only\s+under\s+change)\b/i;

// Authoritative reference URL check (exclude fake placeholder targets)
const FAKE_HOST_RE = /^https?:\/\/([^/]*\.)?(example\.com|example\.org|example\.net|target\.com|attacker\.com|evil\.com|victim\.com|localhost|127\.0\.0\.1|169\.254\.169\.254|internal|corp\.local)(:|\/|$)/i;

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bb-pycheck-'));
let totalWords = 0;
let totalCB = 0;
let totalPyBlocks = 0;
let totalSelfTestsRun = 0;
let minWords = 999999;

function splitTableCells(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|')) s = s.slice(0, -1);
  // Respect escaped pipes \|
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

    // Parse code fences, H1, H2, tables, standards lines, risky patterns
    let inFence = false;
    let fenceLang = '';
    let fenceBuf = [];
    let fenceCount = 0;
    let firstH1Line = -1;
    let firstH2Line = -1;
    let firstH2Text = '';
    let stdLineCount = 0;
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
            const res = spawnSync('python', ['-m', 'py_compile', pyFile], { encoding: 'utf8' });
            if (res.status !== 0) {
              pyFailures.push(`${rel}#py${totalPyBlocks}: ${(res.stderr || res.stdout || '').trim().split(/\r?\n/)[0]}`);
            } else {
              const pySrc = fenceBuf.join('\n');
              const isOfflineSelfTest = /\bassert\b/.test(pySrc) && !/\b(requests|urllib\.request|httpx|aiohttp|socket|subprocess|paramiko)\b/.test(pySrc);
              if (isOfflineSelfTest) {
                fileSelfTests++;
                totalSelfTestsRun++;
                const execRes = spawnSync('python', [pyFile], { encoding: 'utf8', timeout: 5000 });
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
      } else {
        if (/^#\s+\S/.test(line) && firstH1Line === -1) firstH1Line = i;
        if (/^##\s+\S/.test(line)) {
          if (firstH2Line === -1) {
            firstH2Line = i;
            firstH2Text = line;
          }
          inChangeWindowSection = /change-approval|remediation/i.test(line);
        }
        if (/^##+\s+.*worked\b.*\bexample/i.test(line)) hasWorkedExample = true;
        if (/^\s*-\s*\*\*Standards\*\*\s*:/i.test(line)) stdLineCount++;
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
    if (stdLineCount > 1) {
      dupStandards.push(`${rel}(x${stdLineCount})`);
    }
    if (!hasWorkedExample) missingWorkedExample.push(rel);
    if (fileSelfTests === 0) missingSelfTest.push(rel);

    // Check authoritative https:// source URLs
    const urls = (body.match(/https?:\/\/[^\s)>\]"']+/g) || []).filter(u => !FAKE_HOST_RE.test(u));
    if (urls.length === 0) missingAuthUrl.push(rel);

    // Check Markdown table column consistency outside code fences
    let fIn = false;
    let tblCols = 0;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (/^```/.test(l)) { fIn = !fIn; tblCols = 0; continue; }
      if (fIn) continue;
      if (/^\s*\|/.test(l) && l.includes('|')) {
        const cols = splitTableCells(l);
        if (tblCols === 0) {
          // Require next line to be separator to treat as table
          const next = lines[i + 1] || '';
          if (/^\s*\|?[\s:-]+\|/.test(next)) {
            tblCols = cols;
          }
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
check('Zero duplicate "- **Standards**:" blocks across all 46 guides', dupStandards.length === 0, dupStandards.length ? dupStandards.join(', ') : '0 duplicates');
check('46/46 guides include authoritative https:// reference URLs', missingAuthUrl.length === 0, missingAuthUrl.length ? missingAuthUrl.join(', ') : '46/46');
check('Zero P0 weaponized/destructive patterns across all 46 guides', riskyHits.length === 0, riskyHits.length ? riskyHits.slice(0, 12).join(' | ') : '0 hits');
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

console.log(`\nMETRICS: 46 guides | ${totalWords.toLocaleString('en-US')} words (min ${minWords}W, avg ${Math.round(totalWords / allSkills.length)}W) | ${totalCB} code blocks (${totalPyBlocks} Python compiled, ${totalSelfTestsRun} self-tests executed)`);
console.log(`RESULT: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
