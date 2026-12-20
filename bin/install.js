#!/usr/bin/env node
// Universal zero-dependency opt-in installer for VesperSec across 11 AI coding harnesses.
// Preserves strict isolation: never overwrites engineering CLAUDE.md/AGENTS.md and never
// dumps the 46 guides into standing engineering skills/ directories.
//
// Usage:
//   npx github:aniket2348823/vesper-sec- --target <tool> [--scope global|project] [--dest <dir>] [--dry-run] [--uninstall]
//   node bin/install.js --list
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const SRC_ROOT = path.resolve(__dirname, '..');

const TARGETS = {
  claude: {
    label: 'Claude Code',
    defaultScope: 'global',
    resolve(scope, dest) {
      if (scope === 'project') {
        const base = dest || process.cwd();
        const claudeDir = path.join(base, '.claude');
        return {
          root: base,
          agentFile: path.join(claudeDir, 'agents', 'bug-bounty.md'),
          guidesDir: path.join(base, 'bug-bounty-skills'),
          routerSkillDir: path.join(claudeDir, 'skills', 'vesper-sec'),
        };
      }
      const root = dest || path.join(os.homedir(), '.claude');
      return {
        root,
        agentFile: path.join(root, 'agents', 'bug-bounty.md'),
        guidesDir: path.join(root, 'bug-bounty-skills'),
        routerSkillDir: path.join(root, 'skills', 'vesper-sec'),
      };
    },
  },
  cursor: {
    label: 'Cursor (opt-in alwaysApply: false)',
    defaultScope: 'project',
    resolve(_scope, dest) {
      const base = dest || process.cwd();
      return {
        root: base,
        agentFile: path.join(base, '.cursor', 'agents', 'bug-bounty.md'),
        cursorRule: path.join(base, '.cursor', 'rules', 'vesper-sec.mdc'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, '.cursor', 'skills', 'vesper-sec'),
      };
    },
  },
  codex: {
    label: 'OpenAI Codex CLI',
    defaultScope: 'global',
    resolve(scope, dest) {
      const home = os.homedir();
      if (dest) {
        return {
          root: dest,
          agentFile: path.join(dest, 'agents', 'bug-bounty.md'),
          guidesDir: path.join(dest, 'bug-bounty-skills'),
          routerSkillDir: path.join(dest, '.agents', 'skills', 'vesper-sec'),
        };
      }
      const root = scope === 'global' ? path.join(home, '.codex') : process.cwd();
      const skillsBase = scope === 'global' ? path.join(home, '.agents', 'skills') : path.join(root, '.agents', 'skills');
      return {
        root,
        agentFile: path.join(root, 'agents', 'bug-bounty.md'),
        guidesDir: path.join(root, 'bug-bounty-skills'),
        routerSkillDir: path.join(skillsBase, 'vesper-sec'),
      };
    },
  },
  copilot: {
    label: 'GitHub Copilot',
    defaultScope: 'project',
    resolve(_scope, dest) {
      const base = dest || process.cwd();
      return {
        root: base,
        agentFile: path.join(base, '.github', 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, '.agents', 'skills', 'vesper-sec'),
      };
    },
  },
  windsurf: {
    label: 'Windsurf',
    defaultScope: 'project',
    resolve(_scope, dest) {
      const base = dest || process.cwd();
      return {
        root: base,
        agentFile: path.join(base, '.windsurf', 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, '.agents', 'skills', 'vesper-sec'),
      };
    },
  },
  cline: {
    label: 'Cline',
    defaultScope: 'project',
    resolve(_scope, dest) {
      const base = dest || process.cwd();
      return {
        root: base,
        agentFile: path.join(base, '.clinerules', 'vesper-sec-agent.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, '.agents', 'skills', 'vesper-sec'),
      };
    },
  },
  roo: {
    label: 'Roo Code',
    defaultScope: 'project',
    resolve(_scope, dest) {
      const base = dest || process.cwd();
      return {
        root: base,
        agentFile: path.join(base, '.roo', 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, '.agents', 'skills', 'vesper-sec'),
      };
    },
  },
  gemini: {
    label: 'Gemini CLI',
    defaultScope: 'global',
    resolve(scope, dest) {
      const base = dest || (scope === 'global' ? path.join(os.homedir(), '.gemini') : process.cwd());
      const skillsBase = dest ? path.join(base, '.agents', 'skills') : path.join(os.homedir(), '.agents', 'skills');
      return {
        root: base,
        agentFile: path.join(base, 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(skillsBase, 'vesper-sec'),
      };
    },
  },
  antigravity: {
    label: 'Antigravity',
    defaultScope: 'global',
    resolve(scope, dest) {
      const base = dest || (scope === 'global' ? path.join(os.homedir(), '.gemini', 'config') : process.cwd());
      return {
        root: base,
        agentFile: path.join(base, 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, 'skills', 'vesper-sec'),
      };
    },
  },
  opencode: {
    label: 'OpenCode v2 (zero-leak isolated agent + guide dir)',
    defaultScope: 'global',
    resolve(_scope, dest) {
      const base = dest || path.join(os.homedir(), '.config', 'opencode');
      return {
        root: base,
        agentFile: path.join(base, 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: null, // Intentionally omitted in OpenCode so zero tokens enter engineering skills/
      };
    },
  },
  generic: {
    label: 'Any Markdown / AGENTS.md Tool (Zed, Amp, Factory, Devin, Aider)',
    defaultScope: 'project',
    resolve(_scope, dest) {
      const base = dest || process.cwd();
      return {
        root: base,
        agentFile: path.join(base, 'agents', 'bug-bounty.md'),
        guidesDir: path.join(base, 'bug-bounty-skills'),
        routerSkillDir: path.join(base, '.agents', 'skills', 'vesper-sec'),
      };
    },
  },
};

function parseArgs(argv) {
  const opts = {
    target: null,
    scope: null,
    dest: null,
    dryRun: false,
    uninstall: false,
    list: false,
    help: false,
  };
  function takeValue(flag, idx) {
    const val = argv[idx];
    if (!val || val.startsWith('-')) {
      console.error(`Missing value for ${flag}.`);
      process.exit(1);
    }
    return val;
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--target' || a === '-t') opts.target = takeValue(a, ++i).toLowerCase();
    else if (a === '--scope' || a === '-s') opts.scope = takeValue(a, ++i).toLowerCase();
    else if (a === '--dest' || a === '-d') opts.dest = path.resolve(takeValue(a, ++i));
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--uninstall') opts.uninstall = true;
    else if (a === '--list') opts.list = true;
    else if (a === '--help' || a === '-h') opts.help = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option: "${a}". Run with --help for usage.`);
      process.exit(1);
    } else if (!opts.target) opts.target = a.toLowerCase();
  }
  return opts;
}

function printHelp() {
  console.log(`VesperSec — Universal Authorized Bug-Bounty & AppSec Installer

Usage:
  node bin/install.js --target <tool> [options]
  npx github:aniket2348823/vesper-sec- --target <tool> [options]

Options:
  --target, -t <name>   Target coding setup (see --list)
  --scope,  -s <mode>   global | project (defaults per tool)
  --dest,   -d <dir>    Custom destination directory
  --dry-run             Preview every file action without writing
  --uninstall           Remove installed VesperSec agent, rule, router skill & guides
  --list                List all supported coding setups
  --help,   -h          Show this help
`);
}

function printList() {
  console.log('Supported VesperSec install targets:\n');
  for (const [key, spec] of Object.entries(TARGETS)) {
    console.log(`  ${key.padEnd(13)} ${spec.label} (default scope: ${spec.defaultScope})`);
  }
}

function isSubPath(parent, child) {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function copyDirSync(src, dst, { dryRun } = {}) {
  let count = 0;
  if (!fs.existsSync(src)) return count;
  if (isSubPath(src, dst)) {
    throw new Error(`Refusing to copy directory into itself: ${src} -> ${dst}`);
  }
  if (!dryRun) fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      count += copyDirSync(s, d, { dryRun });
    } else if (entry.isFile()) {
      if (!dryRun) {
        fs.mkdirSync(path.dirname(d), { recursive: true });
        fs.copyFileSync(s, d);
      }
      count++;
    }
  }
  return count;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) { printHelp(); process.exit(0); }
  if (opts.list) { printList(); process.exit(0); }
  if (!opts.target || !TARGETS[opts.target]) {
    console.error(opts.target ? `Unknown target: "${opts.target}".` : 'Missing --target <tool>.');
    console.error(`Valid targets: ${Object.keys(TARGETS).join(', ')}`);
    process.exit(1);
  }

  const spec = TARGETS[opts.target];
  const scope = opts.scope || spec.defaultScope;
  if (!['global', 'project'].includes(scope)) {
    console.error(`Invalid --scope "${scope}". Expected "global" or "project".`);
    process.exit(1);
  }
  const plan = spec.resolve(scope, opts.dest);
  const tag = opts.dryRun ? '[DRY-RUN] ' : '';

  console.log(`${tag}VesperSec -> ${spec.label} (scope=${scope})`);
  console.log(`${tag}Destination root: ${plan.root}`);

  const sameRoot = path.resolve(plan.root) === path.resolve(SRC_ROOT);

  if (opts.uninstall) {
    if (sameRoot) {
      console.error(`Refusing to --uninstall inside the source repository itself (${SRC_ROOT}). Pass --dest <target-dir>.`);
      process.exit(1);
    }
    for (const f of [plan.agentFile, plan.cursorRule].filter(Boolean)) {
      if (fs.existsSync(f)) {
        if (!opts.dryRun) fs.unlinkSync(f);
        console.log(`  ${tag}removed file: ${f}`);
      }
    }
    for (const d of [plan.routerSkillDir, plan.guidesDir].filter(Boolean)) {
      if (fs.existsSync(d)) {
        if (!opts.dryRun) fs.rmSync(d, { recursive: true, force: true });
        console.log(`  ${tag}removed dir: ${d}`);
      }
    }
    console.log(`${tag}VesperSec uninstall complete.`);
    process.exit(0);
  }
  if (!sameRoot) {
    // 1. Primary least-privilege bug-bounty agent
    if (!opts.dryRun) {
      fs.mkdirSync(path.dirname(plan.agentFile), { recursive: true });
      fs.copyFileSync(path.join(SRC_ROOT, 'agents', 'bug-bounty.md'), plan.agentFile);
    }
    console.log(`  ${tag}agent: ${plan.agentFile}`);

    // 2. Opt-in Cursor rule (alwaysApply: false)
    if (plan.cursorRule) {
      if (!opts.dryRun) {
        fs.mkdirSync(path.dirname(plan.cursorRule), { recursive: true });
        fs.copyFileSync(path.join(SRC_ROOT, '.cursor', 'rules', 'vesper-sec.mdc'), plan.cursorRule);
      }
      console.log(`  ${tag}cursor opt-in rule: ${plan.cursorRule}`);
    }

    // 3. Lean 45-token router skill (omitted on OpenCode to keep 0 tokens in engineering skills/)
    if (plan.routerSkillDir) {
      const rCount = copyDirSync(path.join(SRC_ROOT, 'skills', 'vesper-sec'), plan.routerSkillDir, { dryRun: opts.dryRun });
      console.log(`  ${tag}opt-in router skill (${rCount} file): ${plan.routerSkillDir}`);
    }

    // 4. Isolated 46-guide library + 26-check validator
    const gCount = copyDirSync(path.join(SRC_ROOT, 'bug-bounty-skills'), plan.guidesDir, { dryRun: opts.dryRun });
    console.log(`  ${tag}46-guide library (${gCount} files): ${plan.guidesDir}`);
  } else {
    console.log(`  ${tag}in-place root detected: ${plan.root}`);
  }

  console.log(`\n${tag}VesperSec ready for ${spec.label}. Verify anytime with: node bug-bounty-skills/validate-bb.js`);
}

main();
