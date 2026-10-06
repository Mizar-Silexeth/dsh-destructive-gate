/**
 * dsh-destructive-gate — 破坏性操作判定（纯函数，零依赖，可离线单测）
 *
 * 设计口径（主人 2026-10-06 明令）：
 *   · **删除等破坏性操作**：必须"解释清楚 → 取得授权 → 才执行"；
 *   · **增加写入**（新建文件、追加、精确编辑）：不需要授权。
 *
 * 判定只做一件事：把一次工具调用归类成"破坏性/非破坏性"，并给出**人话说明**。
 * 是否放行由上层（approval 审批）决定 —— 这里绝不自己放行。
 */

/** 说明文本的长度上限（进审批提示，避免把整条长命令塞进去） */
const SNIPPET_MAX = 220;

/**
 * bash 里的破坏性形态。
 *
 * 收录原则：**会让已有东西消失**的命令。宁可多提示一次，也不放过真删除；
 * 反过来，纯读取/纯新增（cat/ls/grep/echo 到新文件/`>>` 追加）一律不在此列。
 */
const SHELL_RULES = [
  // —— 批量形态必须排在通用 rm/unlink 之前（否则会被认成普通 rm）——
  { kind: 'find-delete', label: '批量删除（find … -delete）', re: /\bfind\b[\s\S]*?\s-delete\b/ },
  { kind: 'find-exec-rm', label: '批量删除（find … -exec rm）', re: /\bfind\b[\s\S]*?-exec\s+rm\b/ },
  { kind: 'git-clean', label: '丢弃未跟踪文件（git clean）', re: /\bgit\s+clean\b/ },
  { kind: 'git-reset-hard', label: '丢弃全部改动（git reset --hard）', re: /\bgit\s+reset\s+--hard\b/ },
  { kind: 'git-branch-delete', label: '删除分支（git branch -D/-d）', re: /\bgit\s+branch\s+-[dD]\b/ },
  { kind: 'git-checkout-discard', label: '丢弃文件改动（git checkout -- <path>）', re: /\bgit\s+checkout\s+--\s/ },
  { kind: 'rsync-delete', label: '镜像删除（rsync --delete）', re: /\brsync\b[\s\S]*?--delete\b/ },
  { kind: 'truncate', label: '清空文件（truncate）', re: /\btruncate\b/ },
  { kind: 'dd', label: '设备/文件覆写（dd of=）', re: /\bdd\b[\s\S]*?\bof=/ },
  { kind: 'shred', label: '不可恢复擦除（shred）', re: /\bshred\b/ },
  { kind: 'process-kill', label: '强杀进程（kill -9 / killall / pkill）',
    re: /(\bkill\s+(-[a-zA-Z]+\s+)*-?9\b)|(\bkillall\b)|(\bpkill\b)/ },
  { kind: 'rm', label: '删除文件/目录（rm）', re: /\brm\b/ },
  { kind: 'unlink', label: '删除文件（unlink）', re: /\bunlink\b/ },
  { kind: 'rmdir', label: '删除目录（rmdir）', re: /\brmdir\b/ },
];

/** 脚本删除族：整段脚本常常**包在引号里**（`python3 -c "…"`），所以这一族判**原文**。 */
const SCRIPT_RULES = [
  { kind: 'path-unlink', label: '用脚本删除（Path(...).unlink()）', re: /\.unlink\s*\(/ },
  { kind: 'script-delete',
    label: '用脚本删除（os.remove / shutil.rmtree / fs.rm …）',
    re: /\b(rmSync|rmdirSync|unlinkSync|rmtree|removedirs)\b/ },
  { kind: 'script-delete',
    label: '用脚本删除（os.remove / shutil.rmtree / fs.rm …）',
    re: /\b(os|fs|fsp|fsPromises|shutil)\b[\s\S]{0,40}?\.(remove|rm|unlink|rmdir)\b/ },
];

/** `mv` 单独一档：移动会让"源位置"消失，但不算删除 —— 由配置决定是否拦（默认不拦）。 */
const MOVE_RULE = { kind: 'move', label: '移动/改名（mv）', re: /\bmv\b/ };

/** 无害的输出去向：不该因为 `2>/dev/null` 这种写法被拦 */
const HARMLESS_TARGETS = new Set([
  '/dev/null', '/dev/stdout', '/dev/stderr', '/dev/tty', 'NUL', 'nul', '&1', '&2',
]);

/**
 * 找"覆盖式重定向"（`>`，不含 `>>` 追加）。
 * 判据：`>` 前面不是 `>`（排除 `>>`）、后面不是 `>` 或 `&`（排除 `2>&1`），
 * 且目标不是 `2>&1`/`&1`/`/dev/null` 之类。
 */
export function findOverwriteRedirect(command) {
  const re = /(?<![>])>(?![>&])\s*([^\s;|&<>()]+)/g;
  let match;
  while ((match = re.exec(command)) !== null) {
    const target = match[1];
    if (!target) continue;
    if (HARMLESS_TARGETS.has(target)) continue;
    if (/^\d+$/.test(target)) continue;            // 形如 `2>3` 的 fd 重定向
    if (/^&[12]$/.test(target)) continue;
    return target;
  }
  return null;
}

/** 找 `tee`（覆盖写）；`tee -a` 是追加，放行。 */
export function findTee(command) {
  const re = /\btee\b([^|;&]*)/g;
  let match;
  while ((match = re.exec(command)) !== null) {
    const rest = match[1] || '';
    if (/(^|\s)-[a-zA-Z]*a[a-zA-Z]*(\s|$)/.test(rest)) continue;   // tee -a：追加
    return match[0].trim();
  }
  return null;
}

/** 去掉单/双引号包住的内容（保留引号占位）：用于"外壳命令族"的判定。 */
export function stripQuoted(command) {
  return String(command || '').replace(/'[^']*'/g, "''").replace(/"[^"]*"/g, '""');
}

/**
 * 去掉 **heredoc 正文**（`<< 'EOF' … EOF`）。
 *
 * 为什么必须有它（真机踩到）：`cat > f << 'EOF'` 的正文里往往嵌着**代码/文档/正则**，
 * 里面出现 `tee`、`>`、`rm` 这类字样只是字面量，不是要执行的命令；不剥掉就会误拦
 * （实测把"写插件源码"的命令当成覆盖写拦下）。脚本删除族仍判原文（heredoc 里写
 * `os.remove(...)` 是真删除，必须拦）。
 */
export function stripHeredocs(command) {
  const text = String(command || '');
  const re = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n([\s\S]*?)\n[ \t]*\2[ \t]*(?=\n|$)/g;
  return text.replace(re, (whole, quote, tag) => `<<${tag}\n`);
}

/**
 * 判"这次重定向/tee 是新建还是覆盖"。
 * 指向**不存在的文件** ⇒ 新建（增加写入，主人明令免授权）；已存在 / 变量 / 无法判定 ⇒ 覆盖（保守拦）。
 */
function makeCreationCheck(deps = {}) {
  const exists = typeof deps.exists === 'function' ? deps.exists : null;
  return (target) => {
    if (!exists) return false;
    if (!target || target.includes('$') || target.includes('`')) return false;
    try {
      return !exists(target);
    } catch {
      return false;
    }
  };
}

/** 从 `tee ...` 片段里取写入目标（最后一个非选项参数）。 */
export function lastTeeTarget(teeFragment) {
  const parts = String(teeFragment || '')
    .split(/\s+/)
    .slice(1)
    .filter((part) => part && !part.startsWith('-'));
  return parts.length > 0 ? parts[parts.length - 1] : '';
}

function snippet(command) {
  const text = String(command || '').replace(/\s+/g, ' ').trim();
  return text.length > SNIPPET_MAX ? `${text.slice(0, SNIPPET_MAX)}…` : text;
}

function hit(kind, label, detail) {
  return { destructive: true, kind, label, detail: detail ? String(detail).slice(0, 400) : '' };
}

/**
 * 判定一条 bash 命令。
 * @returns {null | {destructive: true, kind: string, label: string, detail: string}}
 */
export function classifyBash(command, options = {}, deps = {}) {
  if (typeof command !== 'string' || !command.trim()) return null;
  const isCreation = makeCreationCheck(deps);
  // 外壳命令族判**去 heredoc 正文、去引号后**的文本：
  //   · `grep -rn "rm" src/` 里的 "rm" 只是搜索词；
  //   · `cat > f << 'EOF' … EOF` 正文里的 `tee`/`>` 只是字面量（实测误拦过写源码的命令）。
  // 脚本删除族仍判**原文**：heredoc 里写 `os.remove(...)` 是真删除，必须拦。
  const shell = stripQuoted(stripHeredocs(command));
  for (const rule of SCRIPT_RULES) {
    if (rule.re.test(command)) return hit(rule.kind, rule.label, snippet(command));
  }
  for (const rule of SHELL_RULES) {
    if (rule.re.test(shell)) return hit(rule.kind, rule.label, snippet(command));
  }
  const target = findOverwriteRedirect(shell);
  if (target && !isCreation(target)) {
    return hit('overwrite-redirect', `覆盖写（> ${target}：目标原内容消失）`, snippet(command));
  }
  const tee = findTee(shell);
  if (tee && !isCreation(lastTeeTarget(tee))) {
    return hit('tee-overwrite', `覆盖写（${tee}）`, snippet(command));
  }
  if (options.gateMove && MOVE_RULE.re.test(shell)) {
    return hit(MOVE_RULE.kind, MOVE_RULE.label, snippet(command));
  }
  return null;
}

/**
 * 判定文件类工具（write / edit）。
 *
 * 口径：**新增写入不需要授权**。只有"会毁掉已有内容"的形态才拦 —— 且默认关闭
 * （`gateOverwriteWrite`），因为主人明说"增加写入无需授权"。
 *
 * @param {string} toolName  write / edit
 * @param {object} args      工具参数
 * @param {{exists: (path: string) => boolean}} deps  注入文件存在性判定（便于单测）
 */
export function classifyFileTool(toolName, args, deps = {}, options = {}) {
  if (!args || typeof args !== 'object') return null;
  const path = String(args.file_path || args.path || '');
  if (!path) return null;
  const exists = typeof deps.exists === 'function' ? deps.exists : () => false;

  if (toolName === 'write') {
    if (!options.gateOverwriteWrite) return null;      // 默认：写入不拦（主人明令）
    if (!exists(path)) return null;                    // 新文件 = 纯增加
    return hit('write-overwrite', `整文件覆盖（${path} 已存在，原内容会被替换）`, path);
  }
  if (toolName === 'edit') {
    if (!options.gateEdit) return null;                // 默认：精确编辑不拦
    return hit('edit-replace', `改写文件内容（${path}）`, path);
  }
  return null;
}

/**
 * 统一入口：给一次工具执行判定。
 * @param {{name: string, arguments: unknown}} exec
 * @param {object} options 见 index.js 的 Config
 * @param {{exists: (path: string) => boolean}} deps
 */
export function classifyExecution(exec, options = {}, deps = {}) {
  const name = String(exec?.name || '');
  const args = exec?.arguments;
  if (!args || typeof args !== 'object') return null;
  if (name === 'bash') return classifyBash(args.command, options, deps);
  if (name === 'write' || name === 'edit') return classifyFileTool(name, args, deps, options);
  return null;
}

/** 命中项是否在主人预先放行的名单里（前缀/通配）。 */
export function isAllowlisted(verdict, patterns = []) {
  if (!verdict || !Array.isArray(patterns) || patterns.length === 0) return false;
  const text = `${verdict.detail || ''}`;
  if (!text) return false;
  return patterns.some((pattern) => {
    if (typeof pattern !== 'string' || !pattern) return false;
    if (pattern.endsWith('*')) return text.includes(pattern.slice(0, -1));
    return text.includes(pattern);
  });
}
