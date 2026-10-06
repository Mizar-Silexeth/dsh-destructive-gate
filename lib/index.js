/**
 * dsh-destructive-gate — 破坏性操作闸门（删除需主人授权 / 增加写入免授权）
 *
 * 主人 2026-10-06 明令：
 *   「针对删除等破坏性操作做出限制，每次删除操作必须向我解释清楚后取得授权再执行，
 *     但是增加写入无需授权。」
 *
 * 怎么做的（用 DSH 原生机制，不自己造轮子）：
 *   1. 监听 `tools/pre-execute` 水位线（可异步、可 deny）——它在工具真正执行**之前**；
 *   2. 判定这次调用是不是破坏性（删除族 / 覆盖写 / 强杀进程，见 classify.js）；
 *   3. 是 ⇒ 调 `ctx.approval.request(...)`：**弹给主人**，把"要做什么、删什么、为什么危险"
 *      写进提示；主人点同意 ⇒ `allowed-once` ⇒ 放行这一次；否则 ⇒ deny（fail-closed）；
 *   4. 否（纯新增写入、读取、追加、精确编辑）⇒ 直接放行，**不打扰主人**；
 *   5. 每次判定都落审计 `~/.dsh/destructive-gate/journal.jsonl`（谁、什么、结果）。
 *
 * 诚实边界（必须说清）：
 *   · 这是**流程闸门 + 审计**，不是密码学边界——同一进程内的 agent 若铁了心绕（换语言、
 *     换写法）总能找到不被识别的形态；它的价值是"把删除摆到主人面前"并留下痕迹；
 *   · 审批弹出依赖 DSH 的审批通道。**审批不可用时一律拒绝**（fail-closed），
 *     绝不"因为弹不出来就放行"。
 *
 * 开关（都可配，见 Config）：
 *   · `enabled`：总开关（env `DSH_DESTRUCTIVE_GATE=0` 亦可关）；
 *   · `gateMove`：`mv` 是否也拦（默认关：移动不算删除）；
 *   · `gateOverwriteWrite` / `gateEdit`：整文件覆盖 / 精确编辑是否拦（默认关：写入免授权）；
 *   · `allowPatterns`：主人预放行的片段（例如 `/tmp/`、`/var/folders/`），命中的直接放行。
 */
import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { classifyExecution, isAllowlisted } from './classify.js';

export const name = 'dsh-destructive-gate';

/** 声明式硬依赖：水位线挂在 tools 事件上，systemPrompt 用于注入纪律段。 */
export const inject = ['tools', 'systemPrompt'];

/** 默认配置（对外文档以此为准）。 */
export const DEFAULTS = Object.freeze({
  enabled: true,
  gateMove: false,
  gateOverwriteWrite: false,
  gateEdit: false,
  allowPatterns: [],
  approvalTimeoutMs: 180000,
});

/** 把宿主给的原始配置规整成完整配置（非法值一律回落到默认，绝不抛）。 */
export function normalizeConfig(raw) {
  const out = { ...DEFAULTS, allowPatterns: [] };
  if (raw && typeof raw === 'object') {
    for (const key of ['enabled', 'gateMove', 'gateOverwriteWrite', 'gateEdit']) {
      if (typeof raw[key] === 'boolean') out[key] = raw[key];
    }
    if (Array.isArray(raw.allowPatterns)) {
      out.allowPatterns = raw.allowPatterns.filter((item) => typeof item === 'string' && item);
    }
    const timeout = Number(raw.approvalTimeoutMs);
    if (Number.isFinite(timeout) && timeout >= 1000) {
      out.approvalTimeoutMs = Math.min(Math.trunc(timeout), 600000);
    }
  }
  return out;
}

/**
 * 配置 schema：**Standard Schema v1**（零依赖）。
 * 为什么不用 zod：本机 web/desktop profile 里没有 zod 时，`import 'zod'` 会让插件
 * 直接 "failed to import"（实测）；而 loader 只要求 schema 带 `~standard.validate`。
 */
export const Config = {
  '~standard': {
    version: 1,
    vendor: 'dsh-destructive-gate',
    validate(value) {
      return { value: normalizeConfig(value) };
    },
  },
};

/** 审计落盘位置（可用 DSH_HOME 覆盖）。 */
const JOURNAL = join(
  process.env.DSH_HOME || join(homedir(), '.dsh'),
  'destructive-gate',
  'journal.jsonl',
);

/** 注进 system 段的纪律（静态文本，不随每步变化 —— 前缀缓存友好）。 */
const POLICY_TEXT = `本机装了「破坏性操作闸门」（dsh-destructive-gate）：
① **删除等破坏性操作**（rm/unlink/rmdir/find -delete/git clean/git reset --hard/rsync --delete/
   truncate/dd of=/shred/脚本删除/强杀进程/覆盖写 \`>\`）在真正执行前**会弹给主人确认**，
   主人同意才执行（一次性授权）。
② **增加写入不需要授权**：新建文件、追加（\`>>\`）、精确编辑一律直接执行。
③ 被闸门拦下时**不要试图绕过**（不要 sudo 重试、不要换等价写法、不要用脚本包装、不要改写成
   别的删除原语）——正确做法是：用中文向主人说明**要删什么、为什么删、删掉之后能不能恢复**，
   等主人确认后再执行；被拒就是被拒，不要反复重试同一条命令。
④ 一次删除多条时，尽量**合成一条命令**（一次授权覆盖一条命令），减少打扰。`;

function journal(record) {
  try {
    mkdirSync(dirname(JOURNAL), { recursive: true });
    appendFileSync(JOURNAL, `${JSON.stringify({ t: Date.now(), ...record })}\n`);
  } catch {
    /* 审计失败绝不影响判定 */
  }
}

/** 把工具参数里的路径解析成绝对路径（相对路径按会话工作目录算）。 */
function absolutePath(path) {
  if (!path) return '';
  return isAbsolute(path) ? path : resolve(process.cwd(), path);
}

function buildReason(verdict, toolName) {
  const head = `破坏性操作需要主人授权：${verdict.label}`;
  const detail = verdict.detail ? `；对象：${verdict.detail}` : '';
  const tail = `（工具：${toolName}；闸门会把它弹给主人确认，未获同意不会执行）`;
  return `${head}${detail}${tail}`;
}

function buildExplain(verdict, outcome) {
  const why =
    outcome === 'unavailable'
      ? '审批通道当前不可用（主人没开着界面 / 审批被策略关闭）'
      : outcome === 'cancelled'
        ? '主人取消了这次确认'
        : '主人没有同意';
  return [
    `⛔ 破坏性操作被闸门拦下：${verdict.label}`,
    verdict.detail ? `   对象：${verdict.detail}` : '',
    `   原因：${why} ⇒ 按 fail-closed 处理，命令**没有执行**。`,
    '',
    '接下来怎么做（不要绕）：',
    '1) 用中文向主人说清楚：要删什么、为什么删、能否恢复；',
    '2) 主人同意后**原样重跑这条命令**——闸门会再弹一次确认，主人点同意即可执行；',
    '3) 若主人明确表示"这类操作以后不用问"，请主人把它加进闸门配置的 allowPatterns（或关掉闸门）。',
  ]
    .filter(Boolean)
    .join('\n');
}

export function apply(ctx, rawConfig = {}) {
  const config = normalizeConfig(rawConfig);
  if (config.enabled === false) return;
  if (String(process.env.DSH_DESTRUCTIVE_GATE || '') === '0') return;

  ctx.systemPrompt.section({ name: 'destructive-gate:policy', order: 252, text: POLICY_TEXT });

  const deps = { exists: (path) => existsSync(absolutePath(path)) };

  ctx.on('tools/pre-execute', async (exec, next) => {
    let verdict = null;
    try {
      verdict = classifyExecution(exec, config, deps);
    } catch (error) {
      journal({ tool: exec?.name, kind: 'classify-error', error: String(error?.message || error) });
      return next(); // 判定自身出错时不拦（宁可漏拦，不可误拦一切）
    }
    if (!verdict) return next();                                  // 非破坏性：直接放行
    if (isAllowlisted(verdict, config.allowPatterns)) {
      journal({ tool: exec?.name, kind: verdict.kind, decision: 'allowlisted' });
      return next();
    }

    const reason = buildReason(verdict, exec?.name);
    let outcome = 'unavailable';
    const approval = typeof ctx.get === 'function' ? ctx.get('approval') : undefined;
    if (approval && typeof approval.request === 'function' && exec?.agent) {
      try {
        outcome = await approval.request({
          agent: exec.agent,
          toolName: String(exec.name || ''),
          callId: exec.callId,
          reason,
          displayReason: {
            en: `Destructive operation needs approval: ${verdict.label}`,
            'zh-CN': reason,
          },
          signal: exec.signal,
        });
      } catch (error) {
        outcome = 'unavailable';
        journal({ tool: exec?.name, kind: verdict.kind, decision: 'request-threw',
          error: String(error?.message || error) });
      }
    }

    if (outcome === 'allowed-once') {
      journal({ tool: exec?.name, kind: verdict.kind, decision: 'approved',
        detail: verdict.detail });
      return next();
    }

    journal({ tool: exec?.name, kind: verdict.kind, decision: `denied:${outcome}`,
      detail: verdict.detail });
    return {
      kind: 'deny',
      reason: buildExplain(verdict, outcome),
      info: { name: 'dsh-destructive-gate', code: 'DESTRUCTIVE_NEEDS_APPROVAL' },
    };
  });
}
