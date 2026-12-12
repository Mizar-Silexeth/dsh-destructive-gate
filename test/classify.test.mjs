/**
 * dsh-destructive-gate 纯函数单测（不碰 DSH，`node test/classify.test.mjs` 即可跑）。
 */
import assert from 'node:assert/strict';
import {
  classifyBash,
  classifyFileTool,
  classifyExecution,
  findOverwriteRedirect,
  findTee,
  isAllowlisted,
} from '../lib/classify.js';

let passed = 0;
let failed = 0;

function check(title, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  ✓ ${title}`);
  } catch (error) {
    failed += 1;
    console.log(`  ✗ ${title}\n      ${error.message}`);
  }
}

function destructive(command, options) {
  const verdict = classifyBash(command, options);
  assert.ok(verdict, `应当判为破坏性：${command}`);
  return verdict;
}

function harmless(command, options) {
  const verdict = classifyBash(command, options);
  assert.equal(verdict, null, `不该判为破坏性：${command} ⇒ ${JSON.stringify(verdict)}`);
}

console.log('删除族（必须拦）');
check('rm 单文件', () => assert.equal(destructive('rm foo.txt').kind, 'rm'));
check('rm -rf 目录', () => assert.equal(destructive('rm -rf ~/tmp/build').kind, 'rm'));
check('sudo rm 也拦', () => assert.equal(destructive('sudo rm -f /etc/hosts.bak').kind, 'rm'));
check('rm 混在复合命令里', () => assert.equal(destructive('cd /tmp && rm -f a b c').kind, 'rm'));
check('unlink', () => assert.equal(destructive('unlink /tmp/x').kind, 'unlink'));
check('rmdir', () => assert.equal(destructive('rmdir emptydir').kind, 'rmdir'));
check('find -delete', () => assert.equal(destructive('find . -name "*.log" -delete').kind, 'find-delete'));
check('find -exec rm', () =>
  assert.equal(destructive('find . -name "*.tmp" -exec rm {} +').kind, 'find-exec-rm'));
check('git clean -fdx', () => assert.equal(destructive('git clean -fdx').kind, 'git-clean'));
check('git reset --hard', () =>
  assert.equal(destructive('git reset --hard HEAD~1').kind, 'git-reset-hard'));
check('git branch -D', () => assert.equal(destructive('git branch -D feature').kind, 'git-branch-delete'));
check('git checkout -- 文件', () =>
  assert.equal(destructive('git checkout -- src/app.ts').kind, 'git-checkout-discard'));
check('rsync --delete', () =>
  assert.equal(destructive('rsync -a --delete src/ dst/').kind, 'rsync-delete'));
check('truncate', () => assert.equal(destructive('truncate -s 0 app.log').kind, 'truncate'));
check('dd of=', () => assert.equal(destructive('dd if=/dev/zero of=disk.img bs=1m').kind, 'dd'));
check('shred', () => assert.equal(destructive('shred -u secret.txt').kind, 'shred'));

console.log('脚本删除 / 杀进程（必须拦）');
check('python os.remove', () =>
  assert.equal(destructive('python3 -c "import os; os.remove(\'a\')"').kind, 'script-delete'));
check('python shutil.rmtree', () =>
  assert.equal(destructive('python3 -c "import shutil; shutil.rmtree(\'build\')"').kind, 'script-delete'));
check('node fs.rmSync', () =>
  assert.equal(destructive('node -e "require(\'fs\').rmSync(\'x\', {recursive:true})"').kind, 'script-delete'));
check('Path(...).unlink()', () =>
  assert.equal(destructive('python3 -c "from pathlib import Path; Path(\'a\').unlink()"').kind, 'path-unlink'));
check('kill -9', () => assert.equal(destructive('kill -9 12345').kind, 'process-kill'));
check('killall', () => assert.equal(destructive('killall node').kind, 'process-kill'));
check('pkill -f', () => assert.equal(destructive('pkill -f "dsh web"').kind, 'process-kill'));

console.log('新建（放行） vs 覆盖已存在（拦）');
const fsDeps = { exists: (path) => ['/tmp/exists.txt', 'exists.txt'].includes(path) };
check('> 新建文件放行（增加写入免授权）', () =>
  assert.equal(classifyBash('cat > /tmp/brand-new.txt << EOF', {}, fsDeps), null));
check('> 覆盖已存在文件拦截', () =>
  assert.equal(classifyBash('echo x > /tmp/exists.txt', {}, fsDeps).kind, 'overwrite-redirect'));
check('> 相对路径已存在也拦', () =>
  assert.equal(classifyBash('echo x > exists.txt', {}, fsDeps).kind, 'overwrite-redirect'));
check('> 变量目标保守拦下', () =>
  assert.equal(classifyBash('echo x > $OUT', {}, fsDeps).kind, 'overwrite-redirect'));
check('没有 exists 依赖时保守拦下', () =>
  assert.equal(classifyBash('echo x > /tmp/maybe.txt').kind, 'overwrite-redirect'));
check('tee 新建放行', () =>
  assert.equal(classifyBash('echo x | tee /tmp/brand-new2.txt', {}, fsDeps), null));
check('tee 覆盖已存在拦截', () =>
  assert.equal(classifyBash('echo x | tee /tmp/exists.txt', {}, fsDeps).kind, 'tee-overwrite'));

console.log('heredoc 正文不算命令（防误伤）');
check('heredoc 里出现 tee/> 不拦', () =>
  assert.equal(
    classifyBash("cat > /tmp/newfile.js << 'EOF'\nconst t = x.replace(/> /g, 'tee');\nEOF", {}, fsDeps),
    null,
  ));
check('heredoc 里真删文件仍拦', () =>
  assert.equal(
    classifyBash("python3 << 'EOF'\nimport os\nos.remove('a')\nEOF", {}, fsDeps).kind,
    'script-delete',
  ));

console.log('覆盖写（拦） vs 追加（放行）');
check('> 覆盖已存在文件', () =>
  assert.equal(destructive('echo hi > notes.txt').kind, 'overwrite-redirect'));
check('>> 追加放行', () => harmless('echo hi >> notes.txt'));
check('printf >> 追加放行', () => harmless('printf "x\\n" >> ~/.dsh/AGENTS.md'));
check('2>/dev/null 放行', () => harmless('curl -s http://127.0.0.1:9999/ 2>/dev/null'));
check('>/dev/null 放行', () => harmless('ls -la > /dev/null'));
check('2>&1 放行', () => harmless('make 2>&1 | tail -5'));
check('tee 覆盖拦下', () => assert.equal(destructive('echo x | tee out.txt').kind, 'tee-overwrite'));
check('tee -a 追加放行', () => harmless('echo x | tee -a out.txt'));

console.log('mv（默认放行，开开关后拦）');
check('mv 默认不拦', () => harmless('mv a.txt b.txt'));
check('gateMove=true 时拦', () =>
  assert.equal(destructive('mv a.txt b.txt', { gateMove: true }).kind, 'move'));

console.log('普通操作（必须放行）');
[
  'ls -la',
  'cat README.md',
  'grep -rn "rm" src/',
  'mkdir -p /tmp/x',
  'python3 -c "print(1)"',
  'git status',
  'git diff',
  'npm test',
  'cp a.txt b.txt',
  'echo hello',
  'curl -s http://127.0.0.1:3080/ -o /tmp/out.json',
].forEach((command) => check(`放行：${command}`, () => harmless(command)));

console.log('辅助判定函数');
check('findOverwriteRedirect 认出目标', () =>
  assert.equal(findOverwriteRedirect('echo a > /tmp/x.txt'), '/tmp/x.txt'));
check('findOverwriteRedirect 忽略追加', () =>
  assert.equal(findOverwriteRedirect('echo a >> /tmp/x.txt'), null));
check('findTee 认出覆盖', () => assert.ok(findTee('cat a | tee b.txt')));
check('findTee 忽略 -a', () => assert.equal(findTee('cat a | tee -a b.txt'), null));

console.log('文件类工具');
const deps = { exists: (path) => path === '/tmp/existing.txt' };
check('write 新文件不拦', () =>
  assert.equal(classifyFileTool('write', { file_path: '/tmp/new.txt', content: 'x' }, deps), null));
check('write 覆盖默认不拦（写入免授权）', () =>
  assert.equal(classifyFileTool('write', { file_path: '/tmp/existing.txt', content: 'x' }, deps), null));
check('write 覆盖在 gateOverwriteWrite=true 时拦', () =>
  assert.equal(
    classifyFileTool('write', { file_path: '/tmp/existing.txt', content: 'x' }, deps,
      { gateOverwriteWrite: true }).kind,
    'write-overwrite',
  ));
check('edit 默认不拦', () =>
  assert.equal(classifyFileTool('edit', { file_path: '/tmp/existing.txt' }, deps), null));

console.log('统一入口 + 预放行名单');
check('bash 走 classifyExecution', () =>
  assert.equal(classifyExecution({ name: 'bash', arguments: { command: 'rm -f x' } }, {}, deps).kind, 'rm'));
check('无关工具直接放行', () =>
  assert.equal(classifyExecution({ name: 'read', arguments: { file_path: '/x' } }, {}, deps), null));
check('allowPatterns 命中 /tmp/', () => {
  const verdict = classifyBash('rm -f /tmp/probe.txt');
  assert.equal(isAllowlisted(verdict, ['/tmp/']), true);
  assert.equal(isAllowlisted(verdict, ['/var/folders/']), false);
});
check('allowPatterns 通配', () => {
  const verdict = classifyBash('rm -f /Users/you/build/cache.bin');
  assert.equal(isAllowlisted(verdict, ['/Users/you/build/*']), true);
});

console.log(`\n结果：${passed} 通过 / ${failed} 失败`);
process.exit(failed === 0 ? 0 : 1);
