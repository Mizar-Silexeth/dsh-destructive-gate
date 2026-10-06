# dsh-destructive-gate：破坏性操作闸门

> 删除类操作**执行前弹给主人确认**（一次性授权）；**增加写入免授权**。

## 它解决什么

Agent 能删东西，但"删"是不可逆的。这个插件在**工具真正执行之前**拦一道：

- **要授权**：`rm` / `unlink` / `rmdir` / `find -delete` / `git clean` / `git reset --hard` /
  `git branch -D` / `git checkout -- <path>` / `rsync --delete` / `truncate` / `dd of=` / `shred` /
  脚本删除（`os.remove`、`shutil.rmtree`、`fs.rm`、`Path(...).unlink()`）/ 强杀进程
  （`kill -9`、`killall`、`pkill`）/ 覆盖式重定向 `>` / `tee`（非 `-a`）；
- **不打扰**：新建文件、追加 `>>`、读取、搜索、精确编辑、无害重定向（`2>/dev/null`）。

命中后走 DSH 原生审批：提示里写清**要删什么、为什么危险**，主人点同意才执行；
**审批不可用时一律拒绝**（fail-closed），绝不"弹不出来就放行"。

## 安装

```bash
# 源码放在本机插件目录，然后走官方命令装配
dsh plugin --profile web add link:/path/to/dsh-destructive-gate
```

## 配置

| 键 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 总开关（env `DSH_DESTRUCTIVE_GATE=0` 亦可关） |
| `gateMove` | `false` | `mv` 是否也拦（移动不算删除，默认不拦） |
| `gateOverwriteWrite` | `false` | `write` 覆盖已存在文件是否拦（默认不拦：写入免授权） |
| `gateEdit` | `false` | 精确编辑是否拦（默认不拦） |
| `allowPatterns` | `[]` | 主人预放行的片段，例如 `["/tmp/", "/var/folders/"]` |
| `approvalTimeoutMs` | `180000` | 确认等待上限 |

## 审计

每次判定落一行 JSON 到 `~/.dsh/destructive-gate/journal.jsonl`：

```json
{"t":1759700000,"tool":"bash","kind":"rm","decision":"denied:unavailable","detail":"rm -rf /tmp/x"}
```

`decision` 取值：`approved` / `allowlisted` / `denied:<outcome>` / `request-threw` / `classify-error`。

## 诚实边界

这是**流程闸门 + 审计**，不是密码学边界：同一进程内的 agent 若铁了心换写法绕过，总能找到
未收录的形态。它的价值是——**把删除摆到主人面前**、留下痕迹、并让"解释清楚再动手"成为默认路径。
要更强，就把 `allowPatterns` 留空并保持审批通道常开。

## 开发

```bash
node test/classify.test.mjs   # 纯函数单测，不碰 DSH
```

## License

MIT
