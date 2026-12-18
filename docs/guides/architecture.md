# 架构与安全边界

> 语言切换：[English](architecture.en.md) ｜ 简体中文
>
> 本文说明本插件的工作原理、安全边界与已知限制。权限规则（含会话级授权目录）的使用方法见
> [权限规则指南](permission-rules.md)。适用版本 `v0.2.2-beta.2`，兼容基线
> dsh `0.2.0-rc.2`。

## 工作原理

DSH 沙箱允许写哪里 = 允许清单（allow-list）。本插件向清单**追加沙箱授权目录**，
分两层：

- **全局层**：设置页配置的 `allowedDirs`（通配符模式），对所有会话生效；
- **会话层**：每个会话在会话面板里单独配置的「本会话授权目录」，只对本会话
  生效。解析时两层**取并集**：本会话的授权集合 = 全局模式 ∪ 本会话目录，
  其他会话看不到本会话的条目（隔离边界：模型可见性、write/edit 工具与命令门按会话；
  Windows 的 ACE 记在工作区写 SID 下，同一工作区的其他会话经 shell 仍可写）。会话层存储在 `$DSH_HOME/sandbox-allowlist-session-dirs.json`（按会话 id 分键的侧车文件，与授权清单同侧），Windows 上其 ACE 挂到本会话工作区根的记账下，撤销即回收。

- **Windows**：沙箱用「工作区写 SID 的 Write ACE」作为允许清单。插件在授权目录上
  物化该 SID 的**继承式写 ACE**（`(OI)(CI)(W,D,DC)`）→ 受限 CLI 直接可写、未来
  子目录自动继承；write/edit 工具由自研 fs 栅栏放行同一份清单。
  **撤销即回收**：从配置中删除目录会触发自动对账，把之前写入该目录树（含子目录）
  的写 ACE 一并移除——无需任何手工清理。对账清单持久化在
  `$DSH_HOME/sandbox-allowlist-grants.json`，即使进程离线时改过配置，下次启动
  也会自动补齐回收。对账按工作区惰性触发：某个工作区的会话再次被使用时（发送消息、
  构建模型请求）即对齐一次当前配置，同一工作区最多每 15 秒一次；插件重载（配置变更）
  时还会立刻对齐**正在运行的会话**所属工作区（按会话存储枚举，规模随运行中会话数，
  而非历史工作区数）——工作区再多也不会一次性全量对账。
- **Linux**：`bwrap` 追加 `--bind <root> <root>`。
- **macOS**：core 把受限命令包成 `sandbox-exec -p <SBPL profile> -- <原命令>`。
  provider 在 core 的 `runnerArgv()` 钩子里向 profile 末尾追加
  `(allow file-write* (subpath "<目录>"))`，由 `confine()` 哨兵核对追加确已落到
  最终 argv。SBPL 后写覆盖先写，原生 `deny file-write*` 在工作区与授权目录之外
  继续生效。runner 由 core 按后端名传入、不靠二进制名推断，运维自声明的
  `runnerCommand` profile 也不会被改写；授权目录在 `policy.mjs` 中已按 realpath
  规范化（Seatbelt 按解析后的真实路径匹配，`/tmp` 与 `/private/tmp` 是同一处）。

## 安全边界（务必阅读）

- **宽 `pattern` 的授权力度 = 全机执行**：`allow` 的语义含沙箱升级授权，一条宽
  规则等于把该前缀下**任意**命令授权到沙箱外——`git *` 连 git 协议注入
  （`ext::sh`）也放行；`pnpm *` 等于放行 `pnpm run <任意脚本>` / `pnpm dlx
  <任意包>`。请用窄规则（`git status*`、`pnpm test*`）表达精确意图。
- **三条硬轨道，任何规则都覆盖不了**（命中即回落人工审批）：
  1. 结构解析不了：进程替换、`$((`、引号不配对、递归超深——fail-closed；
  2. 路径越界：升级相位里，写入或重定向目标落在工作区与授权目录之外（含「看着
     是读其实会写」的形状，如 `uniq 输入 输出`、`git log --output=…`）时不自动
     放行；沙箱内真正越界的写由文件栅栏直接拒绝。要写工作区之外，正道是加入沙箱
     授权目录——那样命令根本不会被沙箱拒绝，也就不需要升级审批；
  3. 禁读联动：升级会一并解除 `noRead` 限制，因此命令引用了禁读目标时绝不自动
     放行——`allow` 规则也**不覆盖**这条轨道。
- **noRead 只约束模型的文件工具与经 `ctx.fs` 的读取**：`bash`/`pwsh` 的
  cat/type/Get-Content 与 `grep`/`glob` 工具（spawn 原生 ripgrep，不经 `ctx.fs`）
  无法按文件名/扩展名在水面下强制拦截（进程级 ACL deny / bwrap 目录隐藏是后续
  方向）。**真敏感的文件请移出模型可达范围**，或用命令规则 deny 明显的读取命令。
  另：目录级禁读下，其**父级**目录列表仍会显示该目录名（模型能看到「存在这个
  目录」，但读不进任何内容）；会话处于 `danger-full-access`（显式全信任）时
  禁读不生效，与写沙箱一致。
- **能力分类表是保守的手写表**：表里没有的程序一律 `unknown`（只弹审批、绝不
  自动放行）。少数刻意的保守取舍：`sed` 归为 `opaque`（其 `e`/`w`/`r` 命令能
  执行与写文件，逐脚本解析不可靠）；只有枚举在只读表里的可信 `get-*` getter 才归为
  `read`；其余 `get-*`（含自造程序）一律 `unknown`、只弹审批——「批准动词约定」
  只是命名习惯，不构成能力证明。每个程序只归属一张表（`test/test.mjs` 有
  单源断言），新增条目必须同时加测试。
- **元程序展开只覆盖 package.json 脚本**：`pnpm run <script>`（含 `pre`/`post`
  钩子）会按脚本真实内容判定，读不到清单或脚本名不存在时保持保守；
  `node script.mjs`、`mvn deploy` 之类没有能力类兜底，需要显式 `allow` 规则。
  注意：容器命令命中 `allow` 规则时，授权只继承给 `read` / `local-write` /
  `repo-exec` 且无越界目标、无 env 前缀的脚本体；`opaque` / `destructive` /
  `unknown` / `external` 的脚本仍按自身判定（否则一条 `pnpm *` 就能洗白任意脚本）。

## 已知限制

- **Windows**：授权目录必须存在且归当前用户所有（需能改 DACL）；撤销回收失败
  （如目录易主、无法改写 DACL）的目录会离开授权清单、进入待回收记录（pendingRevoke），
  下次对账自动重试；根目录已删除视为已回收，子目录在回收途中消失会先记一次失败、
  下一轮按缺失落账。撤销回收部分失败后又重新纳入配置的目录，会先重新物化 ACE 再
  显示为已授权。授权清单落盘失败时，该工作区会记入内存待定集合并在下次对账
  重试（不会留下「有 ACE、无记账」的残留）；清单是整表覆盖写，多实例同时运行是
  「最后写入者胜出」。回收宿主优先系统自带 Windows PowerShell 5.1，
  缺失时回退 PowerShell 7（pwsh）；两者皆缺时回收挂起并告警。若插件被卸载而
  目录残留 ACE，可用 `node scripts/revoke.mjs` 应急清理（通常无需使用）。
- **Linux**：`bwrap` 路径已实现但尚未真机验证；`landlock` 不支持。
- **macOS**：追加依赖 core「profile 经 `-p` 传入」的形态；形态变化时退回原生 profile
  并告警一次（沙箱保持有效，只是授权目录不生效）。`sandbox-exec` 已被 Apple 标记
  弃用，当前系统仍可用，未来版本可能失效。
- write/edit 工具只在 `workspace-write` 模式下放行授权目录。
- noRead 的 `ask` 规则只作用于 read / read_image / edit 工具；write 覆盖旧文件
  只受 `deny` 规则的 fs 层拦截，新建不受限；目录级 `deny` 另拦 listDir。
- 运行中的插件安装/卸载/启停依赖 dsh 宿主对 profile 补丁层的动态重载；若遇到
  异常，参见 [已知问题](../issues/ki-1-session-controller-reload-race.md)。
- dsh 升级若改变基类（`SandboxPolicyService` / `SandboxedFileSystem` /
  `LocalSandboxProvider`）的签名，本插件需要相应小调。

## 配套文档

- [权限规则指南](permission-rules.md)（[English](permission-rules.en.md)）——权限规则（含会话级授权目录）的使用与排障
- [README](../../README.md)（[English](../../README.en.md)）——安装与快速开始
- [开发与测试](../development.md)（[English](../development.en.md)）——测试、构建与内部契约
- [已知问题](../issues/ki-1-session-controller-reload-race.md)——KI-1 重载竞态的背景与处置
