<div align="center">

# wincause

**电脑为什么突然重启、蓝屏，或者半夜自己醒来？**

一个用 Rust 编写的 Windows 10/11 单文件、默认离线诊断命令行工具。

[![CI](https://github.com/qinl0830-maker/wincause/actions/workflows/ci.yml/badge.svg)](https://github.com/qinl0830-maker/wincause/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/qinl0830-maker/wincause?include_prereleases&label=下载)](https://github.com/qinl0830-maker/wincause/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE-MIT)
[![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6.svg)](#快速开始)

[English](README.md) · **简体中文** · [架构设计](docs/DESIGN.md) · [真机验证清单](docs/VERIFY_ON_WINDOWS.md)

<br />

<img src="docs/assets/demo-zh.gif" alt="wincause 改造前后对比演示：将杂乱的事件查看器、空唤醒源和原始转储文件整理为白话蓝屏候选、15 分钟因果链、现代待机元凶和脱敏报告" width="100%" />

</div>

> **当前状态：v0.1 预发布版。** 核心解析、关联、脱敏与 CLI 已有 68 项自动化测试覆盖，非管理员实时只读命令已在中文 Windows 11 真机上通过冒烟验证；需要管理员权限或真实蓝屏样本的路径（真实小型转储、实时 SleepStudy、`--symbols`、`fix --apply`）仍待按 [docs/VERIFY_ON_WINDOWS.md](docs/VERIFY_ON_WINDOWS.md) 在测试机逐项验证。

---

## 为什么做 wincause？

Windows 其实已经记录了排错所需的大部分线索，只是分散在事件查看器、`Minidump\*.dmp`、`powercfg /sleepstudy` 和注册表里。**wincause** 把这些信息串成一条去噪后的因果时间线，用白话解释原因，并一键导出经过残留自检的脱敏报告，方便直接贴给 AI 助手或技术论坛求助。

### 四条硬承诺

| 承诺 | 实现方式 |
|---|---|
| **默认零联网** | 零遥测、零后台上报；只有用户显式传入 `wincause bsod --symbols` 时才会连接微软符号服务器下载 PDB。 |
| **绝不伪造调用栈** | 离线快检只读转储头与驱动地址区间，只给“模块候选”且置信度封顶为**中**；真实调用栈只来自 `--symbols` 调用微软官方 `!analyze -v`。 |
| **脱敏自检不过就拒写** | 确定性占位符（`<USER_1>`、`<HOST_1>`、`<IP4_PRIV_1>`…），支持 `--preview` 本地核对；残留自检未通过时拒绝静默写盘。 |
| **修复可预览、可撤销** | `wincause fix` 只列出计划；`--apply <id>` 先校验管理员权限、展示精确命令并要求在交互终端手输 ID（不提供 `--yes`），只调用 `System32` 白名单程序，先备份再改，支持 `--undo` 撤销。 |

---

## 快速开始

### 方式一：直接下载单文件程序（无需安装 Rust）

前往 [**GitHub Releases**](https://github.com/qinl0830-maker/wincause/releases) 下载静态编译的 `wincause.exe`（无需 VC++ 运行库），或按下方源码构建说明自行编译。

### 方式二：在 PowerShell 中运行

```powershell
# 普通终端：直接运行所有不需要管理员权限的诊断项
wincause scan

# 管理员终端（右键 Windows 终端 → 以管理员身份运行）：同时采集小型转储、SleepStudy、电源请求与唤醒定时器
wincause scan
wincause bsod                          # 离线快检 %SystemRoot%\Minidump 中的最新转储
wincause bsod --symbols                # 可选：调用 cdb.exe/dbgeng.dll 执行 !analyze -v（需联网下符号）
wincause wake                          # 先判 S0ix / S3，再综合 SleepStudy、电源请求、唤醒定时器与可唤醒设备
wincause export-ai --preview           # 本地预览全部脱敏对照表，确认后再导出 .md 与 .json
wincause fix                           # 仅列出安全可撤销的修复计划，不改任何设置
wincause fix --apply enable-minidump   # 展示备份、执行和撤销命令，需手动输入 ID 确认
```

支持 `--lang auto|en|zh` 切换输出语言（`auto` 自动跟随 Windows 界面语言或 `WINCAUSE_LANG` 环境变量）。

### 离线分析（分析另一台电脑导出的文件，或在 Linux/macOS 上运行）

```bash
wevtutil qe System /f:xml /e:Events > System.xml      # 在故障 Windows 电脑上导出事件
wincause scan --events-xml System.xml --dump 121526-9171-01.dmp --now 2026-12-17T12:00:00Z
wincause wake --sleepstudy sleepstudy.xml --powercfg-a a.txt --wake-armed armed.txt
```

---

## 命令速览

| 命令 | 作用 |
|---|---|
| `wincause scan` | 近 7 天去噪时间线、15 分钟崩溃前兆链、72 小时驱动/系统更新变更与白话结论 |
| `wincause bsod` | 蓝屏双引擎分析：离线头/triage 快检 + 可选 `--symbols` 微软调试引擎符号验证 |
| `wincause wake` | 区分现代待机（S0ix）与传统睡眠（S3），综合 SleepStudy XML/HTML、`/requests`、`/waketimers`、`wake_armed` 与唤醒事件 |
| `wincause export-ai` | 生成带脱敏审计与残留自检的 Markdown / JSON 诊断包，可直接贴给 AI 或论坛（`--preview` 预览） |
| `wincause fix` | 列出可撤销的安全修复（开启 256 KB 小型转储、禁用指定设备唤醒）；支持 `--apply`、`--undo` 与 `--journal` |
| `wincause rules` | 列出或校验 40 条内置 TOML 规则及通过 `--rules my.toml` 加载的自定义规则 |

<details>
<summary><strong>示例：脱敏预览表与安全修复计划输出</strong></summary>

```text
== 脱敏预览（原始值只在此处显示，不会保存） ==
category       placeholder      count  original
username       <USER_1>             4  jdoe
hostname       <HOST_1>             2  DESKTOP-7Q2M9XK
ipv4_private   <IP4_PRIV_1>         1  192.168.1.23
device_id      <DEVID_1>            1  4&2c2b3a5d&0&0008
secret         <SECRET_1>           1  ghp_abcdefghijklmnopqrstuvwxyz0123456789

替换数: 9 · 残留自检: 通过
保存这些文件？[y/N]
```

```text
[enable-minidump] 开启小内存转储（256 KB 小型转储）
    没有转储文件，下次蓝屏就无法定位到具体驱动。
    需要管理员权限
    备份： reg export HKLM\SYSTEM\CurrentControlSet\Control\CrashControl C:\Users\...\CrashControl-20261217.reg /y
    执行： reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 3 /f
    撤销： reg add HKLM\SYSTEM\CurrentControlSet\Control\CrashControl /v CrashDumpEnabled /t REG_DWORD /d 7 /f
```

</details>

---

## 核心能力

* **准确解读 Kernel-Power 41**：明确区分 `BugcheckCode = 0`（断电、电源瞬时带不动、过热或彻底死机，事件 41 只是“结果”不是原因）、`PowerButtonTimestamp != 0`（长按电源键强关）以及带蓝屏代码的重启，不再误导用户去搜“如何修复 Kernel-Power”。
* **因果崩溃链与事件去噪**：自动折叠高频显卡超时（TDR 4101）、WHEA 17–20 硬件告警与应用崩溃（1000/1001/1002），串联每次崩溃前 15 分钟的前兆事件以及 72 小时内的驱动和 Windows 更新变更。
* **超越 `powercfg /lastwake` 的唤醒分析**：现代待机（S0ix）笔记本上 `/lastwake` 经常返回为空。wincause 会先通过 `GetPwrCapabilities` 判断 S0ix 或 S3，优先解析 SleepStudy 报告中的深度休眠占比（DRIPS）、耗电率和主要元凶，并明确提示空 `/lastwake` 属于正常现象。
* **无管理员权限优雅降级**：小型转储、SleepStudy、`/requests`、`/waketimers` 需要管理员权限；普通终端运行时会将其归入“已跳过”并附带提权步骤，其余诊断照常完成。
* **可扩展 TOML 规则库**：内置 40 条中英双语规则（`crates/diag-core/rules/builtin.toml`），可通过 `--rules my.toml` 新增或覆盖规则，并用 `wincause rules --check` 校验语法。

---

## 坦诚对比

| 能力 | 事件查看器 | 可靠性监视器 | BlueScreenView / WhoCrashed | WinDbg `!analyze -v` | **wincause** |
|---|:---:|:---:|:---:|:---:|:---:|
| 串联 KP41、蓝屏、TDR、WHEA、应用崩溃与驱动/更新变更 | ✗ | 部分 | ✗ | ✗ | ✓ |
| 正确解释 KP41 `BugcheckCode = 0` | ✗ | ✗ | ✗ | 不适用 | ✓ |
| 离线读取转储蓝屏码、参数与模块候选 | ✗ | ✗ | ✓ | ✓ | ✓ |
| 真实符号调用栈与 `MODULE_NAME` | ✗ | ✗ | 仅 WhoCrashed | ✓（权威） | `--symbols` 调用 WinDbg 引擎 |
| 睡眠与唤醒分析（S0ix SleepStudy + 定时器 + 可唤醒设备） | 仅原始事件 | ✗ | ✗ | ✗ | ✓ |
| 适合发给 AI 或论坛的脱敏审计报告 | ✗ | ✗ | 未脱敏 HTML | ✗ | ✓ |
| 可撤销的安全引导修复（`--undo`） | ✗ | ✗ | ✗ | ✗ | ✓（小范围白名单） |
| 开源（MIT） | ✗ | ✗ | ✗（免费闭源） | ✗ | ✓ |
| 实测成熟度 | 系统自带 | 系统自带 | 10 年以上 | 行业金标准 | **v0.1 预发布版** |

其他工具更强的方面：**WinDbg** 仍是单个转储深度调试的权威（`--symbols` 直接调用其引擎）；**BlueScreenView** 对各类老旧转储变体兼容性更广；**事件查看器**包含全部系统日志，而 wincause 只聚焦最关键的崩溃、硬件、驱动与电源事件。

---

## 从源码构建

需要 Rust **1.89+**（MSRV 1.89）。

```bash
cargo test --workspace --locked                                        # 任意操作系统
cargo build --release --locked -p diag-cli --target x86_64-pc-windows-msvc
```

构建不依赖 VC++ 运行库的单文件 Windows 发布版：

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked -p diag-cli --target x86_64-pc-windows-msvc
```

架构分为三个 crate：`diag-core`（纯 Rust 跨平台核心）、`diag-win`（`cfg(windows)` 系统接口与安全执行层）与 `diag-cli`（`wincause` 命令行入口），详见 [docs/DESIGN.md](docs/DESIGN.md)。

## 已知局限

* 小型转储的 triage 布局依据公开结构定义与合成夹具编写，尚未验证的偏移和真机行为都列在 [docs/VERIFY_ON_WINDOWS.md](docs/VERIFY_ON_WINDOWS.md)。
* 离线模块候选基于地址区间查找，不是符号展开的真实调用栈；在向厂商反馈驱动 bug 前请使用 `--symbols` 确认。
* 实时 SleepStudy 优先调用 `powercfg /sleepstudy /xml` 并回退 HTML，但不同 Windows 版本的 SleepStudy 字段仍可能变化。
* x64 转储完整解析；ARM64 转储目前仅读取头部字段；32 位转储会直接提示不支持。

## 许可证

MIT — 见 [LICENSE-MIT](LICENSE-MIT)。
