# 群星（Stellaris）多线程性能优化插件（`stellaris_mt`）

[![Build & Test](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml/badge.svg)](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tom63001/TrueMultiThreadingStellaris?label=Release&color=brightgreen)](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

面向 **Stellaris《群星》v4.6.2 "Corona Borealis"（校验和 `9281`）Windows x64** 的即插即用原生 C++20 运行时性能与多线程优化插件——**不阉割人口、不砍 AI、不改动任何游戏规则与校验和**；全算子经 **1.5 亿+ 次实时影测 0 偏差与 30 天短窗 SHA-256 存档逐字节一致性验证**，仅需 2 个文件（`version.dll` + `stellaris_mt.ini`）即插即用，兼容主流 4.6+ 创意工坊 Mod。

> [!NOTE]
> **免责声明**：本项目为**非官方、免费、非商业、开源**的性能研究与底层优化项目，**与 Paradox Interactive 无任何隶属、背书或官方支持关系**。项目**不包含任何** Paradox 游戏资源，不解锁 DLC，不绕过 DRM，也不修改磁盘上的任何游戏原始文件。所有 Hook 与补丁在安装前均执行严格的 x64 机器码特征校验，在不支持的游戏版本上会自动安全跳过，不会强行写入内存。

---

## 实测 A/B 基准数据亮点

测试平台：**AMD Ryzen 7 5800X3D（8 核 16 线程，96 MB 3D V-Cache）** + **RTX 4080**：

### 1. 5,000 星河实机渲染 A/B 对比 — Stellaris v4.6.2（`9281`，2300 年）

原生 Stellaris **v4.6.2（`9281`）**，5,000 星大银河（`4,971` 个星系、`53,296` 颗行星、`35` 个初始帝国 / `177` 个国家实体、`596` 个殖民地、`15,090` 支舰队、`21,494` 艘舰船、`95` 座巨构建筑），由 `2200 -> 2300` 年自然演化，实测 `2300.01.01 -> 2301.01.02`（`360 天`），`ticks_per_turn=1` 开启真实可见 D3D11 窗口渲染（`1260×1080`）：

| 指标（`2300.01.01 -> 2301.01.02`，`360 天`，`tpt=1`） | 原版 v4.6.2 | 全量 MT（Stage 3A–6.5，智能 30Hz） | 加速比 |
|---|---:|---:|---:|
| **读档耗时** | `483.42 秒`（`8 分 03 秒`） | **`41.61 秒`** | **`11.62×` 提速** |
| **1 年实机模拟（`360 天`，`tpt=1`）** | `371.70 秒`（`6 分 11.7 秒`） | **`111.68 秒`（`1 分 51.7 秒`）** | **`3.33×` 提速** |
| **平均每天耗时** | `1,032.5 ms/天` | **`310.2 ms/天`** | **`3.33×` 吞吐** |

- **长时运行稳定性（v4.6.2）**：5,000 星银河连续 80 年不间断演化（`2220 -> 2300`，耗时 `65 分钟`，`50.5 亿` 次 `mimalloc` 内存分配）全程 **`0` 崩溃**，物理内存占用平稳封顶 **`PeakWS = 5,268 MB`**（含 Stage 6 `S6R5b` 周期性 D3D11/Gfx 资源回收保底修复）。

### 2. 超大后期 5,000 星银河 — Stellaris v4.6.1（`25d2`，2700 年）

Stellaris **v4.6.1（`25d2`）**，`-rng_seed=42`，5,000 星大后期存档（2700 年，`53,678` 艘舰船、`7,282` 支舰队、`36` 场活跃战争）：

| 配置方案 | 读档耗时 | 1 年模拟（`360 天`） | 相对原版 `tpt=1` 加速比 |
|---|---:|---:|---:|
| 原版（`tpt=1`，实机渲染） | `492.2 s` | `547.11 s` | `1.00×` |
| 原版（`tpt=10`，纯模拟） | `520.5 s` | `394.38 s` | `1.39×` |
| **全量 MT Stage 3A–5（`tpt=10`，纯模拟）** | **`52.4 s`（`9.9×`）** | **`120.65 s`** | **`4.53×`**（相对 `tpt=10` 为 `3.27×`） |
| **全量 MT Stage 3A–6.5（`tpt=1`，实机 D3D11 + 智能 30Hz）** | **`~50 s`（`~10×`）** | **`~126 s`** *（按 40 天速率折算）* | **`~4.34×`**（实机可流畅游玩！） |
| **全量 MT Stage 3A–6.5（`tpt=1`，实机 D3D11 + 智能 15Hz）** | **`~50 s`（`~10×`）** | **`~118 s`** *（按 40 天速率折算）* | **`~4.63×`**（实机可流畅游玩！） |

- **各子阶段加速（5,000 星 2700 年）**：读档银河距离矩阵 **`~10×`**、`UpdateAI` **`10.61×`**、`WaitGroup::Wait` 线程屏障等待 **`4.32×`**、`DailyUpdate` 日结算 **`2.89×`**、操作系统缺页中断 **`-12.7×`**；无锁帧纯 2D/UI 渲染耗时 **`-17.7%`**（`10.19 s -> 8.38 s`），智能 30Hz 渲染耗时 **`-51.7%`**（`10.19 s -> 4.93 s`）。

### 3. 真实 100 年重度 Mod 局实测 — Stellaris v4.6.1（`25d2`，10 个 Mod 同开）

Stellaris **v4.6.1（`25d2`）**，`-rng_seed=42`，`2200 -> 2300` 年，1080p 可见窗口实机渲染（`tpt=1`），同时开启 10 个重度 v4.6+ 创意工坊 Mod（**Gigastructural Engineering 4.6**、**NSC3**、**UI Overhaul Dynamic**、**Dark Blue UI Remake + Patch**、**Core Framework of Kasako**、**Better Performance & Utilities**、**31 Tradition + 32 AP Slots**、**Universal Game Rules Patch**、**Beautiful Universe v2.0**；`medium` 600 星银河，12 个帝国）：

| 指标（`2200.01.01 -> 2300.01.02`，36,000 天） | 原版 + 10 个 Mod | 全量 MT（Stage 3A–6.5，30Hz）+ 10 个 Mod | 提升幅度 |
|---|---:|---:|---:|
| **100 年模拟总耗时** | `49.03 分钟`（`2,941.8 s`） | **`30.75 分钟`（`1,845.1 s`）** | **`1.59×`（节省 `18.3 分钟`）** |
| **平均推进速度** | `81.72 ms/天`（`2.04 年/分钟`） | **`51.25 ms/天`（`3.25 年/分钟`）** | **`+59.4%`** |
| **模拟有效 CPU 核数** | `2.93 核` | **`4.55 核`** | **`+55.1%` 多核扩展** |
| **物理内存峰值（`PeakWS`）** | `8,384 MB` | **`6,195 MB`** | **`-2.19 GB`（`-26.1%`）** |
| **操作系统缺页中断次数** | `4,542,792` | **`2,579,394`** | **`-43.2%`** |
| **稳定性与错误统计** | `0` 崩溃（`12,267` 条 Mod 日志） | **`0` 崩溃**（18.3 亿次内存分配，112 亿次触发器） | **100% 零崩溃** |

### 4. 严格正确性与确定性验证

- **逐字节 SHA-256 存档一致性**：30 天短窗测试存档的未压缩 `debug_dumpgamestate` 输出与原版**逐字节完全一致**（v4.6.2：`9,529,518 字节`，`0` 处差异，`3,846,550` 次实时影测 `0` 偏差；v4.6.1：`9,660,596 字节`，`674,562 / 674,562` 行，`0` 处差异）。*（注：在跨多年的长周期运行或不同帧率节奏下，群星原版基于真实挂钟时间的 AI 预算机制本身就会在两次连续原版运行间产生自然分叉。）*
- **重度 Mod 实时影测验证**：在同时开启全部 10 个 v4.6+ Mod 的情况下，全部 8 个运行时影子验证器（`MTS_*_VERIFY=1`）累计执行 **`149,704,259` 次实时对拍检查** -> **`0` 偏差**。
- **静态反汇编审计与单元测试**：全部 **153 个已验证 Hook / 补丁位点**均通过 v4.6.2 Capstone x64 反汇编与指令特征审计（`mt/verify_all.py`：`0 error(s)`），**12/12 组 C++ 单元测试全部 PASS**；DLL 导入表严格限定在 `KERNEL32 / USER32 / ADVAPI32` 内，完整转发 17/17 个 `version.dll` 代理导出函数。

---

## 下载与使用教程（即插即用，无需勾选 Mod / 无需启动项）

### 第一步：打开群星游戏根目录
在 **Steam 库** 中右键点击 **《Stellaris（群星）》** → **管理** → **浏览本地文件**，打开包含 `stellaris.exe` 的游戏安装根目录（例如 `...\SteamLibrary\steamapps\common\Stellaris\`）。

### 第二步：下载并解压到 `stellaris.exe` 同级目录
前往 [**GitHub Releases**](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest) 下载最新的 **`stellaris_mt_v4.6.2_win64.zip`**，将压缩包内的文件**直接解压到 `stellaris.exe` 所在的同一层文件夹内**（注意**不要**多套一层 `stellaris_mt_v4.6.2_win64` 子文件夹）：

```text
Stellaris/
├── stellaris.exe              <-- 游戏主程序（原文件不动）
├── version.dll                <-- 多线程优化核心模块（随游戏自动加载）
├── stellaris_mt.ini           <-- 插件配置文件（开箱即用，可用记事本打开微调）
└── stellaris_mt.ini.example   <-- 默认配置备份模板
```

> *(注：如果你是从旧版或源码手动复制，没有 `stellaris_mt.ini`，只需把 `stellaris_mt.ini.example` 复制/重命名为 `stellaris_mt.ini` 即可；注意 Windows 资源管理器若开启了“隐藏已知文件类型的扩展名”，请确认最终文件名不是 `stellaris_mt.ini.txt` 或 `stellaris_mt.ini.example`。)*

### 第三步：（可选）按你的 CPU 用记事本微调 `stellaris_mt.ini`
压缩包自带的 `stellaris_mt.ini` **开箱即用**，你也可以用记事本打开它，根据自己的 CPU 选择预设：
- **单 CCD AMD 3D V-Cache（`5800X3D` / `5700X3D` / `7800X3D` / `9800X3D`）或常规 6–8 核 CPU**：**默认即为最佳配置，无需修改任何内容**。
- **双 CCD AMD 3D V-Cache（`7950X3D` / `9950X3D`）**：拉到文件下方的 `[preset_dual_ccd_x3d]` 小节，把该节每行开头的 `# ` 井号删掉并保存（自动将主模拟钉在 96 MB 大缓存 CCD0，后台杂活分流至 CCD1）。
- **Intel 12/13/14 代大小核 / 酷睿 Ultra / 其它多核 CPU**：拉到文件下方的 `[preset_intel_hybrid]` 小节，把该节每行开头的 `# ` 井号删掉并保存。
- **（推荐进阶）后期看海 / 极速快进额外提速**：把 `[render_stage6]` 小节里 `# MTS_RENDER_FAST_HZ = 30` 开头的 `# ` 删掉并保存——在银河全图静置开 5 速时进一步大幅加速，一旦移动鼠标、滚轮缩放、点击、暂停或进入恒星系看海战，会瞬间无感恢复 60–240 FPS 原生满帧。

### 第四步：正常启动游戏 & 确认插件已生效
1. **直接正常开始游戏**：像平时一样通过 Steam 或 Paradox 启动器点击「开始游戏」即可——**不需要在启动器里添加或勾选任何 Mod，也不需要填写任何 Steam 启动项**（铁人模式与原版校验和 `9281` 不受影响，旧档/新档/Mod 档均直接生效）。
2. **确认加速已生效**：游戏启动后，`stellaris.exe` 同级目录下会自动生成日志文件 **`stellaris_mt.log`**。用记事本打开它，看到类似如下内容即代表挂载成功：
   - `CONFIG: loaded ... keys from ...\stellaris_mt.ini`
   - 所有已启用模块均显示 `OPT MODULE ... enabled=1 installed=1 ... hooks_failed=0`

> **常见问题**：如果启动游戏后**没有生成 `stellaris_mt.log`**，99% 是因为解压时多套了一层子文件夹，请确认 `version.dll` 和 `stellaris_mt.ini` 就躺在 `stellaris.exe` 旁边。
>
> 也支持自行从源码编译 `version.dll`，详见下方[从源码编译](#从源码编译-windows-x64)。

### 卸载方法
关闭游戏后，直接删除游戏根目录下的 `version.dll`、`stellaris_mt.ini`（以及 `stellaris_mt.log`、`stellaris_mt.ini.example`）即可**完全无痕还原**，本插件不会修改任何游戏本体文件或存档格式。

*（全部 42 项细粒度模块开关与排障说明，详见 [mt/dist/README.md](mt/dist/README.md) 与 [mt/dist/stellaris_mt.ini.example](mt/dist/stellaris_mt.ini.example)。）*

---

## 架构总览（11 个优化模块 · 153 个已验证位点）

| 优化阶段 | 包含模块 | 核心优化技术 |
|---|---|---|
| **Stage 3A — 核心运行时** | `opt_distmatrix`、`opt_allocator`、`opt_scheduler` | 16 线程并行 CSR Dijkstra 银河距离矩阵（读档提速 `10×+`）；Microsoft `mimalloc` 线程本地内存分配器（多线程分配吞吐 `250×`，降低 `2.2 GB` 内存峰值）；Clausewitz 引擎 `WakeFix` 唤醒风暴消除 + 无锁 `TaskSlab` 任务池 + 5 处就地 TTAS 自旋锁补丁 + Zen `PAUSE` 节拍调优 + X3D 大缓存 CCD 绑核与 BelowNormal 后台线程限流。 |
| **Stage 3B — 核心模拟重构** | `opt_ai`、`opt_daily`、`opt_micro` | `GalaxyPortalGraph` O(1) 跃迁门 / 虫洞 / 星门距离表 + LPT 国家负载调度 + 外交 TLS 竞争修复；星区 BFS 与并行舰船重算 + AVX2 修正项扫描 + 星系通行缓存 + 并行 `CountryFocus`；并行 `ShipMicroSerial` + 精确 157,081 项 `Sin` 查找表 + 零拷贝舰船批处理。 |
| **Stage 4 — 深度多线程并行** | `opt_s4_daily`、`opt_s4_micro`、`opt_s4_ai` | 并行 `any_relation`、空桶修正项跳过、传感器/视野与星区缓存、AVX2 舰船回复计算；8 线程 CCD0 `FleetMove`（静止舰队零写入跳过）、并行 `Aura` 光环 + Murmur3 差分、O(1) 计数器 PRNG、战斗与舰载机快速路径；工作线程哨兵自旋风暴修复、可续跑 Dijkstra + 旁路缓存（`8192` 槽位）、舰队排序去重、`NPlanetJobs` 哈希缓存、迭代式 `CTrigger` 语法树求值器。 |
| **Stage 5 — 日结算融合与零缓存抖动** | `opt_s5_daily` | 空 `DelayedEvents` O(1) 跳过与死代码消除；三合一融合 `CalcRegenAll` / `CalcPower` + HSA 继承缓存（面向重度 Mod 包的 `16384` 槽位 TLS 查找表）；`FleetPar` LPT 调度 + `ShipRecalc` 纪元去重；零 RFO 缓存行争用的 `CModifier` 合并/克隆 + 叶节点 `MarkDirty` 跳过；稀疏增量 `CloakDetect` 与 Pass2/Pass4 重构。 |
| **Stage 6 & 6.5 — 2D GUI 与交互流畅度** | `opt_s6_render` | `S6R1v4` 自适应父容器巨型列表镜像（8 线程并行可见性预扫描，命中率 99.6–99.99%，免疫 HUD 频繁刷新抖动）；零分配 `CullIcons`；`S6R3b-v2` 8 线程并行 17.6 万控件 `HandleInput` 预过滤；`S6R6` `O(N)` 切入星系图标压缩（消除 `~80 ms -> ~15 µs` 切图卡顿）+ 67% 屏外视口剔除；`S6R4` 缓存 `GetDoubleClickTime`；`S6R7` 平滑缩放/平移/进星系帧预算保护；`S6R5` 步调锁定的智能 30Hz 银河极速推演节流（含 `S6R5b` 周期性 D3D11/Gfx 资源回收保底）+ 零系统调用最小化渲染跳过。 |

---

## 从源码编译 (Windows x64)

编译环境要求：**Visual Studio 2022**（使用 C++ 的桌面开发 / MSVC x64 + MASM64 `ml64.exe`）。

直接在仓库根目录运行 `build.bat`：

```bat
build.bat
```

编译产物：
- `build\version.dll` 与 `build\stellaris_mt.ini`（已自动改好名，直接复制到 `stellaris.exe` 同级目录即可使用）
- `mt\build\stellaris_mt.dll` 与 `mt\build\version.dll`
- `mt\build\rip_profiler.exe`（多线程 x64 栈回溯采样性能分析器）
- `mt\build\test_*.exe`（12 组独立 C++ 单元测试套件）

运行单元测试与静态二进制审计（需本机已安装 Stellaris v4.6.2）：

```powershell
cd mt
.\build\test_hook.exe
.\build\test_s6_render.exe
python verify_all.py
```

---

## 开源协议与第三方声明

本项目基于 [MIT License](LICENSE) 开源发布。第三方组件声明（Microsoft `mimalloc`，MIT 协议）详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
