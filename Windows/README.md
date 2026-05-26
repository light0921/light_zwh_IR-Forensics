# light_zwh_IR-Forensics — Windows 应急响应取证工具

## 概述

面向攻防演练防守方的 **Windows 单机一键取证工具**。在被攻陷的 Windows 服务器上运行，自动完成 16 个维度的证据采集与攻击链分析，输出结构化目录 + 加密 ZIP 包，附带统一时间线、实体关联图谱和自动攻击链推断。

**核心设计理念：** Forensic Grade 取证 — VSS 快照优先读取（绕过文件锁和 Hook）、SHA256 完整性校验链、WMI 双通道交叉验证、深度取证 artifacts 解析，让分析人员 30 秒内掌握失陷全貌。

## 快速开始

```powershell
# 基本用法（推荐执行方式，默认不延迟）
powershell -NoProfile -ExecutionPolicy Bypass -File .\light_zwh_IR-Forensics.ps1

# 隐蔽模式（添加随机延迟降低 EDR 告警）
powershell -NoProfile -ExecutionPolicy Bypass -File .\light_zwh_IR-Forensics.ps1 -Stealth

# 指定日志范围和快速模式
powershell -NoProfile -ExecutionPolicy Bypass -File .\light_zwh_IR-Forensics.ps1 -LogDays 14 -Fast

# 自动内存转储（需检测到 winpmem/DumpIt/Magnet RAM Capture）
powershell -NoProfile -ExecutionPolicy Bypass -File .\light_zwh_IR-Forensics.ps1 -AutoMemoryDump

# 指定 ZIP 加密密码
powershell -NoProfile -ExecutionPolicy Bypass -File .\light_zwh_IR-Forensics.ps1 -ZipPassword "MyP@ssw0rd"
```

## 命令行参数

| 参数 | 类型 | 说明 |
|------|------|------|
| `-LogDays` | int | 采集日志的天数范围，默认 7 天 |
| `-ZipPassword` | string | ZIP 归档加密密码，不指定则基于主机名自动生成 |
| `-Fast` | switch | 快速模式，跳过所有延迟 |
| `-Stealth` | switch | 隐蔽模式，添加随机延迟降低 EDR 告警（默认不延迟） |
| `-AutoMemoryDump` | switch | 自动执行内存转储（需检测到 winpmem/DumpIt/Magnet RAM Capture） |

## 运行要求

| 项目 | 说明 |
|------|------|
| **操作系统** | Windows Server 2008 R2 / 2012 / 2016 / 2019 / 2022, Windows 7/8/10/11 |
| **PowerShell** | 2.0 及以上（2.0 兼容，3.0+ 获得完整功能） |
| **权限** | 建议管理员权限（非管理员时部分采集受限，自动跳过安全日志等模块） |
| **依赖** | 纯 PowerShell 原生 cmdlet，无外部依赖 |
| **预计耗时** | 2-8 分钟（取决于日志量和 Web 目录大小） |
| **磁盘占用** | 通常 50-300MB |

## 架构设计

### 16 步采集流水线

```
模块零：诊断前置        → 环境感知（杀软/EDR/AMSI/Sysmon/Hook DLL/内存工具检测）
模块一：基础信息        → 系统概览、hotfix、Defender 审计
模块二：用户与权限      → 本地用户、组、RDP 组成员
模块三：进程服务网络    → 进程、服务、网络连接、LOLBin 检测、WMI 双通道校验
模块四：持久化启动项    → 注册表 Run、计划任务、WMI 事件订阅、服务
模块五：事件日志        → Security/System/Application + 日志篡改检测
模块六：操作痕迹        → Prefetch、Amcache、MRU、RDP 连接历史
模块七：Web 审计        → IIS 站点/配置/日志/模块
模块八：WebShell 扫描   → 11 维文件检测
模块九：内存马检测      → IIS 模块异常、AppPool 注入
模块十：文件注册表      → SUID 注册表键、可疑文件路径
模块十一：取证增强      → VSS 快照、MFT/$UsnJrnl、Prefetch 深度解析、JumpList/LNK、SRUM、USN Journal、内存转储
模块十二：时间线        → 统一时间线（所有事件按时间戳排序）
模块十二点五：JSON 报告 → 实体关联图（Process↔IP↔File↔User）
模块十二点六：攻击链推断 → 自动攻击链分析（入口→持久化→横移→C2）
数据打包               → SHA256 完整性校验链 + ZIP 加密归档
```

### 环境自适应

脚本在采集前自动执行 **诊断前置模块（模块零）**，感知当前环境的安全策略：

| 检测项 | 检测方式 | 影响 |
|--------|----------|------|
| 杀软/EDR 进程 | 进程名精确匹配（深信服、奇安信、火绒、360、金山、Defender、CrowdStrike、SentinelOne 等 20+ 款） | 检测到高级 EDR 时自动跳过 WMI 深度枚举、注册表深度遍历 |
| AMSI 状态 | 检查 amsi.dll 加载 + 实测 AmsiScanBuffer + 注册表策略 | 判断是否可安全执行脚本扫描 |
| Sysmon 驱动 | 检查 SysmonDrv 服务状态 | 决定是否依赖 Sysmon 事件日志 |
| Hook DLL | 检查 PowerShell 进程中加载的非系统 DLL | 感知 EDR 注入情况 |
| 管理员权限 | 检查当前 Token | 非管理员时自动跳过安全日志采集 |

## 各模块采集详情

### 模块零：诊断前置
- 杀软/EDR 进程检测（20+ 厂商特征库）
- AMSI 完整性检测（DLL 加载 + 实测扫描 + 注册表策略）
- Sysmon 驱动状态
- PowerShell 进程 Hook DLL 检测
- **内存取证工具检测：** winpmem / DumpIt / Magnet RAM Capture
- 环境感知结果影响后续高危模块的执行策略

### 模块一：基础信息收集
- 系统版本、Build、安装日期
- 硬件资源（CPU/内存/磁盘）
- 环境变量（含 PATH 异常检测）
- 已安装补丁列表（hotfix）
- **Windows Defender 审计：** 排除项（路径/进程/扩展名/IP）、实时保护状态、云端保护级别、签名更新时间
- 系统代理配置（Internet Explorer 代理）
- 本地防火墙规则（含可疑放行规则标记）

### 模块二：用户与权限
- 本地用户完整列表（用户名、启用状态、描述、上次登录时间）
- 本地组完整成员列表
- **RDP 用户组专项检查**
- 管理员组成员审计
- 可疑用户标记（新增用户、异常管理员组成员）

### 模块三：进程、服务与网络
- **运行进程：** 完整进程列表（名称/PID/PPID/路径/所有者/命令行）
- **LOLBin 专项检测：** 检测 30+ 种高危系统工具滥用（powershell 下载执行、certutil 解码、mshta 远程加载、regsvr32 SCCP 等）
- **WMI 双通道校验：** WMI + tasklist + Get-Process 三通道交叉验证，检测 WMI Hook 和进程隐藏
- **服务列表：** 所有 Windows 服务（名称/显示名/状态/启动类型/路径）
- **服务风险标记：** svchost 非标准挂载、Interactive Detect 模式、可疑服务名
- **网络连接：** 所有 TCP/UDP 连接（本地/远程地址、PID、进程名、所有者）
- **网络连接分析：** 按远程 IP 聚合统计、非标准端口标记、可疑 C2 端口检测

### 模块四：持久化与启动项
- **注册表 Run 键：** HKLM/HKCU Run/RunOnce/Policies\Explorer\Run
- **计划任务：** 所有计划任务（名称/路径/触发器/操作命令）
- **计划任务异常检测：** 非 Windows/Microsoft 目录任务、可疑命令参数
- **WMI 事件订阅：** __EventFilter / __EventConsumer / __FilterToConsumerBinding 完整枚举
- **服务持久化：** 自动启动服务审计
- **启动文件夹：** Common Startup / User Startup
- **AppInit_DLLs / AppCertDlls**
- **Winlogon Shell / Userinit / Notify 检测**
- **LSA Provider / Authentication Package**
- **PowerShell Profile 文件检测**

### 模块五：关键日志提取
- **安全日志：** 登录事件(4624/4625)、特权使用(4672)、账户管理(4720-4738)、进程创建(4688)、审计策略变更(4719)
- **系统日志：** 服务事件(7045)、时间变更、驱动加载
- **应用程序日志：** 应用崩溃与异常
- **日志采集方式：** Get-WinEvent（PS 3.0+，含完整事件数据）/ wevtutil 降级回退（PS 2.0）
- **日志篡改检测：** 日志文件大小异常、事件 ID 连续性中断

### 模块六：痕迹与历史操作
- **RDP 连接历史：** Terminal Server Client\Default、远程桌面缓存
- **Prefetch 文件：** 应用程序执行痕迹（文件名、执行次数、最后执行时间）
- **Amcache/RecentFileCache：** 文件执行和执行时间
- **UserAssist 注册表：** GUI 程序执行频次和最后执行时间
- **Shellbags：** 资源管理器文件夹浏览历史
- **MUICache：** 可执行文件运行记录
- **最近文件：** Recent Items、Office MRU、RunMRU
- **浏览器历史简介**
- **PowerShell 历史：** ConsoleHost_history.txt
- **CMD 历史：** doskey 宏
- **USB 设备历史：** SetupAPI 日志

### 模块七：Web 服务器审计
- **IIS 版本与配置检测**
- **IIS 站点枚举：** 站点名/状态/物理路径/绑定
- **IIS 应用池：** 名称/状态/托管管道/标识
- **IIS 模块：** 加载模块列表（含可疑非标准模块标记）
- **IIS 日志扫描：** 近期日志文件、路径概览
- **IIS 配置文件：** ApplicationHost.config 备份

### 模块八：WebShell 文件检测（11 维）
1. 最近 N 天修改的脚本文件（.php/.jsp/.asp/.aspx/.ashx/.asmx）
2. **高危函数特征：** eval/system/exec/Runtime.exec/ProcessBuilder/CreateObject/WScript.Shell 等
3. **管理工具特征：** 菜刀/蚁剑/冰蝎/哥斯拉/Weevely/C99/R57（特征字符串匹配）
4. 经典特征库匹配（含框架白名单自动排除）
5. 图片马检测（图片中嵌入代码 + 双扩展名）
6. 配置型后门（.htaccess / web.config）
7. 文件熵分析（熵 > 7.0 告警）
8. 异常文件大小（< 50B 极小 loader / > 500KB 打包 WebShell）
9. 可疑文件名（纯数字/随机字符串）
10. 时间戳异常（ctime-mtime 差异 >30天）
11. 隐藏脚本文件

### 模块九：内存马检测
- **IIS 模块异常检测：** 已加载模块与非托管模块对比
- **AppPool 进程检测：** w3wp 进程异常 DLL 分析
- **ASP.NET 临时编译目录扫描：** 可疑 DLL 和 compiled 文件
- **可疑 .NET 程序集检测：** 非 GAC/非标准路径加载
- **app_offline.htm 检测：** AppPool 重启痕迹
- **Application_BeginRequest 注入特征检测**

### 模块十：文件与注册表关键保护点
- **不可变文件检测：** attrib +R +S +H 标记的可疑文件
- **注册表关键路径审计**
- **hosts 文件 / DNS 配置**
- **敏感目录文件排查：** %TEMP%、%WINDIR%\Temp、ProgramData
- **可疑计划任务文件**

### 模块十一：取证增强采集（Forensic Grade）
- **VSS 快照：** 创建 Volume Shadow Copy，关键文件优先从快照读取（绕过文件锁和 API Hook）
- **Raw Copy：** VSS → robocopy /b → 直接复制，三级降级策略
- **Prefetch 深度解析：** 解析 .pf 二进制结构，提取执行次数、最后运行时间、依赖 DLL 列表
- **Amcache/Shimcache：** 注册表 Hive 深度解析，提取程序执行记录
- **JumpList/LNK：** 枚举 AutomaticDestinations/CustomDestinations，解析 LNK 文件结构（目标路径、时间戳、文件属性）
- **SRUM：** 系统资源使用监控数据采集（网络流量、应用使用时间）
- **USN Journal：** 文件变更日志，过滤关键事件（FILE_CREATE/DELETE/RENAME/DATA_EXTEND/OVERWRITE）
- **$MFT 元数据：** Master File Table 时间戳分析
- **注册表 Hive 导出：** SAM/SECURITY/SYSTEM/SOFTWARE（优先从 VSS 读取）
- **内存转储：** 自动检测 winpmem/DumpIt/Magnet RAM Capture，`-AutoMemoryDump` 自动执行

### 模块十二：统一时间线
- 所有模块产生的带时间戳事件合并排序
- 格式：`Unix时间戳 | 事件类型 | 详情`
- 支持导入 Timeline Explorer 等工具分析

### 模块十二点五：统一取证 JSON 报告
- 结构化 JSON 输出，包含：
  - 系统信息摘要
  - 进程列表（含父子关系）
  - 网络连接（含进程关联）
  - 用户与权限
  - 持久化机制
  - WebShell 命中
  - **实体关联层（Entity Correlation）：** PID↔IP↔File↔User 关系图

### 模块十二点六：自动攻击链推断
基于采集数据自动关联分析，输出可能的攻击链：

```
[入口] 检测到的可疑登录（非工作时间/异常 IP）
  → [权限提升] 可疑 SUID/特权操作
  → [持久化] 新增计划任务/WMI 事件/服务
  → [横向移动] RDP/PSExec/WinRM 连接目标
  → [C2通信] 可疑出站连接（非标准端口/已知恶意 IP）
  → [痕迹清理] 日志清空/Wevtutil cl/auditpol 禁用
```

## 输出结构

取证完成后生成 `<计算机名>_Report_<时间戳>.zip`（加密），解压后目录结构：

```
DESKTOP-XXX_Report_20260526_100000/
├── _Summary_Report.txt          # 采集项索引表（含 ZIP 密码）
├── SHA256SUM.txt                # 完整性校验链（所有文件 SHA256）
├── Timeline.csv                 # 统一时间线
├── ForensicReport.json          # 结构化取证报告（含实体关联）
├── AttackChain.json             # 自动攻击链推断（含 MITRE ATT&CK 映射）
│
├── Diagnostics/                 # 诊断信息
│   ├── EnvironmentDiag.txt      # 环境诊断报告（AV/AMSI/Sysmon/Hook）
│   ├── WMI_CrossValidation.txt  # WMI 双通道交叉验证结果
│   └── MemoryToolsDetection.txt # 内存取证工具检测
│
├── SystemInfo/                  # 系统信息
│   ├── SystemOverview.txt       # 系统概览
│   ├── InstalledHotfix.txt      # 补丁列表
│   ├── WindowsDefender.txt      # Defender 审计
│   ├── FirewallRules.txt        # 防火墙规则
│   ├── MFTInfo.txt              # NTFS $MFT 信息
│   ├── PrefetchAnalysis.txt     # Prefetch 深度解析（执行次数/最后运行/依赖DLL）
│   ├── AmcacheShimcache.txt     # Amcache/Shimcache 采集
│   ├── SRUMInfo.txt             # SRUM 采集
│   ├── USNJournal.txt           # USN Journal 关键事件
│   └── RegistryHiveExport.txt   # 注册表 Hive 导出（SAM/SECURITY/SYSTEM/SOFTWARE）
│
├── Persistence/                 # 持久化痕迹
│   ├── RegistryRunKeys.txt      # 注册表 Run 键
│   ├── ScheduledTasks.txt       # 计划任务
│   ├── WMIEventSubscriptions.txt# WMI 事件订阅
│   ├── Services.txt             # 服务列表
│   └── ...
│
├── LiveResponse/                # 运行时状态
│   ├── RunningProcesses.txt     # 进程列表（含命令行）
│   ├── LOLBinDetection.txt      # LOLBin 滥用检测
│   ├── NetworkConnections.txt   # 网络连接（含所有者）
│   ├── NetworkAnalysis.txt      # 网络分析（聚合+风险标记）
│   └── Services.txt             # 服务状态
│
├── EventLogs/                   # 事件日志
│   ├── Security_Logon*.txt      # 登录事件
│   ├── Security_Process*.txt    # 进程创建
│   ├── System_Service*.txt      # 服务事件
│   └── LogTamperCheck.txt       # 日志篡改检测
│
├── WebServerAudit/              # Web 审计
│   ├── IIS_Configuration.txt    # IIS 配置
│   ├── IIS_Modules.txt          # IIS 模块
│   ├── WebShellDetection.txt    # WebShell 11维扫描
│   ├── MemoryHorse_Detection.txt# 内存马检测
│   └── ...
│
├── History/                     # 历史痕迹
│   ├── RDP_Connections.txt      # RDP 连接历史
│   ├── JumpListAnalysis.txt     # JumpList/LNK 文件分析
│   ├── PSConsoleHistory.txt     # PS 历史
│   ├── PSBase64Decoded.txt      # PS Base64 命令解码
│   ├── CMDHistory.txt           # CMD 历史
│   ├── BrowserTraces.txt        # 浏览器痕迹
│   ├── RecentFiles.txt          # 最近打开文件
│   └── ...
│
└── MemoryDump/                  # 内存转储（需 -AutoMemoryDump）
    └── memory_*.raw             # 内存镜像文件
```

## 关键特性

### Forensic Grade 取证能力

- **VSS 快照优先读取：** 创建 Volume Shadow Copy，关键文件（注册表 Hive、Amcache 等）优先从快照读取，绕过文件锁和可能的 API Hook
- **Raw Copy 三级降级：** VSS → robocopy /b → 直接复制，确保证据完整性
- **SHA256 完整性校验链：** 对所有证据文件生成 SHA256 哈希，输出 SHA256SUM.txt，可事后验证证据未被篡改
- **WMI 双通道校验：** 进程使用 WMI + tasklist + Get-Process 三通道交叉验证，检测 WMI Hook 和进程隐藏
- **深度取证 artifacts：** Prefetch 二进制解析、JumpList/LNK 解析、SRUM、USN Journal
- **内存取证接口：** 自动检测 winpmem/DumpIt/Magnet RAM Capture，`-AutoMemoryDump` 自动执行转储

### LOLBin 专项检测

内置 30+ 种 Windows 系统工具滥用的检测规则，覆盖 MITRE ATT&CK 常见 LOLBin 技术：

```
• powershell -enc / -e / -nop -w hidden / IEX / DownloadString
• certutil -decode / -urlcache
• mshta http:// / javascript:
• regsvr32 /s /u /i:http
• rundll32 javascript:
• wmic process call create
• cscript / jscript / wscript
• bitsadmin /transfer
• msiexec /i http
• cmstp /s
• odbcconf /f
• msbuild / xslt
• reg import / export
• schtasks /create
• sc create / config
• findstr /v (数据泄露)
• nltest /domain_trusts
• net use / net view
• 反向 Shell 特征 (nc / ncat / bash -i / socket)
```

### 抗干扰设计

- **环境感知：** 检测到高级 EDR 时自动降低采集强度，避免触发告警或被阻断
- **可选随机延迟：** `-Stealth` 模式下添加随机延迟降低行为特征（默认不延迟，避免反检测行为本身触发 EDR 告警）
- **安全执行包装：** 所有外部调用通过 `__SafeExec` 包装，单点失败不影响整体采集
- **关键步骤标记：** 标记前后依赖关系，后续模块自动感知前置步骤失败
- **PS 2.0 兼容：** 全版本兼容，wevtutil 降级回退，确保 Win2008 R2 等遗留系统可用

### 输出增强

- **统一时间线：** 所有事件按 Unix 时间戳排序，可直接导入 Timeline Explorer
- **实体关联图：** PID↔IP↔File↔User 关系可导入图数据库
- **自动攻击链推断：** 从入口到 C2 自动关联
- **ZIP 加密：** 基于主机名的 SHA256 自动生成密码，或手动指定

## 与 Linux 取证脚本的互补

| 维度 | IR-Forensics (Windows) | emerge_collect (Linux) |
|------|----------------------|------------------------|
| 环境诊断 | 杀软/EDR/AMSI/Sysmon/Hook DLL 感知 | Ptrace/Raw Socket/memfd 检测 |
| WebShell | 11 维文件 + IIS 模块 + ASP.NET 动态编译 | 11 维文件 + PHP/JSP/ASP 全覆盖 |
| 内存马 | IIS 模块异常 + AppPool 注入 | Java/PHP/Python/Node.js/eBPF 多语言 |
| 持久化 | WMI 事件订阅 + 注册表 Run + AppInit_DLLs | crontab/systemd/LD_PRELOAD/SSH |
| 痕迹 | Prefetch/Amcache/UserAssist/RDP 历史 | known_hosts/Vim/数据库历史 |
| 输出 | JSON + 时间线 + 攻击链推断 | JSON + 时间线 + 风险评分 |

## 注意事项

1. **建议管理员权限运行** — 非管理员时安全日志、VSS 快照、注册表 Hive 导出等采集自动跳过
2. **对业务几乎无影响** — 仅读取系统状态，不修改任何配置
3. **检测到 EDR 时行为自适应** — 自动降低采集强度
4. **默认不延迟** — 如需隐蔽模式，请显式使用 `-Stealth` 参数
5. **内存转储需手动开启** — 使用 `-AutoMemoryDump` 参数自动执行，文件较大（通常 4-32GB）
6. **打包可能较慢** — 大日志文件时打包耗时较长，耐心等待
7. **通过 U 盘或 scp 传出** — 不要在失陷主机长期留存取证结果
8. **取证结果具有时效性** — 内存马可能因进程重启消失，发现告警后立即执行
9. **完整性校验** — 使用 `SHA256SUM.txt` 验证证据完整性：`certutil -hashfile SHA256SUM.txt SHA256`
