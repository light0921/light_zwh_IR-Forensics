# ============================================================
# 脚本名称: IR-Forensics.ps1
# 用途: Windows 应急响应取证工具 — 护网/攻防演练场景
# 说明: 用于被攻陷服务器的数据提取、攻击链溯源分析与证据固定
# 兼容: PowerShell 2.0 / 3.0 / 4.0 / 5.x
# 作者: zwh_light
# Recommended execution: powershell -NoProfile -ExecutionPolicy Bypass -File .\IR-Forensics.ps1
# ============================================================

# ---- 脚本参数 ----
param(
    [string]$ZipPassword = '',
    [int]$LogDays = 7,
    [switch]$Fast,
    [switch]$Stealth,
    [switch]$AutoMemoryDump
)

# ---- 全局配置 ----
$script:__WorkRoot = $null
$script:__DiagInfo = @{}
$script:__SummaryItems = @()
$script:__PSMajor = $PSVersionTable.PSVersion.Major
$script:__LogDays = $LogDays
$script:__FastMode = $Fast.IsPresent
$script:__StealthMode = $Stealth.IsPresent
$script:__AutoMemoryDump = $AutoMemoryDump.IsPresent
$script:__ProgressLog = $null
$script:__SkipModules = @()
$script:__CriticalFailures = @{}
$script:__GeneratedZipPassword = $null
# 全局随机数生成器（复用避免高频创建）
$script:__Rng = New-Object Random

# 脚本所在目录（PS 2.0 兼容）
$script:__ScriptDir = if ($MyInvocation.PSCommandPath) {
    Split-Path $MyInvocation.PSCommandPath -Parent
} else {
    Split-Path $MyInvocation.MyCommand.Path -Parent
}

# ---- 自动生成 ZIP 密码 ----
if ([string]::IsNullOrEmpty($ZipPassword)) {
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $compNameBytes = [System.Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME)
        $hashBytes = $sha256.ComputeHash($compNameBytes)
        $sha256.Clear()
        $hexPart = [BitConverter]::ToString($hashBytes, 0, 4).Replace("-", "")
        $tsPart = (Get-Date -Format "HHmmss")
        $script:__ZipPassword = "${hexPart}_${tsPart}"
        $script:__GeneratedZipPassword = $script:__ZipPassword
    } catch {
        $script:__ZipPassword = "Def4ult_$(Get-Date -Format 'HHmmss')"
        $script:__GeneratedZipPassword = $script:__ZipPassword
    }
} else {
    $script:__ZipPassword = $ZipPassword
}

# ---- 工具函数 ----

function __WriteProgress {
    <# 用于日常巡检日志记录 #>
    param(
        [string]$Msg
    )
    if ($script:__ProgressLog) {
        $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        try {
            Add-Content -Path $script:__ProgressLog -Value "[$ts] $Msg" -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch {}
    }
}

function __WriteHost {
    <# 控制台进度输出 #>
    param(
        [string]$Msg,
        [string]$Color = "White",
        [int]$Level = 1
    )
    $indent = ""
    if ($Level -eq 2) { $indent = "  - " }
    Write-Host "$indent$Msg" -ForegroundColor $Color
}

# 全局计时器
$script:__StepTimer = $null
function __StepStart {
    param([string]$Label = "")
    $script:__StepTimer = [System.Diagnostics.Stopwatch]::StartNew()
}

function __StepEnd {
    param([string]$Label)
    if ($script:__StepTimer) {
        $script:__StepTimer.Stop()
        $elapsed = $script:__StepTimer.Elapsed
        if ($elapsed.TotalSeconds -ge 1) {
            $msg = if ($Label) { "[$($elapsed.TotalSeconds.ToString('0.0'))s] $Label" } else { "[$($elapsed.TotalSeconds.ToString('0.0'))s]" }
            __WriteHost $msg -Color "DarkGray" -Level 2
        }
    }
}

function __RandomSleep {
    <# 节流延迟；默认不延迟，-Stealth 模式下添加随机延迟降低 EDR 告警，-Fast 模式无条件跳过 #>
    param(
        [int]$MinMs = 200,
        [int]$MaxMs = 800
    )
    # -Fast 优先级最高：无条件跳过所有延迟
    if ($script:__FastMode) { return }
    # 默认模式（无 -Stealth）：不添加延迟，直接返回
    if (-not $script:__StealthMode) { return }
    # -Stealth 模式：添加随机延迟降低行为特征
    if ($script:__DiagInfo["DetectedAV"] -and $script:__DiagInfo["DetectedAV"].Count -eq 0) {
        # 无杀软环境自动缩短延迟
        $delay = $script:__Rng.Next(10, 50)
        Start-Sleep -Milliseconds $delay
        return
    }
    $delay = $script:__Rng.Next($MinMs, $MaxMs)
    Start-Sleep -Milliseconds $delay
}

function __SafeExec {
    <# 安全执行包装：捕获异常，记录到巡检日志；-Critical 标记的关键步骤失败会阻断后续依赖 #>
    param(
        [scriptblock]$Action,
        [string]$Label = "未命名操作",
        [switch]$Critical
    )
    try {
        & $Action
        return $true
    } catch {
        __WriteProgress "[WARN] $Label 执行异常: $($_.Exception.Message)"
        if ($Critical) {
            $script:__CriticalFailures[$Label] = $_.Exception.Message
            __WriteProgress "[CRITICAL] $Label 关键步骤失败，后续依赖步骤将被跳过"
        }
        return $false
    }
}

function __IsCriticalFailed {
    <# 检查指定关键步骤是否执行失败 #>
    param([string]$Label)
    return ($script:__CriticalFailures -and $script:__CriticalFailures.ContainsKey($Label))
}

function __AppendSummary {
    <# 巡检采集项索引 #>
    param(
        [string]$Name,
        [string]$FilePath,
        [string]$RecordCount = "N/A"
    )
    $script:__SummaryItems += "| $Name | $FilePath | $RecordCount |"
}

function __IsAdmin {
    <# 检查当前是否以管理员身份运行 #>
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function __IsSystem {
    <# 检查当前是否为 SYSTEM 账户 #>
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ($identity.User.Value -eq "S-1-5-18")
    } catch {
        return $false
    }
}

function __InitWorkDir {
    <# 初始化巡检工作目录 #>
    $hostname = $env:COMPUTERNAME
    $ts = Get-Date -Format "yyyyMMdd_HHmmss"
    $baseDir = Join-Path $script:__ScriptDir "$hostname`_$ts"
    New-Item -ItemType Directory -Path $baseDir -Force -ErrorAction SilentlyContinue | Out-Null

    # 隐藏属性
    try {
        $dirItem = Get-Item -Path $baseDir -Force -ErrorAction SilentlyContinue
        if ($dirItem) { $dirItem.Attributes = $dirItem.Attributes -bor [System.IO.FileAttributes]::Hidden }
    } catch {}

    # 创建子目录
    $subDirs = @("SystemInfo","Persistence","LiveResponse","EventLogs","WebServerAudit","History","Diagnostics")
    foreach ($sd in $subDirs) {
        $p = Join-Path $baseDir $sd
        New-Item -ItemType Directory -Path $p -Force -ErrorAction SilentlyContinue | Out-Null
    }

    $script:__WorkRoot = $baseDir
    $script:__ProgressLog = Join-Path $baseDir "_progress.log"
    __WriteProgress "巡检工作目录已初始化: $baseDir"
}

function __OutFile {
    <# 安全输出到文件 #>
    param(
        [string]$Content,
        [string]$RelativePath,
        [string]$Encoding = "UTF8"
    )
    $fullPath = Join-Path $script:__WorkRoot $RelativePath
    $parentDir = Split-Path $fullPath -Parent
    if (-not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force -ErrorAction SilentlyContinue | Out-Null
    }
    try {
        [System.IO.File]::WriteAllText($fullPath, $Content, [System.Text.Encoding]::UTF8)
    } catch {
        try {
            Out-File -FilePath $fullPath -InputObject $Content -Encoding $Encoding -Force -ErrorAction SilentlyContinue
        } catch {
            __WriteProgress "[WARN] 无法写入文件: $fullPath"
        }
    }
}

function __RunCmd {
    <# 执行外部命令并捕获输出 #>
    param(
        [string]$Exe,
        [string]$CmdArgs = "",
        [int]$TimeoutMs = 60000
    )
    try {
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo.FileName = $Exe
        $proc.StartInfo.Arguments = $CmdArgs
        $proc.StartInfo.UseShellExecute = $false
        $proc.StartInfo.RedirectStandardOutput = $true
        $proc.StartInfo.RedirectStandardError = $true
        $proc.StartInfo.CreateNoWindow = $true
        $null = $proc.Start()
        $ok = $proc.WaitForExit($TimeoutMs)
        # 先读取 stdout/stderr 避免缓冲区满导致进程挂死
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $proc.StandardError.ReadToEnd()
        if ($ok) {
            if ($stderr -and $stderr.Trim().Length -gt 0) {
                return $stdout + "`n[STDERR]`n" + $stderr
            }
            return $stdout
        } else {
            try { $proc.Kill() } catch {}
            $partial = if ($stdout) { $stdout } else { "" }
            if ($stderr -and $stderr.Trim().Length -gt 0) {
                $partial += "`n[STDERR]`n" + $stderr
            }
            return "[TIMEOUT] 命令执行超时`n[PARTIAL OUTPUT]`n$partial"
        }
    } catch {
        return "[ERROR] $($_.Exception.Message)"
    }
}
function __ComputeSHA256 {
    <#
        计算文件 SHA256 哈希，兼容 PS2.0
    #>
    param(
        [string]$FilePath
    )
    try {
        if (-not (Test-Path $FilePath)) { return "FILE_NOT_FOUND" }
        $stream = $null
        $sha256 = $null
        try {
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            $stream = [System.IO.File]::OpenRead($FilePath)
            $hashBytes = $sha256.ComputeHash($stream)
            return [BitConverter]::ToString($hashBytes).Replace("-", "")
        } finally {
            if ($stream) { $stream.Close() }
            if ($sha256) { $sha256.Clear() }
        }
    } catch {
        return "HASH_ERROR"
    }
}

function __IsSystemOrServiceSid {
    <# 检查进程 SID 是否为系统/服务账户（S-1-5-18/19/20），跳过 GetOwner #>
    param(
        [string]$SidString
    )
    if ([string]::IsNullOrEmpty($SidString)) { return $false }
    if ($SidString -eq "S-1-5-18" -or $SidString -eq "S-1-5-19" -or $SidString -eq "S-1-5-20") {
        return $true
    }
    return $false
}

function __GetProcessOwnerSafe {
    <# 安全获取进程所有者，对系统/服务账户跳过 GetOwner()，其余加超时保护 #>
    param(
        $Process
    )
    # 系统账户 SID 快速跳过
    try {
        $procSid = $null
        # 尝试通过 Handle 获取 SID
        if ($script:__PSMajor -ge 3) {
            try {
                $ownerSid = $Process.GetOwnerSid()
                if ($ownerSid -and $ownerSid.Sid) {
                    $sidStr = $ownerSid.Sid
                    if (__IsSystemOrServiceSid $sidStr) {
                        switch ($sidStr) {
                            "S-1-5-18" { return "NT AUTHORITY\SYSTEM" }
                            "S-1-5-19" { return "NT AUTHORITY\LOCAL SERVICE" }
                            "S-1-5-20" { return "NT AUTHORITY\NETWORK SERVICE" }
                        }
                    }
                }
            } catch {}
        }

        # 对非系统账户调用 GetOwner（加 Runspace 超时保护，仅 PS3.0+）
        if ($script:__PSMajor -ge 3) {
            $runspace = $null
            $pipeline = $null
            try {
                $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
                $runspace.Open()
                $pipeline = $runspace.CreatePipeline()
                $pipeline.Commands.AddScript("`$p = Get-WmiObject Win32_Process -Filter 'ProcessId=$($Process.ProcessId)'; `$p.GetOwner() | Select-Object Domain,User | ConvertTo-Json")
                $pipeline.Commands[0].MergeMyResults([System.Management.Automation.Runspaces.PipelineResultTypes]::Error, [System.Management.Automation.Runspaces.PipelineResultTypes]::Output)

                # 异步执行 + 超时
                $asyncResult = $pipeline.BeginInvoke()
                $waited = $asyncResult.AsyncWaitHandle.WaitOne(5000, $false)

                if ($waited) {
                    $results = $pipeline.EndInvoke($asyncResult)
                    if ($results -and $results.Count -gt 0) {
                        $jsonStr = $results[0].ToString()
                        if ($jsonStr -match '"Domain"\s*:\s*"([^"]+)"' -and $jsonStr -match '"User"\s*:\s*"([^"]+)"') {
                            $domain = $Matches[1]
                            $user = $Matches[2]
                            return "${domain}\${user}"
                        }
                    }
                } else {
                    try { $pipeline.Stop() } catch {}
                    return "TIMEOUT"
                }
            } catch {
                # 降级：直接调用
                try {
                    $own = $Process.GetOwner()
                    if ($own -and $own.User) { return "$($own.Domain)\$($own.User)" }
                } catch {}
            } finally {
                # 确保 Runspace 资源释放，防止句柄泄漏
                try { if ($pipeline) { $pipeline.Dispose() } } catch {}
                try { if ($runspace) { $runspace.Dispose() } } catch {}
            }
        } else {
            # PS2.0: 直接调用，无超时保护
            $own = $Process.GetOwner()
            if ($own -and $own.User) { return "$($own.Domain)\$($own.User)" }
        }
    } catch {
        return "ERROR"
    }
    return "N/A"
}

# ============================================================
# 模块零：诊断前置模块（最先执行）
# ============================================================

function Invoke-PreCheckDiagnostics {
    <#
    .SYNOPSIS
        环境诊断：检测杀软进程、Hook DLL、AMSI、Sysmon 等终端策略
    .DESCRIPTION
        用于补丁部署前环境确认，判断当前终端安全策略对巡检采集的影响
    #>

    __WriteProgress "=== 诊断前置模块开始 ==="
    __RandomSleep

    $diagFile = "Diagnostics\EnvironmentDiag.txt"
    $sb = New-Object System.Text.StringBuilder

    # 1) 检测杀软/EDR 进程（通过进程名精确匹配，避免误报）
    $null = $sb.AppendLine("=== 终端防护进程 ===")
    $avPatterns = @(
        @{Name="Defender"; Proc="MsMpEng"},
        @{Name="360Safe"; Proc="ZhuDongFangYu|360sd|360tray"},
        @{Name="Huorong"; Proc="hipsdaemon|hipstray|wsctrl"},
        @{Name="TencentPCMgr"; Proc="QQPCRTP"},
        @{Name="Kingsoft"; Proc="ksafesvc|kwatch"},
        @{Name="Sangfor_EDR"; Proc="SangforEDR|SangforClient"},
        @{Name="Trellix"; Proc="mfeesp|mfemms"},
        @{Name="CrowdStrike"; Proc="CSFalconService|CSFalconContainer"},
        @{Name="CarbonBlack"; Proc="cbdefense|RepMgr"},
        @{Name="SentinelOne"; Proc="SentinelAgent|SentinelServiceHost"},
        @{Name="Symantec"; Proc="ccSvcHst|SmcService"},
        @{Name="McAfee"; Proc="mfeann|mfefire"},
        @{Name="Kaspersky"; Proc="avp|kavfs"},
        @{Name="ESET"; Proc="ekrn|egui"},
        @{Name="Sophos"; Proc="SophosMTR|SAVService"},
        @{Name="DefenderATP"; Proc="MsSense|SenseCncP"},
        @{Name="ElasticEDR"; Proc="elastic-endp"},
        @{Name="CortexXDR"; Proc="traps|cyvera"},
        @{Name="Tanium"; Proc="TaniumClient"},
        @{Name="Cybereason"; Proc="CybereasonAV"}
    )
    $detectedAV = @()
    # 通过 WMI 获取进程名列表（精确匹配，避免 tasklist 全文匹配误报）
    $runningProcs = @()
    __SafeExec -Label "获取进程列表(杀软检测)" -Action {
        $procs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
        if ($procs) {
            $runningProcs = $procs | ForEach-Object { $_.Name }
        }
        # 降级：使用 tasklist 解析进程名（CSV第一列）
        if (-not $runningProcs -or $runningProcs.Count -eq 0) {
            $tasklistOut = __RunCmd "tasklist.exe" "/fo csv /nh"
            $tlLines = $tasklistOut -split "`n"
            foreach ($tl in $tlLines) {
                if ($tl -match '^"([^"]+)"') {
                    $runningProcs += $Matches[1]
                }
            }
        }
    }
    foreach ($av in $avPatterns) {
        $pats = $av.Proc -split '\|'
        foreach ($p in $pats) {
            $procExe = "$p.exe"
            if ($runningProcs -contains $procExe) {
                $detectedAV += $av.Name
                break
            }
        }
    }
    $detectedAV = $detectedAV | Select-Object -Unique
    if ($detectedAV.Count -gt 0) {
        $null = $sb.AppendLine("检测到终端防护: $($detectedAV -join ', ')")
        $script:__DiagInfo["DetectedAV"] = $detectedAV
    } else {
        $null = $sb.AppendLine("未检测到已知终端防护进程")
    }

    # 2) AMSI 检测（含 AmsiScanBuffer 绕过检测）
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== AMSI 状态 ===")
    $amsiDetected = $false
    $amsiTampered = $false

    # 2a) 检查 amsi.dll 是否已加载到当前进程
    $amsiDllLoaded = $false
    if ($script:__PSMajor -ge 3) {
        try {
            $amsiMod = Get-Process -Id $pid -Module -ErrorAction SilentlyContinue |
                Where-Object { $_.ModuleName -eq "amsi.dll" }
            if ($amsiMod) { $amsiDllLoaded = $true }
        } catch {}
    }

    # 2b) 检查 AmsiUtils 托管可访问性
    try {
        $script:__amsiAvailable = $false
        $amsiType = [System.Management.Automation.AmsiUtils]
        $amsiDetected = $true
        # 尝试实际扫描测试字符串，验证 AmsiScanBuffer 未被 patch
        try {
            $testResult = $amsiType::ScanContent("Invoke-Mimikatz -DumpCreds", "test")
            if ($testResult -eq "NotDetected") {
                # ScanContent 返回 NotDetected 对测试串是正常的，但至少说明 AMSI 工作
                $null = $sb.AppendLine("AMSI 已加载 (ScanContent 正常)")
                $script:__amsiAvailable = $true
            } else {
                $null = $sb.AppendLine("AMSI 已加载 (ScanContent 返回: $testResult)")
                $script:__amsiAvailable = $true
            }
        } catch {
            $null = $sb.AppendLine("AMSI 已加载但 ScanContent 不可用 (可能被 Hook)")
            $amsiTampered = $true
        }
    } catch {
        if ($amsiDllLoaded) {
            $null = $sb.AppendLine("AMSI: amsi.dll 已加载但托管层不可用 (疑似被卸载/禁用)")
            $amsiTampered = $true
        } else {
            $null = $sb.AppendLine("AMSI 未检测到 (amsi.dll 未加载)")
        }
    }

    # 2c) 检查 AMSI 注册表策略篡改
    try {
        $amsiRegPath = "HKLM:\SOFTWARE\Microsoft\AMSI"
        if (Test-Path $amsiRegPath) {
            $amsiReg = Get-ItemProperty -Path $amsiRegPath -ErrorAction SilentlyContinue
            if ($amsiReg) {
                $amsiProviderPath = "$amsiRegPath\Providers"
                if (Test-Path $amsiProviderPath) {
                    $providers = Get-ChildItem -Path $amsiProviderPath -ErrorAction SilentlyContinue
                    if (-not $providers -or $providers.Count -eq 0) {
                        $null = $sb.AppendLine("  [警告] AMSI 提供程序已清空 (疑似注册表篡改)")
                        $amsiTampered = $true
                    }
                }
                # 检查 Enable 值是否被设为 0
                if ($amsiReg.Enable -eq 0) {
                    $null = $sb.AppendLine("  [警告] AMSI Enable 注册表项为 0")
                    $amsiTampered = $true
                }
            }
        }
    } catch {}

    if (-not $amsiDetected) {
        $null = $sb.AppendLine("AMSI 未检测到或不可访问")
    }

    $script:__DiagInfo["AMSI"] = $amsiDetected
    $script:__DiagInfo["AMSI_Tampered"] = $amsiTampered

    # 3) Sysmon 驱动检测
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== Sysmon 驱动 ===")
    $sysmonPresent = $false
    __SafeExec -Label "检测Sysmon驱动" -Action {
        $drvList = __RunCmd "driverquery.exe" "/fo csv"
        if ($drvList -match "Sysmon" -or $drvList -match "sysmon") {
            $sysmonPresent = $true
            $null = $sb.AppendLine("Sysmon 驱动已加载")
        } else {
            $null = $sb.AppendLine("未检测到 Sysmon 驱动")
        }
    }
    $script:__DiagInfo["Sysmon"] = $sysmonPresent

    # 4) Hook DLL 检测（检查 PowerShell 进程中加载的非系统 DLL）
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 已加载非系统DLL(采样) ===")
    __SafeExec -Label "检查Hook DLL" -Action {
        $myPid = $PID
        $dllOut = __RunCmd "tasklist.exe" "/m /fi ""pid eq $myPid"" /fo csv"
        $null = $sb.AppendLine($dllOut)
    }

    # 5) 权限检查
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 运行权限 ===")
    $isAdmin = __IsAdmin
    $isSystem = __IsSystem
    $null = $sb.AppendLine("管理员权限: $isAdmin")
    $null = $sb.AppendLine("SYSTEM账户: $isSystem")
    $script:__DiagInfo["IsAdmin"] = $isAdmin
    $script:__DiagInfo["IsSystem"] = $isSystem

    # 6) 功能裁剪决策
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 功能裁剪决策 ===")
    if ($detectedAV -contains "CrowdStrike" -or $detectedAV -contains "CarbonBlack" -or $detectedAV -contains "SentinelOne") {
        $null = $sb.AppendLine("检测到高级EDR，跳过高风险采集项（WMI事件订阅、注册表深度枚举）")
        $script:__SkipModules += "DeepWMISubscription"
        $script:__SkipModules += "DeepRegistryWalk"
    }
    if (-not $isAdmin -and -not $isSystem) {
        $null = $sb.AppendLine("非管理员权限，安全日志采集将受限")
        $script:__SkipModules += "SecurityLog"
    }

    __OutFile -Content $sb.ToString() -RelativePath $diagFile
    __AppendSummary -Name "环境诊断" -FilePath $diagFile -RecordCount "N/A"

    # 输出诊断摘要到控制台
    if ($detectedAV.Count -gt 0) {
        __WriteHost "检测到终端防护: $($detectedAV -join ', ')" -Color "Yellow" -Level 2
    }
    if ($sysmonPresent) { __WriteHost "Sysmon 已加载" -Color "Green" -Level 2 }

    # 6) 内存取证工具检测
    __WriteHost "检测内存取证工具..." -Color "DarkCyan" -Level 2
    $memToolCount = __DetectMemoryTools
    if ($memToolCount -gt 0) {
        __WriteHost "  检测到 $memToolCount 个内存转储工具" -Color "Green" -Level 2
    } else {
        __WriteHost "  未检测到内存转储工具（可选）" -Color "DarkGray" -Level 2
    }

    __WriteProgress "=== 诊断前置模块完成 ==="
    __RandomSleep
}

# ============================================================
# 模块一：基础信息收集
# ============================================================

function Invoke-SystemInfoCollection {
    <#
    .SYNOPSIS
        系统概览信息采集，用于日常巡检
    #>

    __WriteProgress "=== 模块一：基础信息收集开始 ==="
    __RandomSleep

    # 1) 系统概览
    $sysFile = "SystemInfo\SystemOverview.txt"
    $sb = New-Object System.Text.StringBuilder

    $null = $sb.AppendLine("=== 系统概览 ===")
    $null = $sb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $sb.AppendLine("主机名: $env:COMPUTERNAME")

    __SafeExec -Label "获取操作系统信息" -Action {
        $os = Get-WmiObject Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) {
            $null = $sb.AppendLine("操作系统: $($os.Caption)")
            $null = $sb.AppendLine("版本号: $($os.Version)")
            $null = $sb.AppendLine("Build: $($os.BuildNumber)")
            $null = $sb.AppendLine("架构: $($os.OSArchitecture)")
            $null = $sb.AppendLine("安装日期: $($os.InstallDate)")
            $null = $sb.AppendLine("上次启动: $($os.LastBootUpTime)")
            $null = $sb.AppendLine("系统目录: $($os.SystemDirectory)")
        }
    }

    __SafeExec -Label "获取系统制造商" -Action {
        $cs = Get-WmiObject Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs) {
            $null = $sb.AppendLine("制造商: $($cs.Manufacturer)")
            $null = $sb.AppendLine("型号: $($cs.Model)")
            $null = $sb.AppendLine("物理内存(MB): $([math]::Round($cs.TotalPhysicalMemory / 1MB, 0))")
        }
    }

    # 2) 时区与时间
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 时区与时间 ===")
    $null = $sb.AppendLine("当前时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    __SafeExec -Label "获取时区" -Action {
        $tz = __RunCmd "tzutil.exe" "/g"
        $null = $sb.AppendLine("时区: $tz")
    }

    # 3) 环境变量（敏感值脱敏）
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 环境变量 ===")
    $sensitiveKeyPatterns = @("\bTOKEN\b", "\bSECRET\b", "\bPASSWORD\b", "\bPASS\b", "\bCREDENTIAL\b", "\bAUTH\b", "\bPRIVATE.?KEY\b", "\bAPI.?KEY\b")
    __SafeExec -Label "获取环境变量" -Action {
        $envVars = [Environment]::GetEnvironmentVariables()
        foreach ($key in ($envVars.Keys | Sort-Object)) {
            $val = $envVars[$key]
            if ([string]::IsNullOrEmpty($val)) {
                $null = $sb.AppendLine("$key=")
                continue
            }
            $isSensitive = $false
            foreach ($pat in $sensitiveKeyPatterns) {
                if ($key -match $pat) { $isSensitive = $true; break }
            }
            if ($isSensitive) {
                $null = $sb.AppendLine("$key=***[MASKED]")
            } else {
                $null = $sb.AppendLine("$key=$val")
            }
        }
    }

    # 4) 硬件与资源
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== CPU信息 ===")
    __SafeExec -Label "获取CPU信息" -Action {
        $cpus = Get-WmiObject Win32_Processor -ErrorAction SilentlyContinue
        foreach ($cpu in $cpus) {
            $null = $sb.AppendLine("名称: $($cpu.Name)")
            $null = $sb.AppendLine("核心数: $($cpu.NumberOfCores)")
            $null = $sb.AppendLine("逻辑处理器: $($cpu.NumberOfLogicalProcessors)")
            $null = $sb.AppendLine("最大频率(MHz): $($cpu.MaxClockSpeed)")
            $null = $sb.AppendLine("---")
        }
    }

    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 内存信息 ===")
    __SafeExec -Label "获取内存信息" -Action {
        $mems = Get-WmiObject Win32_PhysicalMemory -ErrorAction SilentlyContinue
        foreach ($m in $mems) {
            $capMB = [math]::Round($m.Capacity / 1MB, 0)
            $null = $sb.AppendLine("标签: $($m.DeviceLocator) | 容量(MB): $capMB | 速度: $($m.Speed) | 制造商: $($m.Manufacturer)")
        }
    }

    $diskFile = "SystemInfo\DiskPartitions.txt"
    $dsb = New-Object System.Text.StringBuilder
    $null = $dsb.AppendLine("=== 磁盘分区 ===")
    __SafeExec -Label "获取磁盘分区" -Action {
        $disks = Get-WmiObject Win32_LogicalDisk -ErrorAction SilentlyContinue
        $diskCount = 0
        foreach ($d in $disks) {
            $freeGB = [math]::Round($d.FreeSpace / 1GB, 2)
            $totalGB = [math]::Round($d.Size / 1GB, 2)
            $null = $dsb.AppendLine("盘符: $($d.DeviceID) | 文件系统: $($d.FileSystem) | 总容量(GB): $totalGB | 剩余(GB): $freeGB | 卷标: $($d.VolumeName)")
            $diskCount++
        }
        __AppendSummary -Name "磁盘分区" -FilePath $diskFile -RecordCount $diskCount
    }

    __OutFile -Content $sb.ToString() -RelativePath $sysFile
    __AppendSummary -Name "系统概览" -FilePath $sysFile -RecordCount "N/A"
    __OutFile -Content $dsb.ToString() -RelativePath $diskFile

    __RandomSleep

    # 9) Windows Defender 状态
    $defFile = "SystemInfo\DefenderStatus.txt"
    $dSb = New-Object System.Text.StringBuilder
    $null = $dSb.AppendLine("=== Windows Defender 安全状态 ===")
    $null = $dSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $dSb.AppendLine("")

    __SafeExec -Label "获取Defender状态" -Action {
        try {
            $mpPref = Get-MpPreference -ErrorAction Stop

            $null = $dSb.AppendLine("--- 实时防护 ---")
            $null = $dSb.AppendLine("DisableRealtimeMonitoring: $($mpPref.DisableRealtimeMonitoring)")
            $null = $dSb.AppendLine("DisableBehaviorMonitoring: $($mpPref.DisableBehaviorMonitoring)")
            $null = $dSb.AppendLine("DisableOnAccessProtection: $($mpPref.DisableOnAccessProtection)")
            $null = $dSb.AppendLine("DisableScriptScanning: $($mpPref.DisableScriptScanning)")
            $null = $dSb.AppendLine("DisableIntrusionPreventionSystem: $($mpPref.DisableIntrusionPreventionSystem)")
            $null = $dSb.AppendLine("")

            $null = $dSb.AppendLine("--- 云端保护 ---")
            $null = $dSb.AppendLine("MAPSReporting: $($mpPref.MAPSReporting)")
            $null = $dSb.AppendLine("CloudBlockLevel: $($mpPref.CloudBlockLevel)")
            $null = $dSb.AppendLine("CloudExtendedTimeout: $($mpPref.CloudExtendedTimeout)")
            $null = $dSb.AppendLine("SubmitSamplesConsent: $($mpPref.SubmitSamplesConsent)")
            $null = $dSb.AppendLine("")

            $null = $dSb.AppendLine("--- 排除项（攻击者常用手法：加白名单目录/进程） ---")
            $null = $dSb.AppendLine("排除路径:")
            if ($mpPref.ExclusionPath) {
                foreach ($ep in $mpPref.ExclusionPath) { $null = $dSb.AppendLine("  $ep") }
            } else { $null = $dSb.AppendLine("  (无)") }
            $null = $dSb.AppendLine("")
            $null = $dSb.AppendLine("排除进程:")
            if ($mpPref.ExclusionProcess) {
                foreach ($epr in $mpPref.ExclusionProcess) { $null = $dSb.AppendLine("  $epr") }
            } else { $null = $dSb.AppendLine("  (无)") }
            $null = $dSb.AppendLine("")
            $null = $dSb.AppendLine("排除扩展名:")
            if ($mpPref.ExclusionExtension) {
                foreach ($ee in $mpPref.ExclusionExtension) { $null = $dSb.AppendLine("  $ee") }
            } else { $null = $dSb.AppendLine("  (无)") }
            $null = $dSb.AppendLine("")
            $null = $dSb.AppendLine("排除IP地址:")
            if ($mpPref.ExclusionIpAddress) {
                foreach ($eip in $mpPref.ExclusionIpAddress) { $null = $dSb.AppendLine("  $eip") }
            } else { $null = $dSb.AppendLine("  (无)") }

            # 风险标注
            $null = $dSb.AppendLine("")
            $null = $dSb.AppendLine("--- 风险标注 ---")
            $defenderRisks = @()
            if ($mpPref.DisableRealtimeMonitoring -eq $true) { $defenderRisks += "实时防护已关闭" }
            if ($mpPref.DisableBehaviorMonitoring -eq $true) { $defenderRisks += "行为监控已关闭" }
            if ($mpPref.ExclusionPath -and $mpPref.ExclusionPath.Count -gt 0) { $defenderRisks += "存在排除路径（可能被攻击者利用）" }
            if ($mpPref.ExclusionProcess -and $mpPref.ExclusionProcess.Count -gt 0) { $defenderRisks += "存在排除进程（可能被攻击者利用）" }
            if ($defenderRisks.Count -gt 0) {
                foreach ($risk in $defenderRisks) { $null = $dSb.AppendLine("[!] $risk") }
            } else {
                $null = $dSb.AppendLine("Defender 配置正常，未发现明显异常")
            }
        } catch {
            $null = $dSb.AppendLine("Defender 状态获取失败或 Defender 未启用: $($_.Exception.Message)")
        }
    }

    __OutFile -Content $dSb.ToString() -RelativePath $defFile
    __AppendSummary -Name "Defender状态" -FilePath $defFile -RecordCount "N/A"

    __WriteProgress "=== 模块一：基础信息收集完成 ==="
    __RandomSleep
}

# ============================================================
# 模块二：用户与权限
# ============================================================

function Invoke-UserPrivilegeCollection {
    <#
    .SYNOPSIS
        用户与权限信息采集，用于日常巡检
    #>

    __WriteProgress "=== 模块二：用户与权限收集开始 ==="
    __RandomSleep

    # 1) 本地用户
    $userFile = "SystemInfo\LocalUsers.txt"
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine("=== 本地用户与组 ===")
    $null = $sb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $sb.AppendLine("")

    $userCount = 0
    __SafeExec -Label "获取本地用户" -Action {
        if ($script:__PSMajor -ge 5) {
            try {
                $users = Get-LocalUser -ErrorAction SilentlyContinue
                foreach ($u in $users) {
                    $null = $sb.AppendLine("用户名: $($u.Name) | 启用: $($u.Enabled) | 描述: $($u.Description) | 上次登录: $($u.LastLogon)")
                    $userCount++
                }
            } catch {
                # 降级到 net user
                $netOut = __RunCmd "net.exe" "user"
                $null = $sb.AppendLine("[net user 输出]")
                $null = $sb.AppendLine($netOut)
                $userCount = -1
            }
        } else {
            # ADSI 方式
            try {
                $adsi = [ADSI]"WinNT://$env:COMPUTERNAME"
                $adsi.Children | Where-Object { $_.SchemaClassName -eq 'User' } | ForEach-Object {
                    $null = $sb.AppendLine("用户名: $($_.Name) | 描述: $($_.Description)")
                    $userCount++
                }
            } catch {
                $netOut = __RunCmd "net.exe" "user"
                $null = $sb.AppendLine("[net user 输出]")
                $null = $sb.AppendLine($netOut)
                $userCount = -1
            }
        }
    }

    # 2) Administrators 组
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== Administrators 组 ===")
    __SafeExec -Label "获取Administrators组" -Action {
        $adminOut = __RunCmd "net.exe" "localgroup Administrators"
        $null = $sb.AppendLine($adminOut)
    }

    # 3) Remote Desktop Users 组
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== Remote Desktop Users 组 ===")
    __SafeExec -Label "获取RDP用户组" -Action {
        $rdpOut = __RunCmd "net.exe" "localgroup `"Remote Desktop Users`""
        $null = $sb.AppendLine($rdpOut)
    }

    # 4) 当前登录会话
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== 当前登录会话 ===")
    __SafeExec -Label "获取登录会话" -Action {
        $quserOut = __RunCmd "quser.exe" ""
        $null = $sb.AppendLine($quserOut)
    }

    # 5) AlwaysInstallElevated
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== AlwaysInstallElevated ===")
    __SafeExec -Label "检查AlwaysInstallElevated" -Action {
        $aieHKLM = $null
        $aieHKCU = $null
        try {
            $aieHKLM = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
        } catch {}
        try {
            $aieHKCU = Get-ItemProperty -Path "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
        } catch {}
        $null = $sb.AppendLine("HKLM AlwaysInstallElevated: $(if($aieHKLM){'已启用'}else{'未启用或不存在'})")
        $null = $sb.AppendLine("HKCU AlwaysInstallElevated: $(if($aieHKCU){'已启用'}else{'未启用或不存在'})")
    }

    # 6) UAC 设置
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("=== UAC 设置 ===")
    __SafeExec -Label "检查UAC" -Action {
        $uacVal = $null
        try {
            $uacVal = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction SilentlyContinue).EnableLUA
        } catch {}
        $null = $sb.AppendLine("EnableLUA (UAC): $(if($uacVal -eq 1){'已启用'}elseif($uacVal -eq 0){'已禁用'}else{'未知'})")
        try {
            $consentVal = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin
            $null = $sb.AppendLine("ConsentPromptBehaviorAdmin: $consentVal")
        } catch {}
    }

    __OutFile -Content $sb.ToString() -RelativePath $userFile
    __AppendSummary -Name "用户与权限" -FilePath $userFile -RecordCount $userCount

    __WriteProgress "=== 模块二：用户与权限收集完成 ==="
    __RandomSleep
}

# ============================================================
# WMI 双通道校验函数
# ============================================================

function __CrossValidateProcesses {
    <#
    .SYNOPSIS
        进程信息双通道交叉验证：WMI vs tasklist vs Get-Process
    .DESCRIPTION
        比较三个来源的进程列表，标记差异，检测可能的 WMI Hook 或进程隐藏
        差异记录到 Diagnostics\WMI_CrossValidation.txt
    #>

    $cvFile = "Diagnostics\WMI_CrossValidation.txt"
    $cvSb = New-Object System.Text.StringBuilder
    $null = $cvSb.AppendLine("=== WMI 双通道交叉验证 ===")
    $null = $cvSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $cvSb.AppendLine("")

    # 通道1: WMI
    $wmiPids = @{}
    $wmiNames = @{}
    __SafeExec -Label "通道1: WMI进程" -Action {
        $wmiProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
        if ($wmiProcs) {
            foreach ($p in $wmiProcs) {
                $wmiPids[$p.ProcessId] = $p.Name
                $wmiNames[$p.Name] = $true
            }
        }
    }

    # 通道2: tasklist
    $tlPids = @{}
    $tlNames = @{}
    __SafeExec -Label "通道2: tasklist" -Action {
        $tlOut = __RunCmd "tasklist.exe" "/fo csv /nh" 15000
        if ($tlOut -and $tlOut -notmatch "^\[ERROR\]") {
            $tlLines = $tlOut -split "`n"
            foreach ($tl in $tlLines) {
                if ($tl -match '^"([^"]+)"[^"]*"(\d+)"') {
                    $procName = $Matches[1]
                    $procPid = [int]$Matches[2]
                    $tlPids[$procPid] = $procName
                    $tlNames[$procName] = $true
                }
            }
        }
    }

    # 通道3: Get-Process (PS 3.0+)
    $gpPids = @{}
    $gpNames = @{}
    if ($script:__PSMajor -ge 3) {
        __SafeExec -Label "通道3: Get-Process" -Action {
            $gpProcs = Get-Process -ErrorAction SilentlyContinue
            if ($gpProcs) {
                foreach ($p in $gpProcs) {
                    $gpPids[$p.Id] = $p.ProcessName
                    $gpNames[$p.ProcessName] = $true
                }
            }
        }
    }

    # 交叉比较
    $null = $cvSb.AppendLine("--- PID 级差异 ---")
    $pidDiffs = @()

    # WMI 有但 tasklist 没有（可能被 Hook）
    foreach ($pid in $wmiPids.Keys) {
        if (-not $tlPids.ContainsKey($pid)) {
            $pidDiffs += "[!] PID $pid ($($wmiPids[$pid])) 在 WMI 中存在但 tasklist 中缺失（可能 WMI Hook 或进程已退出）"
        }
    }

    # tasklist 有但 WMI 没有（可能隐藏进程）
    foreach ($pid in $tlPids.Keys) {
        if (-not $wmiPids.ContainsKey($pid)) {
            $pidDiffs += "[!] PID $pid ($($tlPids[$pid])) 在 tasklist 中存在但 WMI 中缺失（可能进程隐藏）"
        }
    }

    # Get-Process 差异（PS 3.0+）
    if ($gpPids.Count -gt 0) {
        foreach ($pid in $gpPids.Keys) {
            if (-not $wmiPids.ContainsKey($pid) -and -not $tlPids.ContainsKey($pid)) {
                $pidDiffs += "[!] PID $pid ($($gpPids[$pid])) 仅在 Get-Process 中存在（可能进程隐藏）"
            }
        }
        foreach ($pid in $wmiPids.Keys) {
            if (-not $gpPids.ContainsKey($pid) -and $tlPids.ContainsKey($pid)) {
                $pidDiffs += "[!] PID $pid ($($wmiPids[$pid])) 在 WMI/tasklist 中存在但 Get-Process 中缺失"
            }
        }
    }

    if ($pidDiffs.Count -gt 0) {
        foreach ($diff in $pidDiffs) { $null = $cvSb.AppendLine($diff) }
    } else {
        $null = $cvSb.AppendLine("[OK] 三个通道的 PID 列表一致")
    }

    # 进程数量统计
    $null = $cvSb.AppendLine("")
    $null = $cvSb.AppendLine("--- 进程数量统计 ---")
    $null = $cvSb.AppendLine("WMI: $($wmiPids.Count) 个进程")
    $null = $cvSb.AppendLine("tasklist: $($tlPids.Count) 个进程")
    if ($gpPids.Count -gt 0) {
        $null = $cvSb.AppendLine("Get-Process: $($gpPids.Count) 个进程")
    } else {
        $null = $cvSb.AppendLine("Get-Process: 不可用（PS 版本 < 3.0）")
    }

    # 差异摘要
    $null = $cvSb.AppendLine("")
    $null = $cvSb.AppendLine("--- 差异摘要 ---")
    if ($pidDiffs.Count -gt 0) {
        $null = $cvSb.AppendLine("[警告] 发现 $($pidDiffs.Count) 个差异项，可能存在 WMI Hook 或进程隐藏")
        $null = $cvSb.AppendLine("[建议] 使用 Sysmon 或第三方工具进一步验证")
    } else {
        $null = $cvSb.AppendLine("[正常] 所有通道数据一致，未发现明显异常")
    }

    __OutFile -Content $cvSb.ToString() -RelativePath $cvFile
    __AppendSummary -Name "WMI交叉验证" -FilePath $cvFile -RecordCount "$($pidDiffs.Count) 个差异"

    if ($pidDiffs.Count -gt 0) {
        __WriteHost "  [警告] WMI 交叉验证发现 $($pidDiffs.Count) 个差异" -Color "Yellow" -Level 2
    }
}

# ============================================================
# 模块三：进程、服务与网络
# ============================================================

function Invoke-LiveResponseCollection {
    <#
    .SYNOPSIS
        运行时状态采集（进程、服务、网络），用于日常巡检
    #>

    __WriteProgress "=== 模块三：进程服务网络采集开始 ==="
    __RandomSleep

    # 1) 运行进程
    $procFile = "LiveResponse\ProcessList.txt"
    $psb = New-Object System.Text.StringBuilder
    $null = $psb.AppendLine("=== 运行进程 ===")
    $null = $psb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__ProcCount = 0

    __WriteHost "获取进程列表..." -Color "DarkCyan" -Level 2
    __SafeExec -Label "获取进程列表" -Action {
        $procs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
        $null = $psb.AppendLine("PID`t名称`t父PID`t命令行`t可执行路径`t所有者")
        foreach ($p in $procs) {
            $owner = __GetProcessOwnerSafe $p
            $cmdLine = $p.CommandLine
            if ($cmdLine) {
                # 替换所有控制字符和 TSV 破坏字符
                $cmdLine = $cmdLine.Replace("`t", " ").Replace("`r", "").Replace("`n", " ").Replace("|", "¦").Replace("`"", "'")
            }
            $exePath = $p.ExecutablePath
            if ($exePath) { $exePath = $exePath.Replace("`t", " ").Replace("|", "¦") }
            $null = $psb.AppendLine("$($p.ProcessId)`t$($p.Name)`t$($p.ParentProcessId)`t$cmdLine`t$exePath`t$owner")
            $script:__ProcCount++
            __RandomSleep 50 150
        }
    }

    __OutFile -Content $psb.ToString() -RelativePath $procFile
    __AppendSummary -Name "运行进程" -FilePath $procFile -RecordCount $script:__ProcCount

    __RandomSleep

    # 1.1) LOLBin 专项检测（高危系统工具滥用）
    $lolbinFile = "LiveResponse\LOLBins_Report.txt"
    $lbSb = New-Object System.Text.StringBuilder
    $null = $lbSb.AppendLine("=== LOLBin 专项检测 ===")
    $null = $lbSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__LOLBinCount = 0

    $lolbinNames = @(
        "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe",
        "installutil.exe", "wmic.exe", "cscript.exe", "wscript.exe", "cmstp.exe",
        "regsvcs.exe", "regasm.exe", "msbuild.exe", "csc.exe", "ieexec.exe",
        "odbcconf.exe", "msiexec.exe", "powershell.exe", "pwsh.exe",
        "cmd.exe", "net.exe", "net1.exe", "schtasks.exe", "sc.exe",
        "nslookup.exe", "ftp.exe", "tftp.exe", "certreq.exe", "findstr.exe",
        "replace.exe", "forfiles.exe", "scriptrunner.exe", "SyncAppvPublishingServer.exe",
        "pcalua.exe", "extrac32.exe", "makecab.exe", "expand.exe", "esentutl.exe",
        "reg.exe", "regini.exe", "wmic.exe", "control.exe", "hh.exe",
        "infDefaultInstall.exe", "msdt.exe", "pubprn.vbs", "print.exe"
    )
    $script:__AllProcsCache = $null

    __SafeExec -Label "LOLBin进程检测" -Action {
        $allProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
        if (-not $allProcs) {
            $null = $lbSb.AppendLine("无法获取进程列表")
            return
        }
        $script:__AllProcsCache = $allProcs

        # PID → 进程对象哈希（查找父进程用）
        $pidHash = @{}
        foreach ($p in $allProcs) { $pidHash[$p.ProcessId] = $p }

        # 预建网络连接 PID 集合（判断是否有外联）
        $netPids = @{}
        $netOut = __RunCmd "netstat.exe" "-ano" 15000
        if ($netOut -and $netOut -notmatch "^\[ERROR\]" -and $netOut -notmatch "^\[TIMEOUT\]") {
            $netLines = $netOut -split "`n"
            foreach ($nl in $netLines) {
                if ($nl -match "\s+(\d+)\s*$") {
                    $pid = [int]$Matches[1]
                    if ($pid -gt 0 -and $pid -lt 65536) { $netPids[$pid] = $true }
                }
            }
        }

        foreach ($proc in $allProcs) {
            $procName = $proc.Name
            if (-not $procName) { continue }
            $procNameLower = $procName.ToLower()
            if ($lolbinNames -contains $procNameLower) {
                $script:__LOLBinCount++
                $null = $lbSb.AppendLine("")
                $null = $lbSb.AppendLine("--- LOLBin #$script:__LOLBinCount ---")
                $null = $lbSb.AppendLine("PID: $($proc.ProcessId)")
                $null = $lbSb.AppendLine("进程: $procName")
                $exePathClean = $proc.ExecutablePath
                if ($exePathClean) { $null = $lbSb.AppendLine("路径: $exePathClean") }

                # 父进程
                $parentPid = $proc.ParentProcessId
                $parentName = ""
                if ($parentPid -and $pidHash.ContainsKey($parentPid)) {
                    $parentName = $pidHash[$parentPid].Name
                }
                $null = $lbSb.AppendLine("父PID: $parentPid | 父进程: $parentName")

                # 命令行（核心证据）
                $cmdLine = $proc.CommandLine
                if ($cmdLine) {
                    $cmdLineClean = $cmdLine.Replace("`t", " ").Replace("`r", "").Replace("`n", " ").Replace("|", "¦")
                    $null = $lbSb.AppendLine("命令行: $cmdLineClean")

                    # 自动标注 Base64 / IEX / 远程下载等高风险行为
                    if ($cmdLineClean -match "-enc\s|FromBase64String\s*\(|ToBase64String\s*\(|-EncodedCommand\s+|-e\s+[A-Za-z0-9+/=]{20,}") {
                        $null = $lbSb.AppendLine("[!] 标记: Base64 编码/解码")
                    }
                    if ($cmdLineClean -match "IEX\s*\(|Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|\.nEt\s+webclient") {
                        $null = $lbSb.AppendLine("[!] 标记: 远程下载/执行")
                    }
                    if ($cmdLineClean -match "http://|https://" -and $cmdLineClean -notmatch "microsoft\.com|windows\.com|msftncsi\.com") {
                        $null = $lbSb.AppendLine("[!] 标记: 含外部URL")
                    }
                }

                # 网络外联
                if ($netPids.ContainsKey($proc.ProcessId)) {
                    $null = $lbSb.AppendLine("[!] 标记: 进程存在网络连接")
                }

                $owner = __GetProcessOwnerSafe $proc
                if ($owner) { $null = $lbSb.AppendLine("所有者: $owner") }
            }
        }
    }

    if ($script:__LOLBinCount -eq 0) {
        $null = $lbSb.AppendLine("未发现已知 LOLBin 进程")
    }

    __OutFile -Content $lbSb.ToString() -RelativePath $lolbinFile
    __AppendSummary -Name "LOLBin检测" -FilePath $lolbinFile -RecordCount $script:__LOLBinCount

    __RandomSleep

    # 1.2) WMI 双通道交叉验证（进程级）
    __WriteHost "执行 WMI 交叉验证..." -Color "DarkCyan" -Level 2
    __CrossValidateProcesses

    __RandomSleep

    # 2) 系统服务
    $svcFile = "LiveResponse\ServiceList.txt"
    $ssb = New-Object System.Text.StringBuilder
    $null = $ssb.AppendLine("=== 系统服务 ===")
    $null = $ssb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__SvcCount = 0

    __SafeExec -Label "获取服务列表" -Action {
        $svcs = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue
        $null = $ssb.AppendLine("名称`t显示名称`t状态`t启动类型`t可执行路径")
        foreach ($s in $svcs) {
            $exePath = $s.PathName
            if ($exePath) { $exePath = $exePath.Replace("`t", " ") }
            $null = $ssb.AppendLine("$($s.Name)`t$($s.DisplayName)`t$($s.State)`t$($s.StartMode)`t$exePath")
            $script:__SvcCount++
            __RandomSleep 50 150
        }
    }

    __OutFile -Content $ssb.ToString() -RelativePath $svcFile
    __AppendSummary -Name "系统服务" -FilePath $svcFile -RecordCount $script:__SvcCount

    __RandomSleep

    # 3) 网络连接
    $netFile = "LiveResponse\NetworkConnections.txt"
    $nsb = New-Object System.Text.StringBuilder
    $null = $nsb.AppendLine("=== 网络连接 ===")
    $null = $nsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__NetConnCount = 0

    __SafeExec -Label "获取网络连接" -Action {
        $netOut = __RunCmd "netstat.exe" "-bano"
        $null = $nsb.AppendLine($netOut)
        # 粗略统计连接数
        $lines = $netOut -split "`n"
        $script:__NetConnCount = ($lines | Where-Object { $_ -match "^\s*TCP|^\s*UDP" }).Count
    }

    __OutFile -Content $nsb.ToString() -RelativePath $netFile
    __AppendSummary -Name "网络连接" -FilePath $netFile -RecordCount $script:__NetConnCount

    __RandomSleep

    # 3.5) 进程↔网络关联表（TXT + JSON 双输出）
    $corrFile = "LiveResponse\ProcessNetworkCorrelation.txt"
    $corrJsonFile = "LiveResponse\ProcessNetworkCorrelation.json"
    $corrSb = New-Object System.Text.StringBuilder
    $null = $corrSb.AppendLine("=== 进程↔网络关联表 ===")
    $null = $corrSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $corrSb.AppendLine("PID`t进程名`t父PID`t父进程名`t本地地址`t远程地址`t协议`t状态")

    $script:__CorrCount = 0
    $corrJsonEntries = @()

    __SafeExec -Label "构建进程网络关联" -Action {
        # 获取进程信息
        $allProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
        if (-not $allProcs) { $allProcs = @() }
        $procHash = @{}
        foreach ($p in $allProcs) { $procHash[$p.ProcessId] = $p }

        # 解析 netstat -ano 获取 TCP/UDP 连接
        $netRaw = __RunCmd "netstat.exe" "-ano" 30000
        if (-not $netRaw) {
            $null = $corrSb.AppendLine("(无法获取网络连接)")
            return
        }
        # 去除可能的超时/错误前缀后再检查是否有连接数据
        $netRawClean = $netRaw -replace "^\[TIMEOUT\]\s*.*?`r?`n", "" -replace "^\[ERROR\].*?`r?`n", ""
        if ($netRawClean -notmatch "^\s*(TCP|UDP)\s") {
            # 即使去除前缀后也没有连接数据，检查原始输出
            if ($netRaw -match "^\s*(TCP|UDP)\s") {
                $netRawClean = $netRaw
            } else {
                $null = $corrSb.AppendLine("(无法获取网络连接)")
                return
            }
        }

        $netLines = $netRaw -split "`n"
        foreach ($nl in $netLines) {
            # 匹配: 协议 本地地址 远程地址 状态 PID
            if ($nl -match "^\s*(TCP|UDP)\s+([\d\.\[\]\:]+)\s+([\d\.\[\]\:\*]+)\s+(\w+)?\s+(\d+)\s*$") {
                $proto = $Matches[1]
                $localAddr = $Matches[2]
                $remoteAddr = $Matches[3]
                $state = if ($Matches[4]) { $Matches[4] } else { "-" }
                $pid = [int]$Matches[5]

                if ($pid -le 0 -or $pid -ge 65536) { continue }

                $procName = ""
                $parentPid = ""
                $parentName = ""
                if ($procHash.ContainsKey($pid)) {
                    $procName = $procHash[$pid].Name
                    $parentPid = $procHash[$pid].ParentProcessId
                    if ($parentPid -and $procHash.ContainsKey($parentPid)) {
                        $parentName = $procHash[$parentPid].Name
                    }
                }

                $null = $corrSb.AppendLine("$pid`t$procName`t$parentPid`t$parentName`t$localAddr`t$remoteAddr`t$proto`t$state")
                $script:__CorrCount++

                # JSON 条目
                $procNameJson = $procName -replace '"', '\"'
                $parentNameJson = $parentName -replace '"', '\"'
                $corrJsonEntries += "{`"pid`":$pid,`"proc`":`"$procNameJson`",`"parentPid`":$parentPid,`"parentProc`":`"$parentNameJson`",`"local`":`"$localAddr`",`"remote`":`"$remoteAddr`",`"proto`":`"$proto`",`"state`":`"$state`"}"
            }
        }
    }

    __OutFile -Content $corrSb.ToString() -RelativePath $corrFile
    __AppendSummary -Name "进程网络关联" -FilePath $corrFile -RecordCount $script:__CorrCount

    # JSON 输出
    if ($corrJsonEntries.Count -gt 0) {
        $corrJsonContent = "[" + ($corrJsonEntries -join ",") + "]"
        __OutFile -Content $corrJsonContent -RelativePath $corrJsonFile
    }

    __RandomSleep

    # 4) 网络流摘要（ESTABLISHED 连接统计）
    $netFlowFile = "LiveResponse\NetworkFlowSummary.txt"
    $nfsb = New-Object System.Text.StringBuilder
    $null = $nfsb.AppendLine("=== 网络流摘要（ESTABLISHED 连接统计） ===")
    $null = $nfsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $nfsb.AppendLine("")
    $script:__FlowCount = 0

    __SafeExec -Label "提取ESTABLISHED连接统计" -Action {
        if ($netOut -and $netOut -notmatch "^\[ERROR\]") {
            # 解析 netstat -bano 输出，提取 ESTABLISHED 连接的远程 IP:Port
            $estabHash = @{}
            $netLines = $netOut -split "`n"
            foreach ($nline in $netLines) {
                if ($nline -match "ESTABLISHED" -and $nline -match "\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)") {
                    $remoteIP = $Matches[3]
                    $remotePort = $Matches[4]
                    $remoteKey = "${remoteIP}:${remotePort}"
                    if (-not $estabHash.ContainsKey($remoteKey)) {
                        $estabHash[$remoteKey] = 0
                    }
                    $estabHash[$remoteKey] = $estabHash[$remoteKey] + 1
                    $script:__FlowCount++
                }
            }
            if ($estabHash.Count -gt 0) {
                $null = $nfsb.AppendLine("RemoteIP:Port`t`t`t| Count | State")
                $null = $nfsb.AppendLine("------------------------|-------|-----------")
                # 按连接频率降序排列
                $sortedKeys = $estabHash.Keys | Sort-Object { $estabHash[$_] } -Descending
                foreach ($sk in $sortedKeys) {
                    $padKey = $sk
                    if ($sk.Length -lt 22) { $padKey = $sk.PadRight(22) }
                    $null = $nfsb.AppendLine("$padKey| $($estabHash[$sk])     | ESTABLISHED")
                }
            } else {
                $null = $nfsb.AppendLine("无 ESTABLISHED 连接")
            }
        } else {
            $null = $nfsb.AppendLine("netstat 输出不可用，无法生成网络流摘要")
        }
    }

    __OutFile -Content $nfsb.ToString() -RelativePath $netFlowFile
    __AppendSummary -Name "网络流摘要" -FilePath $netFlowFile -RecordCount $script:__FlowCount

    __RandomSleep

    # 5) ARP 缓存
    $arpFile = "LiveResponse\ARPCache.txt"
    $asb = New-Object System.Text.StringBuilder
    $null = $asb.AppendLine("=== ARP 缓存 ===")
    $null = $asb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $asb.AppendLine("")
    $script:__ArpCount = 0

    __SafeExec -Label "获取ARP缓存" -Action {
        $arpOut = __RunCmd "arp.exe" "-a"
        if ($arpOut -and $arpOut -notmatch "^\[ERROR\]") {
            $null = $asb.AppendLine($arpOut)
            $arpLines = $arpOut -split "`n"
            $script:__ArpCount = ($arpLines | Where-Object { $_ -match "\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}" }).Count
        } else {
            $null = $asb.AppendLine("ARP 缓存获取失败: $arpOut")
        }
    }

    __OutFile -Content $asb.ToString() -RelativePath $arpFile
    __AppendSummary -Name "ARP缓存" -FilePath $arpFile -RecordCount $script:__ArpCount

    __RandomSleep

    # 6) Hosts 文件 & DNS 缓存
    $hdnsFile = "LiveResponse\HostsAndDNS.txt"
    $hdsb = New-Object System.Text.StringBuilder

    $null = $hdsb.AppendLine("=== 本地 Hosts 文件 ===")
    __SafeExec -Label "读取Hosts文件" -Action {
        $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (Test-Path $hostsPath) {
            $hostsContent = [System.IO.File]::ReadAllText($hostsPath)
            $null = $hdsb.AppendLine($hostsContent)
        } else {
            $null = $hdsb.AppendLine("Hosts 文件不存在: $hostsPath")
        }
    }

    $null = $hdsb.AppendLine("")
    $null = $hdsb.AppendLine("=== DNS 缓存 ===")
    __SafeExec -Label "获取DNS缓存" -Action {
        $dnsOut = __RunCmd "ipconfig.exe" "/displaydns"
        $null = $hdsb.AppendLine($dnsOut)
    }

    __OutFile -Content $hdsb.ToString() -RelativePath $hdnsFile
    __AppendSummary -Name "Hosts与DNS" -FilePath $hdnsFile -RecordCount "N/A"

    __RandomSleep

    # 7) 防火墙规则
    $fwFile = "LiveResponse\FirewallRules.txt"
    $fwsb = New-Object System.Text.StringBuilder
    $null = $fwsb.AppendLine("=== 防火墙入站规则 ===")
    __SafeExec -Label "获取防火墙入站规则" -Action {
        $fwIn = __RunCmd "netsh.exe" "advfirewall firewall show rule dir=in" 120000
        # 输出大小保护：大企业域控环境下防火墙规则可能数千条
        if ($fwIn.Length -gt 800000) {
            $fwIn = $fwIn.Substring(0, 800000) + "`r`n`r`n[TRUNCATED: 输出超过 800KB, 已截断。建议使用 netsh advfirewall firewall show rule dir=in name=all | findstr 已启用 手动获取精简输出]"
        }
        $null = $fwsb.AppendLine($fwIn)
    }
    $null = $fwsb.AppendLine("")
    $null = $fwsb.AppendLine("=== 防火墙出站规则 ===")
    __SafeExec -Label "获取防火墙出站规则" -Action {
        $fwOut = __RunCmd "netsh.exe" "advfirewall firewall show rule dir=out" 120000
        if ($fwOut.Length -gt 800000) {
            $fwOut = $fwOut.Substring(0, 800000) + "`r`n`r`n[TRUNCATED: 输出超过 800KB, 已截断]"
        }
        $null = $fwsb.AppendLine($fwOut)
    }

    __OutFile -Content $fwsb.ToString() -RelativePath $fwFile
    __AppendSummary -Name "防火墙规则" -FilePath $fwFile -RecordCount "N/A"

    __WriteProgress "=== 模块三：进程服务网络采集完成 ==="
    __RandomSleep
}

# ============================================================
# 模块四：持久化与启动项
# ============================================================

function Invoke-PersistenceCollection {
    <#
    .SYNOPSIS
        持久化痕迹采集，用于补丁前环境核实
    #>

    __WriteProgress "=== 模块四：持久化与启动项采集开始 ==="
    __RandomSleep

    # 1) 计划任务
    $taskFile = "Persistence\ScheduledTasks.csv"
    $tsb = New-Object System.Text.StringBuilder
    $script:__TaskCount = 0

    __SafeExec -Label "获取计划任务" -Action {
        $taskOut = __RunCmd "schtasks.exe" "/query /fo csv /v" 120000
        if ($taskOut -and $taskOut -notmatch "^\[ERROR\]") {
            $null = $tsb.AppendLine($taskOut)
            $lines = $taskOut -split "`n"
            $script:__TaskCount = [math]::Max(0, $lines.Count - 2)
        } else {
            $null = $tsb.AppendLine("计划任务导出失败或为空")
        }
    }

    __OutFile -Content $tsb.ToString() -RelativePath $taskFile
    __AppendSummary -Name "计划任务" -FilePath $taskFile -RecordCount $script:__TaskCount

    __RandomSleep

    # 2) 启动文件夹
    $startupFile = "Persistence\StartupFolder.txt"
    $sssb = New-Object System.Text.StringBuilder
    $null = $sssb.AppendLine("=== 启动文件夹内容 ===")
    $script:__StartupCount = 0

    $startupPaths = @()
    __SafeExec -Label "获取启动目录路径" -Action {
        # CommonStartup 枚举值在 .NET 4.0+ 才有，.NET 3.5 (PS2.0/Win7) 会抛异常
        # 手动拼接 All Users 启动目录作为兼容回退
        try {
            $allUsersStartup = [Environment]::GetFolderPath("CommonStartup")
        } catch {
            $allUsersStartup = "$env:ALLUSERSPROFILE\Microsoft\Windows\Start Menu\Programs\Startup"
        }
        $currentUserStartup = [Environment]::GetFolderPath("Startup")
        if ($allUsersStartup) { $startupPaths += $allUsersStartup }
        if ($currentUserStartup) { $startupPaths += $currentUserStartup }
    }

    foreach ($sp in $startupPaths) {
        $null = $sssb.AppendLine("")
        $null = $sssb.AppendLine("--- 目录: $sp ---")
        __SafeExec -Label "枚举启动目录 $sp" -Action {
            if (Test-Path $sp) {
                $items = Get-ChildItem -Path $sp -Force -ErrorAction SilentlyContinue
                foreach ($item in $items) {
                    $null = $sssb.AppendLine("$($item.Name) | 全路径: $($item.FullName) | 修改时间: $($item.LastWriteTime)")
                    $script:__StartupCount++
                    __RandomSleep 100 300
                }
            }
        }
    }

    __OutFile -Content $sssb.ToString() -RelativePath $startupFile
    __AppendSummary -Name "启动文件夹" -FilePath $startupFile -RecordCount $script:__StartupCount

    __RandomSleep

    # 3) 注册表自启动项
    $regStartFile = "Persistence\RegistryAutoStart.txt"
    $rsb = New-Object System.Text.StringBuilder
    $null = $rsb.AppendLine("=== 注册表自启动项 ===")
    $null = $rsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__RegStartCount = 0

    $regAutoRunPaths = @(
        @{Name="HKLM Run"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"},
        @{Name="HKLM RunOnce"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"},
        @{Name="HKCU Run"; Path="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"},
        @{Name="HKCU RunOnce"; Path="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"},
        @{Name="HKLM Run (Wow6432Node)"; Path="HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"},
        @{Name="HKCU Run (Wow6432Node)"; Path="HKCU:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"},
        @{Name="Winlogon"; Path="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"},
        @{Name="AppInit_DLLs"; Path="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"},
        @{Name="ShellServiceObjectDelayLoad"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad"}
    )

    $skipDeepReg = $script:__SkipModules -contains "DeepRegistryWalk"
    foreach ($r in $regAutoRunPaths) {
        $null = $rsb.AppendLine("")
        $null = $rsb.AppendLine("--- $($r.Name): $($r.Path) ---")
        if ($skipDeepReg -and $r.Name -ne "HKLM Run" -and $r.Name -ne "HKCU Run") {
            $null = $rsb.AppendLine("[由于终端策略，此项采集未执行]")
            continue
        }
        __SafeExec -Label "检查注册表 $($r.Name)" -Action {
            if (Test-Path $r.Path) {
                $props = Get-ItemProperty -Path $r.Path -ErrorAction SilentlyContinue
                if ($props) {
                    $propNames = $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | Select-Object -ExpandProperty Name
                    foreach ($pn in $propNames) {
                        $pv = $props.$pn
                        $null = $rsb.AppendLine("  $pn = $pv")
                        $script:__RegStartCount++
                    }
                }
            } else {
                $null = $rsb.AppendLine("  注册表路径不存在")
            }
        }
        __RandomSleep
    }

    __OutFile -Content $rsb.ToString() -RelativePath $regStartFile
    __AppendSummary -Name "注册表自启动项" -FilePath $regStartFile -RecordCount $script:__RegStartCount

    __RandomSleep

    # 4) 额外持久化位置
    $addPersistFile = "Persistence\AdditionalPersistence.txt"
    $apsb = New-Object System.Text.StringBuilder
    $null = $apsb.AppendLine("=== 额外持久化位置 ===")
    $null = $apsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__AddPersistCount = 0

    # LSA 认证包劫持
    $null = $apsb.AppendLine("")
    $null = $apsb.AppendLine("--- LSA Security Packages ---")
    __SafeExec -Label "检查LSA Security Packages" -Action {
        $lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        if (Test-Path $lsaPath) {
            $secPkgs = $null
            try {
                $lsaProps = Get-ItemProperty -Path $lsaPath -Name "Security Packages" -ErrorAction SilentlyContinue
                $secPkgs = $lsaProps."Security Packages"
            } catch {}
            if ($secPkgs) {
                $null = $apsb.AppendLine("Security Packages = $secPkgs")
                $script:__AddPersistCount++
            } else {
                $null = $apsb.AppendLine("Security Packages = (未设置或不存在)")
            }
        } else {
            $null = $apsb.AppendLine("LSA 注册表路径不存在")
        }
    }

    # Winlogon 通知包
    $null = $apsb.AppendLine("")
    $null = $apsb.AppendLine("--- Winlogon Notification Packages ---")
    __SafeExec -Label "检查Notification Packages" -Action {
        $lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        if (Test-Path $lsaPath) {
            $notifPkgs = $null
            try {
                $lsaProps2 = Get-ItemProperty -Path $lsaPath -Name "Notification Packages" -ErrorAction SilentlyContinue
                $notifPkgs = $lsaProps2."Notification Packages"
            } catch {}
            if ($notifPkgs) {
                $null = $apsb.AppendLine("Notification Packages = $notifPkgs")
                $script:__AddPersistCount++
            } else {
                $null = $apsb.AppendLine("Notification Packages = (未设置或不存在)")
            }
        }
    }

    # AppSetup DLL 注入
    $null = $apsb.AppendLine("")
    $null = $apsb.AppendLine("--- Winlogon AppSetup ---")
    __SafeExec -Label "检查AppSetup" -Action {
        $winlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        if (Test-Path $winlogonPath) {
            $appSetup = $null
            try {
                $wlProps = Get-ItemProperty -Path $winlogonPath -Name "AppSetup" -ErrorAction SilentlyContinue
                $appSetup = $wlProps.AppSetup
            } catch {}
            if ($appSetup) {
                $null = $apsb.AppendLine("AppSetup = $appSetup")
                $script:__AddPersistCount++
            } else {
                $null = $apsb.AppendLine("AppSetup = (未设置或不存在)")
            }
        }
    }

    # AppCert DLLs
    $null = $apsb.AppendLine("")
    $null = $apsb.AppendLine("--- AppCertDlls ---")
    __SafeExec -Label "检查AppCertDlls" -Action {
        $appCertPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"
        if (Test-Path $appCertPath) {
            $appCertDlls = $null
            try {
                $smProps = Get-ItemProperty -Path $appCertPath -Name "AppCertDlls" -ErrorAction SilentlyContinue
                $appCertDlls = $smProps.AppCertDlls
            } catch {}
            if ($appCertDlls) {
                $null = $apsb.AppendLine("AppCertDlls = $appCertDlls")
                $script:__AddPersistCount++
            } else {
                $null = $apsb.AppendLine("AppCertDlls = (未设置或不存在)")
            }
        }
    }

    # Netsh Helper DLLs
    $null = $apsb.AppendLine("")
    $null = $apsb.AppendLine("--- Netsh Helper DLLs ---")
    __SafeExec -Label "检查Netsh Helper DLLs" -Action {
        $netshPath = "HKLM:\SOFTWARE\Microsoft\Netsh"
        if (Test-Path $netshPath) {
            try {
                $netshSubKeys = Get-ChildItem -Path $netshPath -ErrorAction SilentlyContinue
                if ($netshSubKeys -and $netshSubKeys.Count -gt 0) {
                    foreach ($nsk in $netshSubKeys) {
                        $helperName = $nsk.PSChildName
                        # 尝试读取 Helper 值
                        $helperVal = $null
                        try {
                            $helperVal = (Get-ItemProperty -Path $nsk.PSPath -Name "Helper" -ErrorAction SilentlyContinue).Helper
                        } catch {}
                        $null = $apsb.AppendLine("  名称: $helperName | Helper: $helperVal")
                        $script:__AddPersistCount++
                        __RandomSleep 50 150
                    }
                } else {
                    $null = $apsb.AppendLine("无 Netsh Helper DLL 子键")
                }
            } catch {
                $null = $apsb.AppendLine("Netsh Helper DLLs 枚举失败: $($_.Exception.Message)")
            }
        } else {
            $null = $apsb.AppendLine("Netsh 注册表路径不存在")
        }
    }

    __OutFile -Content $apsb.ToString() -RelativePath $addPersistFile
    __AppendSummary -Name "额外持久化位置" -FilePath $addPersistFile -RecordCount $script:__AddPersistCount

    __RandomSleep

    # 4) WMI 事件订阅
    $wmiFile = "Persistence\WMIEventSubscription.txt"
    $wsb = New-Object System.Text.StringBuilder
    $null = $wsb.AppendLine("=== WMI 事件订阅 ===")
    $script:__WmiCount = 0

    $skipWMI = $script:__SkipModules -contains "DeepWMISubscription"
    if ($skipWMI) {
        $null = $wsb.AppendLine("[由于终端策略，WMI事件订阅采集未执行]")
    } else {
        __SafeExec -Label "检查WMI EventFilter" -Action {
            $null = $wsb.AppendLine("")
            $null = $wsb.AppendLine("--- __EventFilter ---")
            $filters = Get-WmiObject -Class "__EventFilter" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($filters) {
                foreach ($f in $filters) {
                    $null = $wsb.AppendLine("名称: $($f.Name) | Query: $($f.Query) | QueryLanguage: $($f.QueryLanguage)")
                    $script:__WmiCount++
                    __RandomSleep 100 300
                }
            } else {
                $null = $wsb.AppendLine("未发现 __EventFilter")
            }
        }

        __SafeExec -Label "检查WMI FilterToConsumerBinding" -Action {
            $null = $wsb.AppendLine("")
            $null = $wsb.AppendLine("--- __FilterToConsumerBinding ---")
            $bindings = Get-WmiObject -Class "__FilterToConsumerBinding" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($bindings) {
                foreach ($b in $bindings) {
                    $null = $wsb.AppendLine("Filter: $($b.Filter) | Consumer: $($b.Consumer)")
                    $script:__WmiCount++
                    __RandomSleep 100 300
                }
            } else {
                $null = $wsb.AppendLine("未发现 __FilterToConsumerBinding")
            }
        }

        __SafeExec -Label "检查WMI EventConsumer" -Action {
            $null = $wsb.AppendLine("")
            $null = $wsb.AppendLine("--- __EventConsumer (CommandLine/ActiveScript) ---")
            $consumers = Get-WmiObject -Class "CommandLineEventConsumer" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($consumers) {
                foreach ($c in $consumers) {
                    $null = $wsb.AppendLine("类型: CommandLine | 名称: $($c.Name) | CommandLineTemplate: $($c.CommandLineTemplate)")
                    $script:__WmiCount++
                }
            }
            $scriptConsumers = Get-WmiObject -Class "ActiveScriptEventConsumer" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($scriptConsumers) {
                foreach ($sc in $scriptConsumers) {
                    $null = $wsb.AppendLine("类型: ActiveScript | 名称: $($sc.Name) | ScriptFileName: $($sc.ScriptFileName) | ScriptText: $($sc.ScriptText)")
                    $script:__WmiCount++
                }
            }
            # 扩展 Consumer 类型覆盖（LogFile/SMTP/NTEventLog）
            $logFileConsumers = Get-WmiObject -Class "LogFileEventConsumer" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($logFileConsumers) {
                foreach ($lc in $logFileConsumers) {
                    $null = $wsb.AppendLine("类型: LogFile | 名称: $($lc.Name) | FileName: $($lc.FileName) | Text: $($lc.Text)")
                    $script:__WmiCount++
                }
            }
            $smtpConsumers = Get-WmiObject -Class "SMTPEventConsumer" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($smtpConsumers) {
                foreach ($sc2 in $smtpConsumers) {
                    $null = $wsb.AppendLine("类型: SMTP | 名称: $($sc2.Name) | ToLine: $($sc2.ToLine) | Subject: $($sc2.Subject)")
                    $script:__WmiCount++
                }
            }
            $ntEventConsumers = Get-WmiObject -Class "NTEventLogEventConsumer" -Namespace "root\subscription" -ErrorAction SilentlyContinue
            if ($ntEventConsumers) {
                foreach ($nc in $ntEventConsumers) {
                    $null = $wsb.AppendLine("类型: NTEventLog | 名称: $($nc.Name) | NameOfRawDataProperty: $($nc.NameOfRawDataProperty)")
                    $script:__WmiCount++
                }
            }
            if (-not $consumers -and -not $scriptConsumers -and -not $logFileConsumers -and -not $smtpConsumers -and -not $ntEventConsumers) {
                $null = $wsb.AppendLine("未发现可疑 EventConsumer")
            }
        }
    }

    __OutFile -Content $wsb.ToString() -RelativePath $wmiFile
    __AppendSummary -Name "WMI事件订阅" -FilePath $wmiFile -RecordCount $script:__WmiCount

    __RandomSleep

    # 5) 非即插即用驱动
    $drvFile = "Persistence\NonPNPDrivers.txt"
    $dsb = New-Object System.Text.StringBuilder
    $null = $dsb.AppendLine("=== 非即插即用型驱动程序 ===")
    $script:__DrvCount = 0

    __SafeExec -Label "检查非即插即用驱动" -Action {
        $drvOut = __RunCmd "driverquery.exe" "/v /fo csv"
        if ($drvOut -and $drvOut -notmatch "^\[ERROR\]") {
            $lines = $drvOut -split "`n"
            foreach ($line in $lines) {
                if ($line -match "Manual|Disabled" -and $line -notmatch "Running") {
                    $null = $dsb.AppendLine("[SUSPICIOUS] $line")
                } else {
                    $null = $dsb.AppendLine($line)
                }
                $script:__DrvCount++
                __RandomSleep 50 150
            }
        }
    }

    __OutFile -Content $dsb.ToString() -RelativePath $drvFile
    __AppendSummary -Name "非即插即用驱动" -FilePath $drvFile -RecordCount $script:__DrvCount

    __RandomSleep

    # 6) BITS 作业
    $bitsFile = "Persistence\BITSJobs.txt"
    $bitsb = New-Object System.Text.StringBuilder
    $null = $bitsb.AppendLine("=== BITS 作业 ===")
    $null = $bitsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $bitsb.AppendLine("")
    $script:__BitsCount = 0

    __SafeExec -Label "获取BITS作业" -Action {
        $bitsOut = __RunCmd "bitsadmin.exe" "/list /allusers /verbose" 60000
        if ($bitsOut -and $bitsOut -notmatch "^\[ERROR\]" -and $bitsOut -notmatch "BITSAdmin is deprecated") {
            $null = $bitsb.AppendLine($bitsOut)
            $bitsLines = $bitsOut -split "`n"
            $script:__BitsCount = ($bitsLines | Where-Object { $_ -match "Job:" -or $_ -match "TRANSFER" }).Count
        } else {
            # bitsadmin 弃用或失败，尝试 PowerShell BITS cmdlet
            $null = $bitsb.AppendLine("[bitsadmin 不可用或失败，尝试 PowerShell BITS cmdlet]")
            try {
                Import-Module BitsTransfer -ErrorAction SilentlyContinue
                $psBitsJobs = Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue
                if ($psBitsJobs) {
                    foreach ($bj in $psBitsJobs) {
                        $null = $bitsb.AppendLine("JobId: $($bj.JobId) | DisplayName: $($bj.DisplayName) | State: $($bj.JobState) | Owner: $($bj.OwnerAccount)")
                        $script:__BitsCount++
                    }
                } else {
                    $null = $bitsb.AppendLine("无 BITS 作业 (bitsadmin 与 PowerShell 均不可用)")
                }
            } catch {
                $null = $bitsb.AppendLine("BITS 作业获取失败: $($_.Exception.Message)")
            }
        }
    }

    __OutFile -Content $bitsb.ToString() -RelativePath $bitsFile
    __AppendSummary -Name "BITS作业" -FilePath $bitsFile -RecordCount $script:__BitsCount

    __RandomSleep

    # 7) 服务注册表项
    $svcRegFile = "Persistence\ServicesRegistry.txt"
    $srsb = New-Object System.Text.StringBuilder
    $null = $srsb.AppendLine("=== 服务注册表项 ===")
    $null = $srsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $srsb.AppendLine("")
    $script:__SvcRegCount = 0

    __SafeExec -Label "获取服务注册表项" -Action {
        $svcRegOut = __RunCmd "reg.exe" "query HKLM\SYSTEM\CurrentControlSet\Services /s" 120000
        if ($svcRegOut -and $svcRegOut -notmatch "^\[ERROR\]" -and $svcRegOut -notmatch "^\[TIMEOUT\]") {
            $null = $srsb.AppendLine($svcRegOut)
            # 统计服务数量（每个服务对应一个注册表项，以 HKLM 开头的行）
            $svcRegLines = $svcRegOut -split "`n"
            $script:__SvcRegCount = ($svcRegLines | Where-Object { $_ -match "^HKEY_LOCAL_MACHINE" }).Count
        } else {
            $null = $srsb.AppendLine("服务注册表项获取失败: $svcRegOut")
        }
    }

    __OutFile -Content $srsb.ToString() -RelativePath $svcRegFile
    __AppendSummary -Name "服务注册表项" -FilePath $svcRegFile -RecordCount $script:__SvcRegCount

    __RandomSleep

    # 8) Svchost 服务组劫持检查
    $svchostFile = "Persistence\\SvchostServiceGroups.txt"
    $svshSb = New-Object System.Text.StringBuilder
    $null = $svshSb.AppendLine("=== Svchost 服务组检查 ===`n")
    $null = $svshSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $svshSb.AppendLine("")
    $script:__SvchostCount = 0

    __SafeExec -Label "检查Svchost服务组" -Action {
        $svchostKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost"
        if (Test-Path $svchostKey) {
            $svchostGroups = Get-ChildItem -Path $svchostKey -ErrorAction SilentlyContinue
            if (-not $svchostGroups) {
                # 注册表键存在但无子项，直接读取值
                try {
                    $svchostVals = Get-ItemProperty -Path $svchostKey -ErrorAction SilentlyContinue
                    if ($svchostVals) {
                        $propNames = $svchostVals.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | Select-Object -ExpandProperty Name
                        foreach ($pn in $propNames) {
                            $pv = $svchostVals.$pn
                            $null = $svshSb.AppendLine("  服务组: $pn = $pv")
                            $script:__SvchostCount++
                        }
                    }
                } catch {}
            } else {
                foreach ($sg in $svchostGroups) {
                    $groupName = $sg.PSChildName
                    try {
                        $groupVals = Get-ItemProperty -Path $sg.PSPath -ErrorAction SilentlyContinue
                        $dllNames = @()
                        if ($groupVals) {
                            $gProps = $groupVals.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | Select-Object -ExpandProperty Name
                            foreach ($gp in $gProps) {
                                $gv = $groupVals.$gp
                                $dllNames += "$gp=$gv"
                            }
                        }
                        $null = $svshSb.AppendLine("  服务组: $groupName | DLLs: $($dllNames -join ', ')")
                        $script:__SvchostCount++
                    } catch {
                        $null = $svshSb.AppendLine("  服务组: $groupName (读取失败)")
                    }
                    __RandomSleep 100 200
                }
            }
        } else {
            $null = $svshSb.AppendLine("Svchost 注册表路径不存在")
        }
    }

    __OutFile -Content $svshSb.ToString() -RelativePath $svchostFile
    __AppendSummary -Name "Svchost服务组" -FilePath $svchostFile -RecordCount $script:__SvchostCount

    __RandomSleep

    # 9) 计划任务 XML 原始文件分析（检测隐藏属性）
    $taskXmlFile = "Persistence\\ScheduledTaskXML.txt"
    $txSb = New-Object System.Text.StringBuilder
    $null = $txSb.AppendLine("=== 计划任务 XML 分析（隐藏/可疑属性）===")
    $null = $txSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $txSb.AppendLine("")
    $script:__TaskXmlCount = 0

    $taskDir = "$env:SystemRoot\System32\Tasks"
    if (Test-Path $taskDir) {
        __SafeExec -Label "分析计划任务XML" -Action {
            $taskXmls = Get-ChildItem -Path $taskDir -Recurse -Filter "*.xml" -Force -ErrorAction SilentlyContinue
            foreach ($tx in $taskXmls) {
                try {
                    $xmlContent = [System.IO.File]::ReadAllText($tx.FullName, [System.Text.Encoding]::UTF8)
                    # 检查隐藏属性：Hidden、UseUnifiedSchedulingEngine、运行条件
                    $suspicious = $false
                    $reasons = @()
                    if ($xmlContent -match "<Hidden>true</Hidden>") {
                        $suspicious = $true
                        $reasons += "隐藏任务"
                    }
                    if ($xmlContent -match "<UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>") {
                        $reasons += "U.S.E引擎"
                    }
                    if ($xmlContent -match "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>") {
                        $reasons += "允许电池运行"
                    }
                    if ($xmlContent -match "<StartWhenAvailable>true</StartWhenAvailable>") {
                        $reasons += "可用时立即运行"
                    }
                    if ($xmlContent -match "<RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>") {
                        $reasons += "不要求网络"
                    }
                    # 检查特权与认证上下文
                    if ($xmlContent -match "<UserId>(S-1-5-18|SYSTEM)</UserId>") {
                        $suspicious = $true
                        $reasons += "SYSTEM账户运行"
                    }
                    if ($xmlContent -match "<LogonType>Password</LogonType>") {
                        $suspicious = $true
                        $reasons += "密码交互登录(Password)"
                    } elseif ($xmlContent -match "<LogonType>S4U</LogonType>") {
                        $suspicious = $true
                        $reasons += "S4U委派登录"
                    } elseif ($xmlContent -match "<LogonType>Token</LogonType>") {
                        $suspicious = $true
                        $reasons += "Token登录"
                    }
                    if ($xmlContent -match "<RunLevel>HighestAvailable</RunLevel>") {
                        $suspicious = $true
                        $reasons += "最高可用权限提升"
                    }
                    if ($suspicious -or $reasons.Count -gt 2) {
                        $null = $txSb.AppendLine("文件: $($tx.FullName)")
                        $null = $txSb.AppendLine("  标记: $($reasons -join ', ')")
                        # 提取命令
                        if ($xmlContent -match "<Command>(.+?)</Command>") {
                            $null = $txSb.AppendLine("  Command: $($Matches[1])")
                        }
                        if ($xmlContent -match "<Arguments>(.+?)</Arguments>") {
                            $null = $txSb.AppendLine("  Arguments: $($Matches[1])")
                        }
                        $null = $txSb.AppendLine("")
                        $script:__TaskXmlCount++
                    }
                } catch {}
                __RandomSleep 50 100
            }
        }
    } else {
        $null = $txSb.AppendLine("计划任务目录不存在: $taskDir")
    }

    if ($script:__TaskXmlCount -eq 0) {
        $null = $txSb.AppendLine("未发现可疑计划任务 XML")
    }

    __OutFile -Content $txSb.ToString() -RelativePath $taskXmlFile
    __AppendSummary -Name "计划任务XML分析" -FilePath $taskXmlFile -RecordCount $script:__TaskXmlCount

    __RandomSleep

    # 10) 勒索信文件检测
    $ransomFile = "Persistence\\RansomNoteCheck.txt"
    $rsb = New-Object System.Text.StringBuilder
    $null = $rsb.AppendLine("=== 勒索信文件检测 ===")
    $null = $rsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $rsb.AppendLine("")
    $script:__RansomCount = 0

    $ransomPatterns = @(
        "*_readme.txt", "*_README.txt",
        "*_decrypt*.txt", "*_DECRYPT*.txt",
        "*_how_to_decrypt*.txt", "*HOW_TO_DECRYPT*",
        "*_recover*.txt", "*_RECOVER*.txt",
        "*_restore*.txt", "*_RESTORE*.txt",
        "*ransom*.txt", "*RANSOM*.txt",
        "*.encrypted", "*.ENCRYPTED",
        "*.locky", "*.LOCKY", "*.wncry", "*.WNCRY",
        "*.crypt", "*.CRYPT", "*.crypto", "*.CRYPTO"
    )
    $ransomSearchPaths = @(
        "$env:USERPROFILE\Desktop",
        "$env:USERPROFILE\Documents",
        "$env:PUBLIC\Desktop",
        "$env:PUBLIC\Documents"
    )

    # 扫描所有用户桌面
    __SafeExec -Label "枚举用户目录" -Action {
        try {
            $userDirs = Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue
            foreach ($ud in $userDirs) {
                $ransomSearchPaths += Join-Path $ud.FullName "Desktop"
                $ransomSearchPaths += Join-Path $ud.FullName "Documents"
            }
        } catch {}
    }

    foreach ($rsp in $ransomSearchPaths) {
        if (-not (Test-Path $rsp)) { continue }
        foreach ($rp in $ransomPatterns) {
            __SafeExec -Label "检查 $rsp\\$rp" -Action {
                $found = Get-ChildItem -Path $rsp -Filter $rp -Force -ErrorAction SilentlyContinue -ErrorVariable +ransomErr
                foreach ($f in $found) {
                    $null = $rsb.AppendLine("发现: $($f.FullName) | 大小: $($f.Length) | 修改: $($f.LastWriteTime)")
                    $script:__RansomCount++
                }
            }
        }
    }

    if ($script:__RansomCount -eq 0) {
        $null = $rsb.AppendLine("未发现疑似勒索信文件")
    } else {
        $null = $rsb.AppendLine("")
        $null = $rsb.AppendLine("[警告] 检测到疑似勒索信文件，建议立即排查!")
    }

    __OutFile -Content $rsb.ToString() -RelativePath $ransomFile
    __AppendSummary -Name "勒索信检测" -FilePath $ransomFile -RecordCount $script:__RansomCount

    __WriteProgress "=== 模块四：持久化与启动项采集完成 ==="
    __RandomSleep
}

# ============================================================
# 模块五：关键日志提取
# ============================================================

function Invoke-EventLogCollection {
    <#
    .SYNOPSIS
        关键事件日志提取，用于日常巡检和合规核查
    .DESCRIPTION
        使用 wevtutil 配合 XPath 过滤导出日志，兼容 PowerShell 2.0
    #>

    __WriteProgress "=== 模块五：关键日志提取开始 ==="
    __RandomSleep

    $days = $script:__LogDays
    $endTime = Get-Date
    $startTime = $endTime.AddDays(-$days)

    # wevtutil 时间格式: YYYY-MM-DDTHH:MM:SS
    $startStr = $startTime.ToString("yyyy-MM-ddTHH:mm:ss")
    $endStr = $endTime.ToString("yyyy-MM-ddTHH:mm:ss")

    # 定义需要提取的日志及关键事件ID
    $logDefs = @(
        @{
            Name = "Security_4624_4625_4672"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and (EventID=4624 or EventID=4625 or EventID=4672)]]"
            Desc = "安全-登录与特权"
        },
        @{
            Name = "Security_4688"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4688]]"
            Desc = "安全-进程创建"
        },
        @{
            Name = "Security_4698_4702"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and (EventID=4698 or EventID=4702)]]"
            Desc = "安全-计划任务"
        },
        @{
            Name = "Security_5140"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=5140]]"
            Desc = "安全-网络共享访问"
        },
        @{
            Name = "Security_1102"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=1102]]"
            Desc = "安全-审计日志被清除"
        },
        @{
            Name = "Security_4720"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4720]]"
            Desc = "安全-用户账户创建(4720)"
        },
        @{
            Name = "Security_4722"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4722]]"
            Desc = "安全-用户账户启用(4722)"
        },
        @{
            Name = "Security_4725"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4725]]"
            Desc = "安全-用户账户禁用(4725)"
        },
        @{
            Name = "Security_4648"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4648]]"
            Desc = "安全-显式凭据登录(4648)"
        },
        @{
            Name = "Security_4776"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4776]]"
            Desc = "安全-NTLM凭据验证(4776)"
        },
        @{
            Name = "Security_4728_4732_4756"
            Log = "Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and (EventID=4728 or EventID=4732 or EventID=4756)]]"
            Desc = "安全-用户加入敏感组(4728/4732/4756)"
        },
        @{
            Name = "System_7045"
            Log = "System"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=7045]]"
            Desc = "系统-新服务安装"
        },
        @{
            Name = "System_7036"
            Log = "System"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=7036]]"
            Desc = "系统-服务状态变更"
        },
        @{
            Name = "System_104"
            Log = "System"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=104]]"
            Desc = "系统-日志清除"
        },
        @{
            Name = "Application_11707_1033"
            Log = "Application"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and (EventID=11707 or EventID=1033)]]"
            Desc = "应用-MSI安装"
        }
    )

    # PowerShell 日志通道
    $psLogDefs = @(
        @{
            Name = "PowerShell_Operational_4103"
            Log = "Microsoft-Windows-PowerShell/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4103]]"
            Desc = "PowerShell命令日志(4103)"
        },
        @{
            Name = "PowerShell_Operational_4104"
            Log = "Microsoft-Windows-PowerShell/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=4104]]"
            Desc = "PowerShell脚本块日志(4104)"
        },
        @{
            Name = "PowerShell_Operational_400"
            Log = "Microsoft-Windows-PowerShell/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=400]]"
            Desc = "PowerShell引擎启动(400)"
        },
        @{
            Name = "PowerShell_Operational_403"
            Log = "Microsoft-Windows-PowerShell/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=403]]"
            Desc = "PowerShell引擎停止(403)"
        },
        @{
            Name = "WinRM_Operational"
            Log = "Microsoft-Windows-WinRM/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr']]]"
            Desc = "WinRM操作日志"
        },
        @{
            Name = "RDP_LocalSessionMgr_21_22_25"
            Log = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and (EventID=21 or EventID=22 or EventID=25)]]"
            Desc = "RDP登录记录(21/22/25)"
        },
        @{
            Name = "RDP_RemoteConnectionMgr_1149"
            Log = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=1149]]"
            Desc = "RDP连接来源IP(1149)"
        },
        @{
            Name = "SMBServer_Security"
            Log = "Microsoft-Windows-SMBServer/Security"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr']]]"
            Desc = "SMB共享访问审计"
        },
        @{
            Name = "Sysmon_1_ProcessCreate"
            Log = "Microsoft-Windows-Sysmon/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=1]]"
            Desc = "Sysmon-进程创建(1)"
        },
        @{
            Name = "Sysmon_3_NetworkConnect"
            Log = "Microsoft-Windows-Sysmon/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=3]]"
            Desc = "Sysmon-网络连接(3)"
        },
        @{
            Name = "Sysmon_7_ImageLoad"
            Log = "Microsoft-Windows-Sysmon/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=7]]"
            Desc = "Sysmon-镜像加载(7)"
        },
        @{
            Name = "Sysmon_11_FileCreate"
            Log = "Microsoft-Windows-Sysmon/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=11]]"
            Desc = "Sysmon-文件创建(11)"
        },
        @{
            Name = "Sysmon_13_RegistrySet"
            Log = "Microsoft-Windows-Sysmon/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=13]]"
            Desc = "Sysmon-注册表修改(13)"
        },
        @{
            Name = "Sysmon_22_DNSQuery"
            Log = "Microsoft-Windows-Sysmon/Operational"
            XPath = "*[System[TimeCreated[@SystemTime >= '$startStr'] and EventID=22]]"
            Desc = "Sysmon-DNS查询(22)"
        }
    )

    # 合并所有日志定义
    $allLogDefs = $logDefs + $psLogDefs

    $skipSecurityLog = $script:__SkipModules -contains "SecurityLog"
    $totalLogDefs = $allLogDefs.Count
    $logIdx = 0

    foreach ($logDef in $allLogDefs) {
        $logIdx++
        if ($skipSecurityLog -and $logDef.Log -eq "Security") {
            __WriteProgress "[由于终端策略，安全日志采集未执行]: $($logDef.Name)"
            $skipFile = "EventLogs\$($logDef.Name)_SKIPPED.txt"
            __OutFile -Content "[由于终端策略，安全日志采集未执行]" -RelativePath $skipFile
            __AppendSummary -Name $logDef.Desc -FilePath $skipFile -RecordCount 0
            __RandomSleep
            continue
        }

        $outFile = "EventLogs\$($logDef.Name).csv"
        __WriteHost "[$logIdx/$totalLogDefs] $($logDef.Desc)..." -Color "DarkCyan" -Level 2
        __WriteProgress "正在提取日志: $($logDef.Desc) ($($logDef.Name))"

        # 使用 wevtutil 分段时间片导出（每12小时一段）
        $segmentStart = $startTime
        $allOutput = @()
        $script:__TotalEvents = 0

        while ($segmentStart -lt $endTime) {
            $segmentEnd = $segmentStart.AddHours(12)
            if ($segmentEnd -gt $endTime) { $segmentEnd = $endTime }

            $segStartStr = $segmentStart.ToString("yyyy-MM-ddTHH:mm:ss")
            $segEndStr = $segmentEnd.ToString("yyyy-MM-ddTHH:mm:ss")

            # 动态构造分段时间范围的 XPath：替换全局起始时间，追加上界时间
            $segXPath = $logDef.XPath -replace "@SystemTime >= '$startStr'", "@SystemTime >= '$segStartStr'"
            # 追加上界时间过滤：在 TimeCreated[@SystemTime >= '...'] 后插入 and @SystemTime < '...'
            # 注意: `$1 是正则反向引用(backtick转义防止PS变量展开)，$segEndStr 在双引号中被PS正常展开
            $segXPath = $segXPath -replace "(@SystemTime >= '$segStartStr')", "`$1 and @SystemTime < '$segEndStr'"

            # 使用 wevtutil query-events
            __SafeExec -Label "提取日志段 $($logDef.Name) ($segStartStr ~ $segEndStr)" -Action {
                $wevtArgs = "qe $($logDef.Log) /q:""$segXPath"" /f:csv /rd:false"
                $result = __RunCmd "wevtutil.exe" $wevtArgs 180000

                if ($result -and $result -notmatch "^\[ERROR\]" -and $result -notmatch "^\[TIMEOUT\]" -and $result.Trim().Length -gt 0) {
                    # 计算事件数（CSV行数-1为表头）
                    $eventLines = ($result -split "`n" | Where-Object { $_.Trim().Length -gt 0 })
                    $segEvents = [math]::Max(0, $eventLines.Count - 1)
                    $script:__TotalEvents += $segEvents
                    $allOutput += $result
                }
            }

            $segmentStart = $segmentEnd
            __RandomSleep
        }

        if ($allOutput.Count -gt 0) {
            # 去重：基于 EventRecordID 消除分段边界处可能重复的事件
            if ($allOutput.Count -gt 1) {
                $seenIds = @{}
                $allLines = @()
                $headerLine = $null
                foreach ($segOut in $allOutput) {
                    $lines = $segOut -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 }
                    foreach ($line in $lines) {
                        if (-not $headerLine) {
                            $headerLine = $line
                            $allLines += $line
                            continue
                        }
                        if ($line -eq $headerLine) { continue }
                        # EventRecordID 在 wevtutil CSV 中通常是第 3 列（Date,Time,EventRecordID,...）
                        $parseResult = __ParseCsvLine $line
                        $fields = $parseResult[0]
                        if ($fields.Count -ge 3) {
                            $recId = $fields[2]
                            if ($seenIds.ContainsKey($recId)) { continue }
                            $seenIds[$recId] = $true
                        }
                        $allLines += $line
                    }
                }
                $combinedContent = $allLines -join "`r`n"
            } else {
                $combinedContent = $allOutput -join "`r`n"
            }
            __OutFile -Content $combinedContent -RelativePath $outFile
        } else {
            __OutFile -Content "[无匹配事件]" -RelativePath $outFile
        $script:__TotalEvents = 0
        }

        __AppendSummary -Name $logDef.Desc -FilePath $outFile -RecordCount $script:__TotalEvents
        __RandomSleep
    }

    __WriteProgress "=== 模块五：关键日志提取完成 ==="
    __RandomSleep
}

# ============================================================
# 模块六：痕迹与历史操作
# ============================================================

function Invoke-HistoryCollection {
    <#
    .SYNOPSIS
        操作历史痕迹采集，用于日常巡检
    #>

    __WriteProgress "=== 模块六：痕迹与历史操作采集开始 ==="
    __RandomSleep

    # 1) PowerShell 命令历史
    $psHistFile = "History\PSConsoleHistory.txt"
    $phsb = New-Object System.Text.StringBuilder
    $null = $phsb.AppendLine("=== PowerShell ConsoleHost History ===")
    $script:__PsHistCount = 0

    __SafeExec -Label "获取PS命令历史" -Action {
        $psHistoryPaths = @(
            "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
            "$env:USERPROFILE\AppData\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
        )
        # 也搜索所有用户的 PSReadLine 历史
        $allUserProfilePaths = @()
        try {
            $userDirs = Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue
            foreach ($ud in $userDirs) {
                $allUserProfilePaths += Join-Path $ud.FullName "AppData\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
            }
        } catch {}

        $searchedPaths = $psHistoryPaths + $allUserProfilePaths | Select-Object -Unique
        foreach ($php in $searchedPaths) {
            if (Test-Path $php) {
                $null = $phsb.AppendLine("")
                $null = $phsb.AppendLine("--- 文件: $php ---")
                $content = [System.IO.File]::ReadAllText($php)
                $null = $phsb.AppendLine($content)
                $script:__PsHistCount++
            }
        }
        if ($script:__PsHistCount -eq 0) {
            $null = $phsb.AppendLine("未发现 PowerShell 历史文件")
        }
    }

    __OutFile -Content $phsb.ToString() -RelativePath $psHistFile
    __AppendSummary -Name "PS命令历史" -FilePath $psHistFile -RecordCount $script:__PsHistCount

    __RandomSleep

    # 1.5) PS ReadLine Base64 自动解码检测
    $psB64File = "History\PSBase64Decoded.txt"
    $b64Sb = New-Object System.Text.StringBuilder
    $null = $b64Sb.AppendLine("=== PowerShell Base64 命令自动解码 ===")
    $null = $b64Sb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__B64Count = 0

    __SafeExec -Label "检测PowerShell Base64命令" -Action {
        # 收集所有已知 PS 历史内容
        $allPsContent = ""
        if ($script:__PsHistCount -gt 0) {
            $allPsContent = $phsb.ToString()
        }
        if ($allPsContent.Length -eq 0) {
            $null = $b64Sb.AppendLine("无 PS 历史数据，跳过 Base64 检测")
            return
        }

        # 检测 PowerShell -enc / -e 编码命令
        $encPatterns = @(
            "(?i)powershell(?:\.exe)?\s+-(?:enc|e(?:ncodedCommand)?)\s+([A-Za-z0-9+/=]{20,})",
            "(?i)-enc(?:odedCommand)?\s+([A-Za-z0-9+/=]{20,})",
            "(?i)-e\s+([A-Za-z0-9+/=]{20,})"
        )
        foreach ($pat in $encPatterns) {
            $matches = [regex]::Matches($allPsContent, $pat)
            foreach ($m in $matches) {
                if ($m.Groups.Count -ge 2) {
                    $b64Str = $m.Groups[1].Value.Trim()
                    if ($b64Str.Length -lt 20) { continue }
                    $script:__B64Count++
                    $null = $b64Sb.AppendLine("")
                    $null = $b64Sb.AppendLine("--- Base64 命令 #$script:__B64Count ---")
                    $null = $b64Sb.AppendLine("编码: $b64Str")
                    # 尝试 Unicode 解码
                    try {
                        $decodedBytes = [System.Convert]::FromBase64String($b64Str)
                        # PS -enc 使用 UTF-16LE (Unicode)
                        $decoded = [System.Text.Encoding]::Unicode.GetString($decodedBytes)
                        $null = $b64Sb.AppendLine("解码(Unicode): $decoded")
                    } catch {
                        try {
                            # 回退到 ASCII/UTF8
                            $decodedBytes = [System.Convert]::FromBase64String($b64Str)
                            $decoded = [System.Text.Encoding]::UTF8.GetString($decodedBytes)
                            $null = $b64Sb.AppendLine("解码(UTF8): $decoded")
                        } catch {
                            $null = $b64Sb.AppendLine("解码失败: $($_.Exception.Message)")
                        }
                    }
                }
            }
        }

        # 检测 FromBase64String / IEX 组合
        $iexPatterns = @(
            "(?i)(?:IEX|Invoke-Expression)\s*\(\s*\[System\.Text\.Encoding\]::\w+\.GetString\(\s*\[System\.Convert\]::FromBase64String\([^)]+\)\s*\)\s*\)",
            "(?i)FromBase64String\(['\x22]([A-Za-z0-9+/=]{20,})['\x22]\)",
            "(?i)\.GetString\(\s*\[System\.Convert\]::FromBase64String\(['\x22]([A-Za-z0-9+/=]{20,})['\x22]\)\s*\)"
        )
        foreach ($pat in $iexPatterns) {
            $matches = [regex]::Matches($allPsContent, $pat)
            foreach ($m in $matches) {
                if ($m.Groups.Count -ge 2) {
                    $b64Str = $m.Groups[1].Value.Trim()
                    if ($b64Str.Length -lt 20) { continue }
                    $script:__B64Count++
                    $null = $b64Sb.AppendLine("")
                    $null = $b64Sb.AppendLine("--- FromBase64String 命令 #$script:__B64Count ---")
                    $null = $b64Sb.AppendLine("编码: $b64Str")
                    try {
                        $decodedBytes = [System.Convert]::FromBase64String($b64Str)
                        $decoded = [System.Text.Encoding]::UTF8.GetString($decodedBytes)
                        $null = $b64Sb.AppendLine("解码: $decoded")
                    } catch {
                        $null = $b64Sb.AppendLine("解码失败")
                    }
                }
            }
        }
    }

    if ($script:__B64Count -eq 0) {
        $null = $b64Sb.AppendLine("未检测到 Base64 编码命令")
    }

    __OutFile -Content $b64Sb.ToString() -RelativePath $psB64File
    __AppendSummary -Name "PS Base64解码" -FilePath $psB64File -RecordCount $script:__B64Count

    __RandomSleep

    # 2) CMD 命令历史
    $cmdHistFile = "History\CMDHistory.txt"
    $chsb = New-Object System.Text.StringBuilder
    $null = $chsb.AppendLine("=== CMD 命令历史 ===")
    $null = $chsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $chsb.AppendLine("")
    $script:__CmdHistCount = 0

    __SafeExec -Label "获取CMD命令历史" -Action {
        $doskeyOut = __RunCmd "doskey.exe" "/history"
        if ($doskeyOut -and $doskeyOut -notmatch "^\[ERROR\]" -and $doskeyOut.Trim().Length -gt 0) {
            $null = $chsb.AppendLine($doskeyOut)
            $cmdLines = $doskeyOut -split "`n"
            $script:__CmdHistCount = ($cmdLines | Where-Object { $_.Trim().Length -gt 0 }).Count
        } else {
            $null = $chsb.AppendLine("当前会话无CMD历史（仅捕获当前控制台会话）")
        }
    }

    __OutFile -Content $chsb.ToString() -RelativePath $cmdHistFile
    __AppendSummary -Name "CMD命令历史" -FilePath $cmdHistFile -RecordCount $script:__CmdHistCount

    __RandomSleep

    # 3) 浏览器痕迹
    $browserFile = "History\BrowserTraces.txt"
    $bsb = New-Object System.Text.StringBuilder
    $null = $bsb.AppendLine("=== 浏览器痕迹 ===")
    $script:__BrowserCount = 0

    # IE/Edge 收藏夹
    __SafeExec -Label "获取IE/Edge收藏夹" -Action {
        $null = $bsb.AppendLine("")
        $null = $bsb.AppendLine("--- IE/Edge 收藏夹 ---")
        $favPath = "$env:USERPROFILE\Favorites"
        if (Test-Path $favPath) {
            $favItems = Get-ChildItem -Path $favPath -Recurse -Force -ErrorAction SilentlyContinue
            foreach ($fi in $favItems) {
                $null = $bsb.AppendLine("$($fi.FullName) | 修改: $($fi.LastWriteTime)")
                $script:__BrowserCount++
                __RandomSleep 50 150
            }
        } else {
            $null = $bsb.AppendLine("收藏夹路径不存在: $favPath")
        }
    }

    # Edge 历史数据库（仅元数据）
    __SafeExec -Label "获取Edge历史文件元数据" -Action {
        $null = $bsb.AppendLine("")
        $null = $bsb.AppendLine("--- Edge 历史文件元数据 ---")
        $edgeHistPaths = @(
            "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\History",
            "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Profile 1\History"
        )
        foreach ($ehp in $edgeHistPaths) {
            if (Test-Path $ehp) {
                $fi = Get-Item $ehp -Force -ErrorAction SilentlyContinue
                if ($fi) {
                    $null = $bsb.AppendLine("文件: $ehp | 大小: $($fi.Length) | 修改: $($fi.LastWriteTime)")
                    $script:__BrowserCount++
                }
            }
        }
    }

    # IE 历史数据库
    __SafeExec -Label "获取IE历史文件元数据" -Action {
        $null = $bsb.AppendLine("")
        $null = $bsb.AppendLine("--- IE 历史文件元数据 ---")
        $ieHistPath = "$env:LOCALAPPDATA\Microsoft\Windows\History"
        if (Test-Path $ieHistPath) {
            $ieItems = Get-ChildItem -Path $ieHistPath -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 50
            foreach ($ii in $ieItems) {
                $null = $bsb.AppendLine("$($ii.FullName) | 修改: $($ii.LastWriteTime)")
                $script:__BrowserCount++
            }
        }
    }

    __OutFile -Content $bsb.ToString() -RelativePath $browserFile
    __AppendSummary -Name "浏览器痕迹" -FilePath $browserFile -RecordCount $script:__BrowserCount

    __RandomSleep

    # 4) 最近打开文件
    $recentFile = "History\RecentFiles.txt"
    $rsb = New-Object System.Text.StringBuilder
    $null = $rsb.AppendLine("=== 最近打开文件 ===")
    $script:__RecentCount = 0

    # 注册表 RecentDocs
    __SafeExec -Label "获取RecentDocs" -Action {
        $null = $rsb.AppendLine("")
        $null = $rsb.AppendLine("--- 注册表 RecentDocs ---")
        try {
            $recentDocs = Get-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs" -ErrorAction SilentlyContinue
            if ($recentDocs) {
                $props = $recentDocs.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" }
                foreach ($p in $props) {
                    $null = $rsb.AppendLine("  $($p.Name)")
                    $script:__RecentCount++
                    __RandomSleep 50 100
                }
            }
        } catch {
            $null = $rsb.AppendLine("RecentDocs 读取失败")
        }
    }

    # Jump Lists
    __SafeExec -Label "获取Jump Lists" -Action {
        $null = $rsb.AppendLine("")
        $null = $rsb.AppendLine("--- Jump Lists ---")
        $jumpPath = "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations"
        if (Test-Path $jumpPath) {
            $jumpItems = Get-ChildItem -Path $jumpPath -Force -ErrorAction SilentlyContinue
            foreach ($ji in $jumpItems) {
                $null = $rsb.AppendLine("$($ji.Name) | 大小: $($ji.Length) | 修改: $($ji.LastWriteTime)")
                $script:__RecentCount++
                __RandomSleep 50 100
            }
        }
        $customJumpPath = "$env:APPDATA\Microsoft\Windows\Recent\CustomDestinations"
        if (Test-Path $customJumpPath) {
            $customJumpItems = Get-ChildItem -Path $customJumpPath -Force -ErrorAction SilentlyContinue
            foreach ($cji in $customJumpItems) {
                $null = $rsb.AppendLine("$($cji.Name) | 大小: $($cji.Length) | 修改: $($cji.LastWriteTime)")
                $script:__RecentCount++
                __RandomSleep 50 100
            }
        }
    }

    __OutFile -Content $rsb.ToString() -RelativePath $recentFile
    __AppendSummary -Name "最近打开文件" -FilePath $recentFile -RecordCount $script:__RecentCount

    __WriteProgress "=== 模块六：痕迹与历史操作采集完成 ==="
    __RandomSleep
}

# ============================================================
# 模块七：Web 专项排查
# ============================================================

function __DiscoverWebRoots {
    <#
    .SYNOPSIS
        发现本机 Web 站点根目录（IIS / Apache / Tomcat / Nginx）
    .DESCRIPTION
        返回字符串数组，包含所有检测到的 Web 物理路径（去重）。
    #>
    $roots = @()

    # IIS
    try {
        $iisReg = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\InetStp" -ErrorAction SilentlyContinue
    } catch {}
    if ($iisReg -and $iisReg.InstallPath) {
        $appcmd = "$env:SystemRoot\system32\inetsrv\appcmd.exe"
        if (Test-Path $appcmd) {
            $vdirOut = __RunCmd $appcmd "list vdir"
            if ($vdirOut -and $vdirOut -notmatch "^\[ERROR\]") {
                $vdirLines = $vdirOut -split "`n"
                foreach ($vdl in $vdirLines) {
                    if ($vdl -match 'physicalPath:"([^"]+)"') {
                        $roots += $Matches[1]
                    }
                }
            }
        }
        $defaultIIS = "$env:SystemDrive\inetpub\wwwroot"
        if (Test-Path $defaultIIS) { $roots += $defaultIIS }
    }

    # Apache / XAMPP / WAMP
    foreach ($p in @("C:\Apache24\htdocs","C:\Apache2\htdocs","C:\xampp\htdocs","C:\wamp64\www","C:\wamp\www")) {
        if (Test-Path $p) { $roots += $p }
    }

    # Tomcat
    $tc = Get-Item -Path "C:\Program Files\Apache Software Foundation\Tomcat*","C:\tomcat*","D:\tomcat*","D:\Program Files\Apache Software Foundation\Tomcat*" -Force -ErrorAction SilentlyContinue
    foreach ($t in $tc) {
        $wp = Join-Path $t.FullName "webapps"
        if (Test-Path $wp) { $roots += $wp }
    }

    # Nginx
    $ngPaths = @("C:\nginx\html","C:\nginx-*\html","C:\Program Files\nginx\html","D:\nginx\html","D:\nginx-*\html")
    foreach ($np in $ngPaths) {
        $found = Get-Item -Path $np -Force -ErrorAction SilentlyContinue
        foreach ($f in $found) {
            if (Test-Path $f) { $roots += $f.FullName }
        }
    }

    return ($roots | Select-Object -Unique)
}

function Invoke-WebCheckCollection {
    <#
    .SYNOPSIS
        Web 服务器巡检，用于日常运维安全核实
    #>

    __WriteProgress "=== 模块七：Web巡检采集开始 ==="
    __RandomSleep

    $webFile = "WebServerAudit\WebServerCheck.txt"
    $wsb = New-Object System.Text.StringBuilder
    $null = $wsb.AppendLine("=== Web 服务器巡检 ===")
    $null = $wsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__WebItemCount = 0
    $script:__HasWebServer = $false

    # 1) 发现 Web 服务器
    $null = $wsb.AppendLine("")
    $null = $wsb.AppendLine("=== Web 服务器发现 ===")
    $webRoots = __DiscoverWebRoots
    if ($webRoots.Count -gt 0) { $script:__HasWebServer = $true }
    foreach ($wr in $webRoots) {
        $null = $wsb.AppendLine("发现 Web 目录: $wr")
        $script:__WebItemCount++
    }
    if ($webRoots.Count -eq 0) {
        $null = $wsb.AppendLine("未发现 Web 目录")
    }

    # Nginx 配置文件
    __SafeExec -Label "检查Nginx配置" -Action {
        $nginxConfPaths = @(
            "C:\nginx\conf\nginx.conf",
            "C:\Program Files\nginx\conf\nginx.conf",
            "C:\Program Files (x86)\nginx\conf\nginx.conf",
            "D:\nginx\conf\nginx.conf"
        )
        # 也搜索通配符目录下的配置
        $nginxWildcards = @("C:\nginx-*", "D:\nginx-*")
        foreach ($wc in $nginxWildcards) {
            $matched = Get-Item -Path $wc -Force -ErrorAction SilentlyContinue
            foreach ($m in $matched) {
                $candidateConf = Join-Path $m.FullName "conf\nginx.conf"
                if (Test-Path $candidateConf) {
                    $nginxConfPaths += $candidateConf
                }
            }
        }
        $null = $wsb.AppendLine("")
        $null = $wsb.AppendLine("--- Nginx 配置文件 ---")
        foreach ($ncp in $nginxConfPaths) {
            if (Test-Path $ncp) {
                $confContent = [System.IO.File]::ReadAllText($ncp, [System.Text.Encoding]::UTF8)
                $confSizeKB = [math]::Round((Get-Item $ncp -Force).Length / 1KB, 2)
                $confHash = __ComputeSHA256 $ncp
                $null = $wsb.AppendLine("配置文件: $ncp | 大小(KB): $confSizeKB | SHA256: $confHash")
                # 只输出关键段（server 块和 location 块），避免超大配置刷屏
                $confLines = $confContent -split "`n"
                $inBlock = $false
                $blockDepth = 0
                foreach ($cl in $confLines) {
                    if ($cl -match "^\s*(server|location|upstream|proxy_pass|rewrite|return)\s") { $inBlock = $true }
                    if ($inBlock) {
                        $null = $wsb.AppendLine("  $cl")
                        $blockDepth += ($cl.ToCharArray() | Where-Object { $_ -eq '{' }).Count
                        $blockDepth -= ($cl.ToCharArray() | Where-Object { $_ -eq '}' }).Count
                        if ($blockDepth -le 0) { $inBlock = $false; $blockDepth = 0 }
                    }
                }
                $script:__WebItemCount++
            }
        }
    }

    # 2) 可疑脚本文件扫描
    $null = $wsb.AppendLine("")
    $null = $wsb.AppendLine("=== 可疑脚本文件扫描 ===")
    $suspectExt = @("*.asp","*.aspx","*.php","*.jsp","*.asmx","*.ashx")
    $scanDays = $script:__LogDays
    $scanDate = (Get-Date).AddDays(-$scanDays)
    $suspectCount = 0

    $webRoots = $webRoots | Select-Object -Unique
    foreach ($wr in $webRoots) {
        if (-not (Test-Path $wr)) { continue }
        $null = $wsb.AppendLine("")
        $null = $wsb.AppendLine("--- 扫描目录: $wr ---")

        foreach ($ext in $suspectExt) {
            __SafeExec -Label "扫描 $wr\$ext" -Action {
                # PS 5.0+ 使用 Depth 限制递归层数；低版本回退到无限制
                if ($script:__PSMajor -ge 5) {
                    $files = Get-ChildItem -Path $wr -Filter $ext -Recurse -Depth 4 -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.LastWriteTime -ge $scanDate }
                } else {
                    $files = Get-ChildItem -Path $wr -Filter $ext -Recurse -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.LastWriteTime -ge $scanDate }
                }
                foreach ($sf in $files) {
                    $sizeKB = [math]::Round($sf.Length / 1KB, 2)
                    $sha256Hash = __ComputeSHA256 $sf.FullName
                    $null = $wsb.AppendLine("  可疑: $($sf.FullName) | 大小(KB): $sizeKB | 修改: $($sf.LastWriteTime) | SHA256: $sha256Hash")
                    $suspectCount++
                    $script:__WebItemCount++
                    __RandomSleep 50 150
                }
            }
        }
    }

    # 3) IIS 模块检查
    $null = $wsb.AppendLine("")
    $null = $wsb.AppendLine("=== IIS 模块检查 ===")
    $appcmd = "$env:SystemRoot\system32\inetsrv\appcmd.exe"
    if (Test-Path $appcmd) {
        __SafeExec -Label "检查IIS模块" -Action {
            $moduleList = __RunCmd $appcmd "list module"
            $null = $wsb.AppendLine($moduleList)
            $script:__WebItemCount++
        }
    } else {
        $null = $wsb.AppendLine("Appcmd.exe 不可用，跳过 IIS 模块检查")
    }

    # 4) w3wp 进程 .NET 程序集
    $null = $wsb.AppendLine("")
    $null = $wsb.AppendLine("=== w3wp 相关进程 ===")
    __SafeExec -Label "检查w3wp进程" -Action {
        $w3wpProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq "w3wp.exe" }
        if ($w3wpProcs) {
            foreach ($wp in $w3wpProcs) {
                $null = $wsb.AppendLine("PID: $($wp.ProcessId) | 命令行: $($wp.CommandLine)")
                $script:__WebItemCount++
            }
        } else {
            $null = $wsb.AppendLine("未发现 w3wp.exe 进程")
        }
    }

    # 5) GAC 新增程序集检查
    $null = $wsb.AppendLine("")
    $null = $wsb.AppendLine("=== GAC 近期新增程序集 ===")
    __SafeExec -Label "检查GAC新增" -Action {
        $gacPaths = @(
            "$env:SystemRoot\Microsoft.NET\assembly\GAC_MSIL",
            "$env:SystemRoot\assembly\GAC_MSIL"
        )
        foreach ($gp in $gacPaths) {
            if (Test-Path $gp) {
                $recentGAC = Get-ChildItem -Path $gp -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge $scanDate -and $_.Extension -match "\.dll$" }
                foreach ($rg in $recentGAC) {
                    $null = $wsb.AppendLine("  $($rg.FullName) | 修改: $($rg.LastWriteTime)")
                    $script:__WebItemCount++
                    __RandomSleep 50 100
                }
            }
        }
    }

    __OutFile -Content $wsb.ToString() -RelativePath $webFile
    __AppendSummary -Name "Web巡检" -FilePath $webFile -RecordCount $script:__WebItemCount

    __WriteProgress "=== 模块七：Web巡检采集完成 ==="
    __RandomSleep
}

# ============================================================
# WebShell 检测模块（独立模块 — 基于文件扫描）
# ============================================================

function Invoke-WebShellDetection {
    <#
    .SYNOPSIS
        WebShell 文件检测（磁盘级扫描）
    .DESCRIPTION
        从文件系统层面检测 WebShell：文件名匹配 + 内容特征正则 + 混淆度分析 + 体积异常检测
    #>

    __WriteProgress "=== WebShell 检测模块开始 ==="
    __RandomSleep

    $webshellFile = "WebServerAudit\WebShellDetection.txt"
    $wssb = New-Object System.Text.StringBuilder
    $null = $wssb.AppendLine("=== WebShell 文件检测 ===")
    $null = $wssb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $wssb.AppendLine("")
    $script:__WebshellCount = 0

    # ---- 检测引擎配置 ----
    # 扩展 WebShell 可疑扩展名
    $webshellExt = @(
        "*.asp", "*.aspx", "*.asa", "*.cer", "*.cdx", "*.ashx", "*.asmx",
        "*.asax", "*.ascx", "*.soap",
        "*.php", "*.php3", "*.php4", "*.php5", "*.php7", "*.phtml", "*.phar",
        "*.phps", "*.pht", "*.phpt",
        "*.jsp", "*.jspx", "*.jspf",
        "*.war", "*.shtml", "*.stm", "*.cgi", "*.pl"
    )

    # 无扩展名或伪装扩展名的可疑文件（如 config、.htaccess、system.log 等）
    $extensionlessNames = @(
        "config", "config.", "system", "system.", "data", "data.",
        "cache", "cache.", "tmp", "tmp.", "temp", "temp.",
        "include", "include.", "common", "common.", "db", "db.",
        "class", "class.", "function", "function.",
        "admin", "admin.", "manager", "manager.",
        "default", "default.", "index", "index.", "home", "home.",
        "login", "login.", "user", "user.",
        ".htaccess", ".htpasswd", ".user", ".ini"
    )

    # 已知 WebShell 文件名特征
    $knownShellNames = @(
        "cmd.aspx", "cmd.asp", "cmd.php", "shell.aspx", "shell.asp",
        "shell.php", "webshell.php", "webshell.aspx", "backdoor.php",
        "r57.php", "c99.php", "b374k.php", "WSO.php",
        "china.asp", "chopper.asp", "chopper.aspx", "chopper.php",
        "antSword.asp", "antSword.aspx", "antSword.php",
        "behinder.aspx", "behinder.asp", "behinder.php",
        "godzilla.jsp", "godzilla.aspx", "godzilla.php",
        "cobalt.aspx", "cobalt.asp", "ice.aspx", "ice.php",
        "bypass.aspx", "bypass.php", "adminer.php",
        "*.jpg.aspx", "*.png.php", "*.gif.jsp",
        "config.aspx", "config.asp", "error.aspx", "error.asp",
        "upload.aspx", "upload.php", "upload.asp", "upload.jsp",
        "test.aspx", "test.php", "test.asp",
        "help.aspx", "help.asp", "help.php",
        "include.aspx", "include.php",
        "db.aspx", "db.asp", "db.php",
        "install.aspx", "install.asp", "install.php",
        "xml.aspx", "xml.php", "version.aspx", "version.php",
        "cache.aspx", "cache.php", "tmp.aspx", "tmp.php",
        "up.aspx", "up.php",
        "1.aspx", "1.asp", "1.php", "1.jsp",
        "a.aspx", "a.asp", "a.php", "x.aspx", "x.php",
        "info.aspx", "info.asp", "info.php"
    )

    $phpPatterns = @(
        @{Name="eval执行"; Pattern='@?\beval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress|\$)'; Risk="高"},
        @{Name="assert后门"; Pattern='@?\bassert\s*\(\s*(base64_decode|\$_POST|\$_GET)'; Risk="高"},
        @{Name="命令执行"; Pattern='@?\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(.*(\$_POST|\$_GET|\$_REQUEST|\$HTTP)'; Risk="高"},
        @{Name="代码注入"; Pattern='\b(preg_replace)\s*\(\s*["\x27]/.*/e["\x27]'; Risk="高"},
        @{Name="文件操作"; Pattern='@?\b(file_put_contents|fwrite|fputs|move_uploaded_file)\s*\(.*(\$_FILES|\$_POST)'; Risk="高"},
        @{Name="反序列化"; Pattern='@?\bunserialize\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)'; Risk="中"},
        @{Name="动态函数调用"; Pattern='\$[\w_]+\s*=\s*(\$_POST|\$_GET|\$_REQUEST)[^;]*;\s*\$[\w_]+\s*\(.*\)'; Risk="中"},
        @{Name="include远程"; Pattern='@?\b(include|require|include_once|require_once)\s*\(.*(\$_POST|\$_GET|\$_REQUEST)'; Risk="高"},
        @{Name="create_function"; Pattern='@?\bcreate_function\s*\(.*(\$_POST|\$_GET|\$_REQUEST|\$HTTP)'; Risk="中"},
        @{Name="base64混淆"; Pattern='base64_decode\s*\(\s*(\$_POST|\$_GET|\$_REQUEST)'; Risk="高"},
        @{Name="WSO/B374K"; Pattern='(WSO_VERSION|WSO_PASSWORD|md5\(\$_\);if\(isset|file_uploads\s*=\s*On)'; Risk="高"},
        @{Name="一句话木马"; Pattern='\<\?php\s+(@?\$\w+\s*=\s*\$_(POST|GET|REQUEST)\[[^\]]+\][^;]*;[^;]*(@eval|@assert|system))'; Risk="高"}
    )

    $aspPatterns = @(
        @{Name="eval/execute"; Pattern='\b(eval|execute|ExecuteGlobal|Eval)\s*\(.*(request|Request\.)'; Risk="高"},
        @{Name="FSO文件操作"; Pattern='Scripting\.FileSystemObject.*(CreateTextFile|OpenTextFile|DeleteFile|CopyFile|MoveFile)'; Risk="中"},
        @{Name="WScript.Shell"; Pattern='WScript\.Shell.*(exec|run|Exec|Run)\s*\(.*(request|Request\.)'; Risk="高"},
        @{Name="Shell.App"; Pattern='Shell\.Application.*(ShellExecute|ShellExecute|Namespace)'; Risk="中"},
        @{Name="XMLHTTP外连"; Pattern='(MSXML2\.XMLHTTP|Microsoft\.XMLHTTP|MSXML2\.ServerXMLHTTP).*\.(open|send)\s*\(.*(request|Request\.)'; Risk="中"},
        @{Name="ADODB.Stream"; Pattern='ADODB\.Stream.*(SaveToFile|Write|LoadFromFile)'; Risk="中"},
        @{Name="一句话ASP.NET"; Pattern='\<%.*eval\s*\(.*request.*\)'; Risk="高"},
        @{Name="冰蝎3.x特征"; Pattern='(Request\.BinaryRead|Application\.GetResourceString|Session\(["\\]k["\\]\)|md5\.Create)'; Risk="高"},
        @{Name="冰蝎4.0+特征"; Pattern='(AesUtil|CryptoJS\.AES|UuidUtil|Payload\.FromBase64|new\s+RandomAccessStreamReference|System\.Security\.Cryptography\.AesManaged|ICryptoTransform\.TransformFinalBlock)'; Risk="高"},
        @{Name="哥斯拉特征"; Pattern='(XC\{|XC\}|\{pass\}|\{payload\})'; Risk="高"}
    )

    $jspPatterns = @(
        @{Name="Runtime.exec"; Pattern='Runtime\.getRuntime\(\)\.exec\s*\(.*request\.getParameter'; Risk="高"},
        @{Name="ProcessBuilder"; Pattern='new\s+ProcessBuilder\s*\(.*request\.getParameter'; Risk="高"},
        @{Name="反射调用"; Pattern='Class\.forName\s*\(.*request\.getParameter.*\)\.(newInstance|getMethod)'; Risk="高"},
        @{Name="ScriptEngine"; Pattern='new\s+ScriptEngineManager\(\)\.getEngineByName.*\.eval\('; Risk="高"}
    )

    # ---- 发现 Web 目录 ----
    $webRoots = __DiscoverWebRoots

    # ---- 执行检测 ----
    $webshellScanRoots = if ($webRoots.Count -gt 0) { $webRoots } else { @("$env:SystemDrive\inetpub\wwwroot") }

    foreach ($wr in $webshellScanRoots) {
        if (-not (Test-Path $wr)) { continue }
        $null = $wssb.AppendLine("=== 扫描目录: $wr ===")

        foreach ($ext in $webshellExt) {
            __SafeExec -Label "WebShell扫描 $wr\$ext" -Action {
                if ($script:__PSMajor -ge 5) {
                    $files = Get-ChildItem -Path $wr -Filter $ext -Recurse -Depth 5 -Force -ErrorAction SilentlyContinue
                } else {
                    $files = Get-ChildItem -Path $wr -Filter $ext -Recurse -Force -ErrorAction SilentlyContinue
                }

                foreach ($f in $files) {
                    $detected = $false
                    $reasons = @()
                    $riskLevel = "低"

                    # 检测 1: 文件名匹配
                    $fileName = $f.Name.ToLower()
                    foreach ($kn in $knownShellNames) {
                        $knLower = $kn.ToLower()
                        if ($knLower.Contains("*")) {
                            $knRegex = [regex]::Escape($knLower).Replace("\*", ".*")
                            if ($fileName -match $knRegex) {
                                $reasons += "文件名匹配: $kn"
                                $detected = $true
                                if ($riskLevel -ne "高") { $riskLevel = "中" }
                                break
                            }
                        } else {
                            if ($fileName -eq $knLower) {
                                $reasons += "文件名匹配: $kn"
                                $detected = $true
                                if ($riskLevel -ne "高") { $riskLevel = "中" }
                                break
                            }
                        }
                    }

                    # 检测 2: 内容特征（多编码尝试：UTF8 → GBK → GB2312 → BIG5）
                    if ($f.Length -lt 2MB) {
                        try {
                            $fc = $null
                            $encodings = @(
                                [System.Text.Encoding]::UTF8,
                                [System.Text.Encoding]::GetEncoding(936),
                                [System.Text.Encoding]::GetEncoding(20936),
                                [System.Text.Encoding]::GetEncoding(950)
                            )
                            foreach ($enc in $encodings) {
                                try {
                                    # GBK/GB2312/BIG5 的 BOM 不同 — 按字节读取后手动解码
                                    $rawBytes = [System.IO.File]::ReadAllBytes($f.FullName)
                                    # 跳过 UTF-8 BOM
                                    if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
                                        $fc = [System.Text.Encoding]::UTF8.GetString($rawBytes, 3, $rawBytes.Length - 3)
                                    } else {
                                        $fc = $enc.GetString($rawBytes)
                                    }
                                    if ($fc -and $fc.Length -gt 0) { break }
                                } catch {}
                            }
                            if (-not $fc) { $fc = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($f.FullName)) }
                            $langPatterns = @()
                            if ($ext -match "php|phtml|phar|phps|pht|phpt") {
                                $langPatterns = $phpPatterns
                            } elseif ($ext -match "asp|aspx|asa|cer|cdx|ashx|asmx|asax|ascx|soap") {
                                $langPatterns = $aspPatterns
                            } elseif ($ext -match "jsp|jspx|jspf|war") {
                                $langPatterns = $jspPatterns
                            }
                            foreach ($lp in $langPatterns) {
                                if ($fc -match $lp.Pattern) {
                                    $reasons += "[$($lp.Risk)] $($lp.Name)"
                                    $detected = $true
                                    if ($lp.Risk -eq "高") { $riskLevel = "高" }
                                    elseif ($lp.Risk -eq "中" -and $riskLevel -ne "高") { $riskLevel = "中" }
                                }
                            }

                            # 检测 3: 混淆度
                            $lines = $fc -split "`n"
                            $noSpaceCount = 0
                            $maxLineLen = 0
                            foreach ($l in $lines) {
                                $trimmed = $l.Trim()
                                if ($trimmed.Length -gt 200 -and $trimmed -notmatch '\s' -and $trimmed -match '^[A-Za-z0-9+/=]+$') {
                                    $noSpaceCount++
                                }
                                if ($trimmed.Length -gt $maxLineLen) { $maxLineLen = $trimmed.Length }
                            }
                            if ($noSpaceCount -gt 5 -and $maxLineLen -gt 800) {
                                $reasons += "[中] 混淆编码: ${noSpaceCount}行长行(最大${maxLineLen}字符)"
                                $detected = $true
                                if ($riskLevel -ne "高") { $riskLevel = "中" }
                            }

                            # 检测 4: 体积异常
                            if ($f.Length -lt 200 -and $f.Length -gt 10) {
                                $firstLine = if ($lines.Count -gt 0) { $lines[0].Trim() } else { "" }
                                $hasHeader = $false
                                if ($ext -match "php" -and $firstLine -match '^<\?php') { $hasHeader = $true }
                                elseif ($ext -match "asp|aspx|asa|cer|ashx" -and $firstLine -match '<%@\s*(Page|Language|Application)') { $hasHeader = $true }
                                elseif ($ext -match "jsp" -and $firstLine -match '<%@\s*(page|taglib)') { $hasHeader = $true }
                                if (-not $hasHeader -and $firstLine.Length -gt 0) {
                                    $reasons += "[低] 体积异常: $($f.Length)Bytes, 无合法头部"
                                    $detected = $true
                                }
                            }
                        } catch {}
                    }

                    if ($detected) {
                        $sizeKB = [math]::Round($f.Length / 1KB, 2)
                        $sha256Hash = __ComputeSHA256 $f.FullName
                        $null = $wssb.AppendLine("")
                        $null = $wssb.AppendLine("  [$riskLevel 危] $($f.FullName)")
                        $null = $wssb.AppendLine("  大小: ${sizeKB}KB | 修改: $($f.LastWriteTime) | 创建: $($f.CreationTime) | SHA256: $sha256Hash")
                        foreach ($r in $reasons) { $null = $wssb.AppendLine("  - $r") }
                        $script:__WebshellCount++
                    }
                    __RandomSleep 50 100
                }
            }
        }

        # 无扩展名文件扫描（如 config、.htaccess 等常被用于隐藏 WebShell）
        __SafeExec -Label "WebShell扫描 $wr 无扩展名文件" -Action {
            if ($script:__PSMajor -ge 5) {
                $extlessFiles = Get-ChildItem -Path $wr -Recurse -Depth 5 -Force -ErrorAction SilentlyContinue |
                    Where-Object { -not $_.PSIsContainer -and $_.Extension -eq "" }
            } else {
                $extlessFiles = Get-ChildItem -Path $wr -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { -not $_.PSIsContainer -and $_.Extension -eq "" }
            }
            foreach ($f in $extlessFiles) {
                $fileName = $f.Name.ToLower()
                $nameMatch = $false
                foreach ($eln in $extensionlessNames) {
                    if ($fileName -eq $eln) { $nameMatch = $true; break }
                }
                if (-not $nameMatch) { continue }

                $detected = $false
                $reasons = @("无扩展名可疑文件: $($f.Name)")
                $riskLevel = "中"

                if ($f.Length -lt 2MB) {
                    try {
                        $fc = $null
                        $rawBytes = [System.IO.File]::ReadAllBytes($f.FullName)
                        if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
                            $fc = [System.Text.Encoding]::UTF8.GetString($rawBytes, 3, $rawBytes.Length - 3)
                        } else {
                            $fc = [System.Text.Encoding]::UTF8.GetString($rawBytes)
                        }
                        if ($fc -match '\<\?php|\<%\s*@|<%@\s*(Page|Import|Language)|Runtime\.getRuntime\(\)') {
                            $reasons += "内容含Web脚本特征"
                            $detected = $true
                            $riskLevel = "高"
                        }
                    } catch {}
                }

                if ($detected -or $f.Length -lt 500) {
                    $detected = $true
                    $sizeKB = [math]::Round($f.Length / 1KB, 2)
                    $sha256Hash = __ComputeSHA256 $f.FullName
                    $null = $wssb.AppendLine("")
                    $null = $wssb.AppendLine("  [$riskLevel 危] $($f.FullName)")
                    $null = $wssb.AppendLine("  大小: ${sizeKB}KB | 修改: $($f.LastWriteTime) | 创建: $($f.CreationTime) | SHA256: $sha256Hash")
                    foreach ($r in $reasons) { $null = $wssb.AppendLine("  - $r") }
                    $script:__WebshellCount++
                }
                __RandomSleep 50 100
            }
        }
    }

    if ($script:__WebshellCount -eq 0) {
        $null = $wssb.AppendLine("未检测到 WebShell 文件特征")
    } else {
        $null = $wssb.AppendLine("")
        $null = $wssb.AppendLine("!!!! 警告: $($script:__WebshellCount) 个 WebShell 可疑文件 !!!!")
    }

    __OutFile -Content $wssb.ToString() -RelativePath $webshellFile
    __AppendSummary -Name "WebShell检测" -FilePath $webshellFile -RecordCount $script:__WebshellCount

    __WriteProgress "=== WebShell 检测模块完成 ==="
    __RandomSleep
}

# ============================================================
# 内存马检测模块（独立模块 — 基于进程/配置审计）
# ============================================================

function Invoke-MemoryHorseDetection {
    <#
    .SYNOPSIS
        内存马检测（Java/ASP.NET 运行时注入检测）
    .DESCRIPTION
        从进程层面检测内存马痕迹：Java Agent 检测、Filter/Servlet 配置异常、
        Tomcat 类加载器异常、ASP.NET HTTP Module 注入、IIS 原生模块异常
    #>

    __WriteProgress "=== 内存马检测模块开始 ==="
    __RandomSleep

    $memHorseFile = "WebServerAudit\MemoryHorseDetection.txt"
    $msb = New-Object System.Text.StringBuilder
    $null = $msb.AppendLine("=== 内存马检测（进程/配置级） ===")
    $null = $msb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $msb.AppendLine("")
    $script:__MemHorseCount = 0

    # ---- 1. Java Agent 内存马 ----
    $null = $msb.AppendLine("--- 1. Java Agent 内存马 ---")
    $null = $msb.AppendLine("")

    __SafeExec -Label "检测Java Agent" -Action {
        # 1a) Java 进程命令行中的 -javaagent 参数
        $javaProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match "java|tomcat|jboss|weblogic|spring" }

        if ($javaProcs) {
            foreach ($jp in $javaProcs) {
                $cmdLine = $jp.CommandLine
                if ($cmdLine -and $cmdLine -match "-javaagent[:=]\s*([^\s]+)") {
                    $agentPath = $Matches[1]
                    $suspicious = $false
                    # 常见正常 agent: jacocoagent, aspectjweaver, jmx_prometheus, jolokia, statsd
                    if ($agentPath -notmatch "(jacocoagent|aspectjweaver|jmx_prometheus|jolokia|statsd|byte-buddy|opentelemetry|glowroot|pinpoint|skywalking|newrelic|datadog|appd|dynatrace|instana|splunk)") {
                        $suspicious = $true
                    }
                    # agent 路径在临时目录或用户目录
                    if ($agentPath -match "(\\AppData\\|\\Temp\\|\\tmp\\)") {
                        $suspicious = $true
                    }
                    if ($suspicious) {
                        $null = $msb.AppendLine("  [警告] PID $($jp.ProcessId) ($($jp.Name))")
                        $null = $msb.AppendLine("    Agent: $agentPath")
                        $script:__MemHorseCount++
                    } else {
                        $null = $msb.AppendLine("  [正常] PID $($jp.ProcessId) ($($jp.Name)) - Agent: $agentPath")
                    }
                }
                __RandomSleep 50 100
            }
        } else {
            $null = $msb.AppendLine("  未发现 Java 进程")
        }
    }

    __RandomSleep

    # ---- 2. Tomcat Filter/Servlet 配置审计 ----
    # 局限性：仅检查 web.xml/context.xml 静态配置；无法检测通过 Tomcat API 运行时注
    # 册的 Filter/Servlet/Valve（如内存马通过 ThreadLocal 或反射注入 Pipeline）。
    # 对混淆类名自编译 .class 文件落地在非 webapps 目录的场景，需结合 classpath JAR
    # 扫描（见第5部分）及 Java Agent 命令行检测（见第1部分）综合研判。
    $null = $msb.AppendLine("")
    $null = $msb.AppendLine("--- 2. Tomcat Filter/Servlet 配置审计 ---")
    $null = $msb.AppendLine("")

    __SafeExec -Label "审计Tomcat配置" -Action {
        $tomcatDirs = @()
        # 搜索常见 Tomcat 安装路径
        foreach ($tp in @("C:\Program Files\Apache Software Foundation\Tomcat*","C:\tomcat*","D:\tomcat*","D:\Program Files\Apache Software Foundation\Tomcat*")) {
            $found = Get-Item -Path $tp -Force -ErrorAction SilentlyContinue
            foreach ($f in $found) { $tomcatDirs += $f.FullName }
        }

        foreach ($td in $tomcatDirs) {
            # web.xml 审计
            $webXml = Join-Path $td "conf\web.xml"
            if (Test-Path $webXml) {
                try {
                    $wxContent = [System.IO.File]::ReadAllText($webXml, [System.Text.Encoding]::UTF8)
                    # 检查异常的 filter-mapping（所有请求都经过）
                    if ($wxContent -match '<filter-mapping>.*?<url-pattern>/\*</url-pattern>') {
                        $null = $msb.AppendLine("  [警告] $webXml : 发现全局 Filter (/*) 映射")
                        $script:__MemHorseCount++
                    }
                    # 检查异常的 servlet 注册（不常用的 servlet 名）
                    if ($wxContent -match '<servlet-name>(shell|cmd|exec|proxy|backdoor|admin|manager|upload|download|include|test)</servlet-name>') {
                        $null = $msb.AppendLine("  [警告] $webXml : 可疑 Servlet 名: $($Matches[1])")
                        $script:__MemHorseCount++
                    }
                    # 检查 Filter 类名来自非标准包
                    $filterMatches = [regex]::Matches($wxContent, '<filter-class>([^<]+)</filter-class>')
                    foreach ($fm in $filterMatches) {
                        $fclass = $fm.Groups[1].Value.Trim()
                        if ($fclass -notmatch "(org\.apache\.|javax\.|org\.springframework\.|com\.sun\.)") {
                            $null = $msb.AppendLine("  [警告] $webXml : 非标准 Filter 类: $fclass")
                            $script:__MemHorseCount++
                        }
                    }
                } catch {}
            }

            # context.xml 审计
            $contextXml = Join-Path $td "conf\context.xml"
            if (Test-Path $contextXml) {
                try {
                    $cxContent = [System.IO.File]::ReadAllText($contextXml, [System.Text.Encoding]::UTF8)
                    if ($cxContent -match '<Valve[^>]+privileged="true"') {
                        $null = $msb.AppendLine("  [警告] $contextXml : 发现 privileged Valve")
                        $script:__MemHorseCount++
                    }
                } catch {}
            }

            # 各应用的 web.xml
            $webappsDir = Join-Path $td "webapps"
            if (Test-Path $webappsDir) {
                $appWebXmls = Get-ChildItem -Path $webappsDir -Recurse -Filter "web.xml" -Force -ErrorAction SilentlyContinue
                foreach ($awx in $appWebXmls) {
                    try {
                        $awContent = [System.IO.File]::ReadAllText($awx.FullName, [System.Text.Encoding]::UTF8)
                        # 检测非标准 Listener
                        $listenerMatches = [regex]::Matches($awContent, '<listener-class>([^<]+)</listener-class>')
                        foreach ($lm in $listenerMatches) {
                            $lclass = $lm.Groups[1].Value.Trim()
                            if ($lclass -notmatch "(org\.apache\.|javax\.|org\.springframework\.|com\.sun\.|org\.hibernate\.|ch\.qos\.)") {
                                $null = $msb.AppendLine("  [警告] $($awx.FullName) : 非标准 Listener: $lclass")
                                $script:__MemHorseCount++
                            }
                        }
                    } catch {}
                    __RandomSleep 50 100
                }
            }
        }
    }

    __RandomSleep

    # ---- 3. ASP.NET HTTP Module/Handler 注入 ----
    $null = $msb.AppendLine("")
    $null = $msb.AppendLine("--- 3. ASP.NET HTTP Module 注入 ---")
    $null = $msb.AppendLine("")

    __SafeExec -Label "检查ASP.NET Module" -Action {
        # IIS 中注册的 HTTP Module
        $appcmd = "$env:SystemRoot\system32\inetsrv\appcmd.exe"
        if (Test-Path $appcmd) {
            # 列出所有 module
            $moduleOut = __RunCmd $appcmd "list modules"
            if ($moduleOut) {
                $modLines = $moduleOut -split "`n"
                foreach ($ml in $modLines) {
                    if ($ml -match 'MODULE "([^"]+)"' -and $ml -notmatch "(ManagedEngine|NativeEngine|Anonymous|Windows|Basic|Digest|Url|File|Token|Certificate|Service|Protocol|Output|Default|Static|Directory|CustomError|HttpCache|HttpLog|Request|Tracing|Rewrite|WebDAV|Cgi|FastCgi|Cors|Dynamic|WebSocket|Failed|Forms|Session|Profile|Role|UrlMap)") {
                        $null = $msb.AppendLine("  [警告] 非标准 IIS Module: $ml")
                        $script:__MemHorseCount++
                    }
                }
            }

            # 检查 web.config 中的 module 注册
            $iisPath = "$env:SystemDrive\inetpub\wwwroot"
            if (Test-Path $iisPath) {
                $webConfigs = Get-ChildItem -Path $iisPath -Recurse -Filter "web.config" -Force -ErrorAction SilentlyContinue
                foreach ($wc in $webConfigs) {
                    try {
                        $wcContent = [System.IO.File]::ReadAllText($wc.FullName, [System.Text.Encoding]::UTF8)
                        # 检测非 System.Web 的 HTTP Module
                        $moduleMatches = [regex]::Matches($wcContent, 'type="([^,]+),\s*([^"]+)"')
                        foreach ($mm in $moduleMatches) {
                            $modType = $mm.Groups[1].Value.Trim()
                            $modAssembly = $mm.Groups[2].Value.Trim()
                            if ($modType -notmatch "^System\.Web\." -and $modAssembly -notmatch "^System\.Web") {
                                $null = $msb.AppendLine("  [警告] $($wc.FullName) : 非系统 HTTP Module: $modType ($modAssembly)")
                                $script:__MemHorseCount++
                            }
                        }
                    } catch {}
                    __RandomSleep 50 100
                }
            }
        }
    }

    __RandomSleep

    # ---- 4. IIS 原生模块/Filter 检测 ----
    $null = $msb.AppendLine("")
    $null = $msb.AppendLine("--- 4. IIS 原生 Filter/Module 异常 ---")
    $null = $msb.AppendLine("")

    __SafeExec -Label "检查IIS原生模块" -Action {
        # 检查 ISAPI Filter
        $isapiFiltersKey = "HKLM:\SOFTWARE\Microsoft\InetStp\Configuration"
        if (Test-Path $isapiFiltersKey) {
            # ISAPI Filters 注册
            $filtersKey = "HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC\Parameters\Filter Dlls"
            if (Test-Path $filtersKey) {
                try {
                    $filterDlls = Get-ItemProperty -Path $filtersKey -ErrorAction SilentlyContinue
                    if ($filterDlls) {
                        $props = $filterDlls.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" }
                        foreach ($p in $props) {
                            $dllPath = $filterDlls.$($p.Name)
                            if ($dllPath -and $dllPath -notmatch "^(sfcache|sfnotify|smtpsnap|certmap|compress|md5filt|sspifilt)") {
                                $null = $msb.AppendLine("  [警告] 非系统 ISAPI Filter: $dllPath")
                                $script:__MemHorseCount++
                            }
                        }
                    }
                } catch {}
            }
        }

        # 检查 Global.asax / Application events
        $iisPath = "$env:SystemDrive\inetpub\wwwroot"
        if (Test-Path $iisPath) {
            $globalFiles = Get-ChildItem -Path $iisPath -Recurse -Filter "Global.asax" -Force -ErrorAction SilentlyContinue
            foreach ($gf in $globalFiles) {
                try {
                    $gaContent = [System.IO.File]::ReadAllText($gf.FullName, [System.Text.Encoding]::UTF8)
                    # 检测 Application_BeginRequest 等事件中的可疑代码
                    if ($gaContent -match 'void\s+Application_(BeginRequest|AuthenticateRequest|PostAuthenticateRequest|AuthorizeRequest|PreRequestHandlerExecute|PostRequestHandlerExecute|EndRequest)\s*') {
                        # 提取事件处理器内容，检查是否有异常 API 调用
                        if ($gaContent -match '(System\.Reflection|Assembly\.Load|Activator\.CreateInstance|new\s+System\.IO\.MemoryStream|Convert\.FromBase64String)') {
                            $null = $msb.AppendLine("  [警告] $($gf.FullName) : Global.asax 含反射/动态加载代码")
                            $script:__MemHorseCount++
                        }
                    }
                } catch {}
            }
        }
    }

    __RandomSleep

    # ---- 5. 可疑 .jar/.class 文件检测（不在 webapps 内但在 classpath 中） ----
    $null = $msb.AppendLine("")
    $null = $msb.AppendLine("--- 5. 可疑 classpath JAR/CLASS ---")
    $null = $msb.AppendLine("")

    __SafeExec -Label "检查classpath可疑文件" -Action {
        $suspClasspathDirs = @(
            "C:\Program Files\Common Files", "$env:ProgramData",
            "$env:TEMP", "$env:WINDIR\Temp", "$env:PUBLIC"
        )
        foreach ($scd in $suspClasspathDirs) {
            if (-not (Test-Path $scd)) { continue }
            $jars = Get-ChildItem -Path $scd -Filter "*.jar" -Force -ErrorAction SilentlyContinue
            foreach ($jar in $jars) {
                $sizeKB = [math]::Round($jar.Length / 1KB, 2)
                if ($jar.Length -lt 50000) {  # < 50KB 小型 jar 更可疑
                    $sha256Hash = __ComputeSHA256 $jar.FullName
                    $null = $msb.AppendLine("  [低] 可疑小型 JAR: $($jar.FullName) | ${sizeKB}KB | SHA256: $sha256Hash")
                    $script:__MemHorseCount++
                }
                __RandomSleep 50 100
            }
            # 扫描孤立 .class 文件
            $classFiles = Get-ChildItem -Path $scd -Filter "*.class" -Force -ErrorAction SilentlyContinue
            foreach ($cf in $classFiles) {
                $sizeKB = [math]::Round($cf.Length / 1KB, 2)
                $sha256Hash = __ComputeSHA256 $cf.FullName
                $null = $msb.AppendLine("  [低] 可疑 classpath CLASS: $($cf.FullName) | ${sizeKB}KB | SHA256: $sha256Hash")
                $script:__MemHorseCount++
                __RandomSleep 50 100
            }
        }
    }

    if ($script:__MemHorseCount -eq 0) {
        $null = $msb.AppendLine("")
        $null = $msb.AppendLine("未检测到内存马特征")
    } else {
        $null = $msb.AppendLine("")
        $null = $msb.AppendLine("!!!! 警告: $($script:__MemHorseCount) 个内存马可疑项 !!!!")
    }

    __OutFile -Content $msb.ToString() -RelativePath $memHorseFile
    __AppendSummary -Name "内存马检测" -FilePath $memHorseFile -RecordCount $script:__MemHorseCount

    __WriteProgress "=== 内存马检测模块完成 ==="
    __RandomSleep
}

# ============================================================
# 模块八：文件与注册表关键保护点
# ============================================================

function Invoke-FileSystemAndRegistryCollection {
    <#
    .SYNOPSIS
        文件系统与注册表关键项巡检（含USB设备历史、UserAssist/Shellbags GUI痕迹）
    #>

    __WriteProgress "=== 模块八：文件与注册表关键项采集开始 ==="
    __RandomSleep

    # 1) 可疑目录检查
    $suspFile = "SystemInfo\SuspiciousFiles.txt"
    $susbsb = New-Object System.Text.StringBuilder
    $null = $susbsb.AppendLine("=== 可疑目录文件检查 ===")
    $null = $susbsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $suspFileCount = 0

    $suspDirs = @(
        "$env:ProgramData",
        "$env:PUBLIC",
        "$env:TEMP",
        "$env:WINDIR\Temp",
        "$env:WINDIR\Tasks",
        "$env:WINDIR\System32\Tasks"
    )

    $suspExt = @("*.exe","*.dll","*.bat","*.ps1","*.vbs","*.js","*.cmd","*.hta","*.wsf")

    foreach ($sd in $suspDirs) {
        if (-not (Test-Path $sd)) { continue }
        $null = $susbsb.AppendLine("")
        $null = $susbsb.AppendLine("--- 目录: $sd ---")

        foreach ($ext in $suspExt) {
            __SafeExec -Label "扫描 $sd\$ext" -Action {
                $files = Get-ChildItem -Path $sd -Filter $ext -Force -ErrorAction SilentlyContinue
                foreach ($f in $files) {
                    $sizeKB = [math]::Round($f.Length / 1KB, 2)
                    $sha256Hash = __ComputeSHA256 $f.FullName
                    $null = $susbsb.AppendLine("  $($f.FullName) | 大小(KB): $sizeKB | 修改: $($f.LastWriteTime) | SHA256: $sha256Hash")
                    $suspFileCount++
                    __RandomSleep 50 150
                }
            }
        }
    }

    __OutFile -Content $susbsb.ToString() -RelativePath $suspFile
    __AppendSummary -Name "可疑目录文件" -FilePath $suspFile -RecordCount $suspFileCount

    __RandomSleep

    # 2) 注册表关键项
    $regKeyFile = "Persistence\CriticalRegistryKeys.txt"
    $rksb = New-Object System.Text.StringBuilder
    $null = $rksb.AppendLine("=== 注册表关键保护点 ===")
    $null = $rksb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $regKeyCount = 0

    # 映像劫持 (Image File Execution Options)
    $null = $rksb.AppendLine("")
    $null = $rksb.AppendLine("=== 映像劫持 (Image File Execution Options) ===")
    __SafeExec -Label "检查IFEO" -Action {
        $ifeoPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        if (Test-Path $ifeoPath) {
            $subKeys = Get-ChildItem -Path $ifeoPath -ErrorAction SilentlyContinue
            foreach ($sk in $subKeys) {
                $debugger = $null
                try {
                    $debugger = (Get-ItemProperty -Path $sk.PSPath -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
                } catch {}
                if ($debugger) {
                    $null = $rksb.AppendLine("  映像: $($sk.PSChildName) | Debugger: $debugger")
                    $regKeyCount++
                }
                __RandomSleep 100 300
            }
        } else {
            $null = $rksb.AppendLine("IFEO 路径不存在")
        }
    }

    # 32位 IFEO
    __SafeExec -Label "检查IFEO Wow6432Node" -Action {
        $ifeoPath32 = "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        if (Test-Path $ifeoPath32) {
            $subKeys32 = Get-ChildItem -Path $ifeoPath32 -ErrorAction SilentlyContinue
            foreach ($sk32 in $subKeys32) {
                $debugger32 = $null
                try {
                    $debugger32 = (Get-ItemProperty -Path $sk32.PSPath -Name "Debugger" -ErrorAction SilentlyContinue).Debugger
                } catch {}
                if ($debugger32) {
                    $null = $rksb.AppendLine("  映像(Wow64): $($sk32.PSChildName) | Debugger: $debugger32")
                    $regKeyCount++
                }
                __RandomSleep 100 300
            }
        }
    }

    # 屏幕保护程序
    $null = $rksb.AppendLine("")
    $null = $rksb.AppendLine("=== 屏幕保护程序设置 ===")
    __SafeExec -Label "检查屏幕保护程序" -Action {
        try {
            $scrPath = (Get-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "SCRNSAVE.EXE" -ErrorAction SilentlyContinue)."SCRNSAVE.EXE"
            $null = $rksb.AppendLine("屏幕保护程序: $scrPath")
            $regKeyCount++
        } catch {
            $null = $rksb.AppendLine("屏幕保护程序设置读取失败")
        }
    }

    # 其他关键注册表项
    $null = $rksb.AppendLine("")
    $null = $rksb.AppendLine("=== 其他关键注册表项 ===")
    $otherRegKeys = @(
        @{Name="Userinit"; Path="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Prop="Userinit"},
        @{Name="Shell"; Path="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Prop="Shell"},
        @{Name="System"; Path="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"; Prop="System"},
        @{Name="Taskmgr"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Prop="DisableTaskMgr"},
        @{Name="DisableRegistryTools"; Path="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Prop="DisableRegistryTools"},
        @{Name="DisableCMD"; Path="HKCU:\SOFTWARE\Policies\Microsoft\Windows\System"; Prop="DisableCMD"}
    )

    foreach ($ork in $otherRegKeys) {
        __SafeExec -Label "检查注册表 $($ork.Name)" -Action {
            try {
                $val = (Get-ItemProperty -Path $ork.Path -Name $ork.Prop -ErrorAction SilentlyContinue)."$($ork.Prop)"
                $null = $rksb.AppendLine("  $($ork.Name) ($($ork.Prop)): $val")
                $regKeyCount++
            } catch {
                $null = $rksb.AppendLine("  $($ork.Name): 读取失败")
            }
        }
        __RandomSleep 100 200
    }

    __OutFile -Content $rksb.ToString() -RelativePath $regKeyFile
    __AppendSummary -Name "注册表关键项" -FilePath $regKeyFile -RecordCount $regKeyCount

    __RandomSleep

    # 2.5) USB 设备插入历史
    $usbFile = "SystemInfo\USBDeviceHistory.txt"
    $usbSb = New-Object System.Text.StringBuilder
    $null = $usbSb.AppendLine("=== USB 设备插入历史 ===")
    $null = $usbSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__UsbDeviceCount = 0

    # USBSTOR 注册表枚举（所有已连接过的 USB 存储设备）
    $null = $usbSb.AppendLine("")
    $null = $usbSb.AppendLine("--- USBSTOR 注册表 (HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR) ---")
    $usbStorPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
    __SafeExec -Label "枚举USBSTOR注册表" -Action {
        if (Test-Path $usbStorPath) {
            $usbDevices = Get-ChildItem -Path $usbStorPath -ErrorAction SilentlyContinue
            foreach ($dev in $usbDevices) {
                $devName = $dev.PSChildName
                $null = $usbSb.AppendLine("")
                $null = $usbSb.AppendLine("设备类型: $devName")
                $devInstances = Get-ChildItem -Path $dev.PSPath -ErrorAction SilentlyContinue
                foreach ($inst in $devInstances) {
                    $script:__UsbDeviceCount++
                    $instanceId = $inst.PSChildName
                    $null = $usbSb.AppendLine("  实例ID: $instanceId")
                    # 读取 FriendlyName / DeviceDesc
                    try {
                        $friendlyName = (Get-ItemProperty -Path $inst.PSPath -Name "FriendlyName" -ErrorAction SilentlyContinue).FriendlyName
                        if ($friendlyName) { $null = $usbSb.AppendLine("  名称: $friendlyName") }
                    } catch {}
                    try {
                        $deviceDesc = (Get-ItemProperty -Path $inst.PSPath -Name "DeviceDesc" -ErrorAction SilentlyContinue).DeviceDesc
                        if ($deviceDesc) { $null = $usbSb.AppendLine("  描述: $deviceDesc") }
                    } catch {}
                    # 读取父设备信息（可能含序列号）
                    try {
                        $parentId = (Get-ItemProperty -Path $inst.PSPath -Name "ParentIdPrefix" -ErrorAction SilentlyContinue).ParentIdPrefix
                        if ($parentId) { $null = $usbSb.AppendLine("  ParentIdPrefix: $parentId") }
                    } catch {}
                    # 读取硬件ID
                    try {
                        $hwId = (Get-ItemProperty -Path $inst.PSPath -Name "HardwareID" -ErrorAction SilentlyContinue).HardwareID
                        if ($hwId) {
                            $null = $usbSb.AppendLine("  硬件ID:")
                            foreach ($hid in $hwId) { $null = $usbSb.AppendLine("    $hid") }
                        }
                    } catch {}
                    __RandomSleep 50 150
                }
            }
        } else {
            $null = $usbSb.AppendLine("USBSTOR 注册表路径不存在")
        }
    }

    # SetupAPI 设备安装日志（记录 USB 设备插入时的驱动安装信息）
    $null = $usbSb.AppendLine("")
    $null = $usbSb.AppendLine("--- SetupAPI 设备安装日志 ---")
    $setupApiLog = "$env:SystemRoot\inf\setupapi.dev.log"
    __SafeExec -Label "检查SetupAPI日志" -Action {
        if (Test-Path $setupApiLog) {
            $null = $usbSb.AppendLine("日志路径: $setupApiLog")
            $logItem = Get-Item $setupApiLog -Force -ErrorAction SilentlyContinue
            if ($logItem) {
                $sizeKB = [math]::Round($logItem.Length / 1KB, 2)
                $null = $usbSb.AppendLine("大小(KB): $sizeKB | 修改时间: $($logItem.LastWriteTime)")
            }
            # 提取最近7天内新增的记录（文件通常很大，只截取尾部）
            $tailLines = __RunCmd "powershell.exe" "-NoProfile -Command `"Get-Content '$setupApiLog' -Tail 500 -ErrorAction SilentlyContinue`"" 15000
            if ($tailLines -and $tailLines -notmatch "^\[ERROR\]" -and $tailLines -notmatch "^\[TIMEOUT\]") {
                $null = $usbSb.AppendLine("--- 最近 500 行 ---")
                $null = $usbSb.AppendLine($tailLines)
            } else {
                $null = $usbSb.AppendLine("SetupAPI 日志读取失败或为空")
            }
        } else {
            $null = $usbSb.AppendLine("SetupAPI 日志不存在: $setupApiLog")
        }
    }

    __OutFile -Content $usbSb.ToString() -RelativePath $usbFile
    __AppendSummary -Name "USB设备历史" -FilePath $usbFile -RecordCount $script:__UsbDeviceCount

    __RandomSleep

    # 2.6) UserAssist / Shellbags GUI 操作痕迹
    $uaFile = "SystemInfo\UserAssistShellbags.txt"
    $uaSb = New-Object System.Text.StringBuilder
    $null = $uaSb.AppendLine("=== UserAssist / Shellbags GUI 操作痕迹 ===")
    $null = $uaSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__UaEntryCount = 0

    # UserAssist — 记录用户通过 GUI 启动的程序及执行次数
    $null = $uaSb.AppendLine("")
    $null = $uaSb.AppendLine("--- UserAssist (GUI 程序执行记录) ---")
    $uaGuids = @(
        "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}",  # 执行文件
        "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"   # 快捷方式
    )
    __SafeExec -Label "枚举UserAssist" -Action {
        foreach ($uaGuid in $uaGuids) {
            $uaPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\$uaGuid\Count"
            if (Test-Path $uaPath) {
                $null = $uaSb.AppendLine("GUID: $uaGuid")
                $uaValues = Get-ItemProperty -Path $uaPath -ErrorAction SilentlyContinue
                if ($uaValues) {
                    $uaProps = $uaValues.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' }
                    foreach ($prop in $uaProps) {
                        $script:__UaEntryCount++
                        # ROT13 解码名称（UserAssist 存储的是 ROT13 编码的程序路径）
                        $decodedName = $prop.Name
                        try {
                            $rot13Name = ""
                            foreach ($ch in $prop.Name.ToCharArray()) {
                                $asc = [int]$ch
                                if ($asc -ge 65 -and $asc -le 90) {
                                    $rot13Name += [char]((($asc - 65 + 13) % 26) + 65)
                                } elseif ($asc -ge 97 -and $asc -le 122) {
                                    $rot13Name += [char]((($asc - 97 + 13) % 26) + 97)
                                } else {
                                    $rot13Name += $ch
                                }
                            }
                            $decodedName = $rot13Name
                        } catch {}
                        $runCount = $prop.Value
                        $null = $uaSb.AppendLine("  $decodedName | 运行次数: $runCount")
                    }
                }
            } else {
                $null = $uaSb.AppendLine("GUID: $uaGuid — 路径不存在")
            }
        }
    }

    # Shellbags — 记录用户访问过的文件夹视图设置（可推断浏览行为）
    $null = $uaSb.AppendLine("")
    $null = $uaSb.AppendLine("--- Shellbags (文件夹访问痕迹) ---")
    $shellbagPaths = @(
        "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
        "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags",
        "HKCU:\Software\Microsoft\Windows\Shell\BagMRU",
        "HKCU:\Software\Microsoft\Windows\Shell\Bags"
    )
    __SafeExec -Label "枚举Shellbags" -Action {
        foreach ($sbp in $shellbagPaths) {
            $null = $uaSb.AppendLine("路径: $sbp")
            if (Test-Path $sbp) {
                # 枚举子键数量（完整内容需要离线解析工具如 ShellBags Explorer）
                $subKeys = Get-ChildItem -Path $sbp -Recurse -ErrorAction SilentlyContinue
                if ($subKeys) {
                    $keyCount = ($subKeys | Measure-Object).Count
                    $script:__UaEntryCount += $keyCount
                    $null = $uaSb.AppendLine("  子键总数: $keyCount")
                    # 输出前 30 个子键名称作为采样
                    $sampled = $subKeys | Select-Object -First 30
                    foreach ($sk in $sampled) {
                        $null = $uaSb.AppendLine("  $($sk.PSChildName)")
                    }
                    if ($keyCount -gt 30) {
                        $null = $uaSb.AppendLine("  ... (共 $keyCount 项，仅展示前 30 项)")
                    }
                } else {
                    $null = $uaSb.AppendLine("  无子键")
                }
            } else {
                $null = $uaSb.AppendLine("  路径不存在")
            }
        }
    }

    __OutFile -Content $uaSb.ToString() -RelativePath $uaFile
    __AppendSummary -Name "UserAssist/Shellbags" -FilePath $uaFile -RecordCount $script:__UaEntryCount

    __RandomSleep

    # 3) 近期 dump 文件
    $dumpFile = "SystemInfo\RecentDumpFiles.txt"
    $dmpsb = New-Object System.Text.StringBuilder
    $null = $dmpsb.AppendLine("=== 近期 dump 文件 ===")
    $null = $dmpsb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $dmpsb.AppendLine("")
    $script:__DumpCount = 0

    $dumpScanDate = (Get-Date).AddDays(-7)
    $dumpSearchPaths = @(
        "$env:SystemRoot",
        "$env:ProgramData",
        "$env:USERPROFILE"
    )
    # 搜索所有用户 Profile 目录
    __SafeExec -Label "枚举用户Profile目录" -Action {
        try {
            $userDirs = Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue
            foreach ($ud in $userDirs) {
                $dumpSearchPaths += $ud.FullName
            }
        } catch {}
    }

    $dumpExt = @("*.dmp", "*.dump")
    foreach ($dsp in $dumpSearchPaths) {
        if (-not (Test-Path $dsp)) { continue }
        foreach ($dext in $dumpExt) {
            __SafeExec -Label "搜索dump文件 $dsp\$dext" -Action {
                $foundDumps = Get-ChildItem -Path $dsp -Filter $dext -Recurse -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge $dumpScanDate -or $_.CreationTime -ge $dumpScanDate }
                foreach ($fd in $foundDumps) {
                    $sizeMB = [math]::Round($fd.Length / 1MB, 2)
                    $null = $dmpsb.AppendLine("文件: $($fd.FullName) | 大小(MB): $sizeMB | 修改: $($fd.LastWriteTime) | 创建: $($fd.CreationTime)")
                    $script:__DumpCount++
                    __RandomSleep 50 150
                }
            }
        }
    }

    if ($script:__DumpCount -eq 0) {
        $null = $dmpsb.AppendLine("近7天未发现 .dmp/.dump 文件")
    }

    __OutFile -Content $dmpsb.ToString() -RelativePath $dumpFile
    __AppendSummary -Name "近期dump文件" -FilePath $dumpFile -RecordCount $script:__DumpCount

    __RandomSleep

    # 4) LSA 保护状态 & Wdigest 凭据缓存状态
    $lsaFile = "SystemInfo\LSAProtectionStatus.txt"
    $lsasb = New-Object System.Text.StringBuilder
    $null = $lsasb.AppendLine("=== LSA 保护状态 & Wdigest 凭据缓存 ===")
    $null = $lsasb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $lsasb.AppendLine("")

    # LSA RunAsPPL
    $null = $lsasb.AppendLine("--- LSA Protected Process Light (RunAsPPL) ---")
    __SafeExec -Label "检查LSA RunAsPPL" -Action {
        $lsaRegPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
        if (Test-Path $lsaRegPath) {
            $runAsPPL = $null
            try {
                $runAsPPL = (Get-ItemProperty -Path $lsaRegPath -Name "RunAsPPL" -ErrorAction SilentlyContinue).RunAsPPL
            } catch {}
            if ($runAsPPL -eq 1) {
                $null = $lsasb.AppendLine("RunAsPPL = $runAsPPL (LSA Protected - Mimikatz 无法直接读取 lsass)")
            } elseif ($runAsPPL -eq 0) {
                $null = $lsasb.AppendLine("RunAsPPL = $runAsPPL (LSA 未保护 - Mimikatz 可读取 lsass)")
            } else {
                $null = $lsasb.AppendLine("RunAsPPL = (未设置或不存在) - LSA 未保护（Mimikatz 可读取 lsass）")
            }
        } else {
            $null = $lsasb.AppendLine("LSA 注册表路径不存在")
        }
    }

    # Wdigest UseLogonCredential
    $null = $lsasb.AppendLine("")
    $null = $lsasb.AppendLine("--- Wdigest 凭据缓存 (UseLogonCredential) ---")
    __SafeExec -Label "检查Wdigest UseLogonCredential" -Action {
        $wdigestPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
        if (Test-Path $wdigestPath) {
            $useLogonCred = $null
            try {
                $useLogonCred = (Get-ItemProperty -Path $wdigestPath -Name "UseLogonCredential" -ErrorAction SilentlyContinue).UseLogonCredential
            } catch {}
            if ($useLogonCred -eq 1) {
                $null = $lsasb.AppendLine("UseLogonCredential = $useLogonCred (明文凭据缓存在内存中 - Mimikatz 可直接抓明文密码)")
            } elseif ($useLogonCred -eq 0) {
                $null = $lsasb.AppendLine("UseLogonCredential = $useLogonCred (未缓存明文凭据 - Win10+ 默认安全)")
            } else {
                $null = $lsasb.AppendLine("UseLogonCredential = (未设置或不存在) - 未缓存明文凭据（Win10+ 默认安全）")
            }
        } else {
            $null = $lsasb.AppendLine("WDigest 注册表路径不存在")
        }
    }

    __OutFile -Content $lsasb.ToString() -RelativePath $lsaFile
    __AppendSummary -Name "LSA保护与Wdigest状态" -FilePath $lsaFile -RecordCount "N/A"

    __WriteProgress "=== 模块八：文件与注册表关键项采集完成 ==="
    __RandomSleep
}

# ============================================================
# VSS 快照与 Raw Copy 函数
# ============================================================

$script:__VssShadowId = $null
$script:__VssShadowPath = $null

function __CreateVssSnapshot {
    <#
    .SYNOPSIS
        创建 VSS 快照（Volume Shadow Copy Service）
    .DESCRIPTION
        使用 vssadmin create shadow 创建 C 盘的 VSS 快照
        返回快照路径（如 \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1）
    #>
    param(
        [string]$DriveLetter = "C:"
    )

    __WriteProgress "正在创建 VSS 快照: $DriveLetter"
    __WriteHost "创建 VSS 快照..." -Color "DarkCyan" -Level 2

    # 检查是否已有快照
    $existingShadows = __RunCmd "vssadmin.exe" "list shadows" 30000
    if ($existingShadows -match "HarddiskVolumeShadowCopy(\d+)") {
        # 使用现有快照
        $shadowNum = $Matches[1]
        $script:__VssShadowPath = "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy$shadowNum"
        __WriteProgress "使用现有 VSS 快照: $($script:__VssShadowPath)"
        __WriteHost "  使用现有 VSS 快照: $($script:__VssShadowPath)" -Color "Green" -Level 2
        return $true
    }

    # 创建新快照
    $createResult = __RunCmd "vssadmin.exe" "create shadow /for=$DriveLetter" 120000
    if ($createResult -match "成功创建" -or $createResult -match "Successfully created" -or $createResult -match "Shadow Copy ID") {
        # 获取新创建的快照路径
        $listResult = __RunCmd "vssadmin.exe" "list shadows" 30000
        if ($listResult -match "HarddiskVolumeShadowCopy(\d+)") {
            $shadowNum = $Matches[1]
            $script:__VssShadowPath = "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy$shadowNum"
            __WriteProgress "VSS 快照创建成功: $($script:__VssShadowPath)"
            __WriteHost "  VSS 快照创建成功: $($script:__VssShadowPath)" -Color "Green" -Level 2
            return $true
        }
    }

    __WriteProgress "[WARN] VSS 快照创建失败: $createResult"
    __WriteHost "  VSS 快照创建失败（需要管理员权限）" -Color "Yellow" -Level 2
    return $false
}

function __ReadFromVss {
    <#
    .SYNOPSIS
        从 VSS 快照读取文件（绕过文件锁和可能的 Hook）
    .DESCRIPTION
        优先从 VSS 快照读取，失败时降级到直接读取
    #>
    param(
        [string]$OriginalPath,
        [string]$Description = ""
    )

    # 如果有 VSS 快照，优先从快照读取
    if ($script:__VssShadowPath) {
        $vssPath = $OriginalPath -replace "^([A-Za-z]):", "$($script:__VssShadowPath)\`$1"
        if (Test-Path $vssPath) {
            __WriteProgress "从 VSS 读取: $Description ($vssPath)"
            return $vssPath
        }
    }

    # 降级到直接读取
    if (Test-Path $OriginalPath) {
        __WriteProgress "降级直接读取: $Description ($OriginalPath)"
        return $OriginalPath
    }

    __WriteProgress "[WARN] 文件不存在: $Description ($OriginalPath)"
    return $null
}

function __RawCopyFile {
    <#
    .SYNOPSIS
        Raw Copy 文件（绕过文件锁）
    .DESCRIPTION
        优先使用 robocopy /b（需要 SeBackupPrivilege），降级到直接复制
    #>
    param(
        [string]$SourcePath,
        [string]$DestPath,
        [string]$Description = ""
    )

    __SafeExec -Label "RawCopy: $Description" -Action {
        # 方法1: 使用 VSS 路径复制
        if ($script:__VssShadowPath) {
            $vssPath = $SourcePath -replace "^([A-Za-z]):", "$($script:__VssShadowPath)\`$1"
            if (Test-Path $vssPath) {
                try {
                    Copy-Item -Path $vssPath -Destination $DestPath -Force -ErrorAction Stop
                    __WriteProgress "VSS Raw Copy 成功: $Description"
                    return
                } catch {}
            }
        }

        # 方法2: 使用 robocopy /b
        $sourceDir = Split-Path $SourcePath -Parent
        $sourceFile = Split-Path $SourcePath -Leaf
        $destDir = Split-Path $DestPath -Parent
        $robocopyResult = __RunCmd "robocopy.exe" "`"$sourceDir`" `"$destDir`" `"$sourceFile`" /b /r:1 /w:1" 60000
        if (Test-Path $DestPath) {
            __WriteProgress "robocopy /b 成功: $Description"
            return
        }

        # 方法3: 直接复制
        try {
            Copy-Item -Path $SourcePath -Destination $DestPath -Force -ErrorAction Stop
            __WriteProgress "直接复制成功: $Description"
        } catch {
            __WriteProgress "[WARN] 所有复制方式失败: $Description - $($_.Exception.Message)"
        }
    }
}

# ============================================================
# 内存取证接口
# ============================================================

$script:__MemoryTools = @{}

function __DetectMemoryTools {
    <#
    .SYNOPSIS
        自动检测内存转储工具是否存在
    .DESCRIPTION
        检测 winpmem/DumpIt/Magnet RAM Capture
        结果存储在 $script:__MemoryTools 中
    #>

    __WriteProgress "=== 内存取证工具检测 ==="

    $tools = @(
        @{Name="winpmem"; Paths=@("winpmem.exe", "$env:SystemRoot\winpmem.exe", "$env:TEMP\winpmem.exe", "$env:SystemRoot\System32\winpmem.exe")},
        @{Name="DumpIt"; Paths=@("DumpIt.exe", "$env:SystemRoot\DumpIt.exe", "$env:TEMP\DumpIt.exe", "$env:USERPROFILE\Desktop\DumpIt.exe")},
        @{Name="MagnetRAMCapture"; Paths=@("MagnetRAMCapture.exe", "$env:SystemRoot\MagnetRAMCapture.exe", "$env:TEMP\MagnetRAMCapture.exe", "$env:USERPROFILE\Desktop\MagnetRAMCapture.exe")}
    )

    # 也搜索 PATH 环境变量
    $envPaths = ($env:PATH -split ";" | Where-Object { $_.Length -gt 0 })

    foreach ($tool in $tools) {
        $found = $false
        $foundPath = ""

        foreach ($tp in $tool.Paths) {
            if (Test-Path $tp) {
                $found = $true
                $foundPath = $tp
                break
            }
        }

        # 搜索 PATH
        if (-not $found) {
            foreach ($ep in $envPaths) {
                $candidate = Join-Path $ep $tool.Paths[0]
                if (Test-Path $candidate) {
                    $found = $true
                    $foundPath = $candidate
                    break
                }
            }
        }

        $script:__MemoryTools[$tool.Name] = @{
            Found = $found
            Path = $foundPath
        }

        if ($found) {
            __WriteProgress "检测到内存工具: $($tool.Name) -> $foundPath"
        }
    }

    # 输出检测结果到诊断文件
    $diagFile = "Diagnostics\MemoryToolsDetection.txt"
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine("=== 内存取证工具检测 ===")
    $null = $sb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $sb.AppendLine("")

    $foundCount = 0
    foreach ($toolName in $script:__MemoryTools.Keys) {
        $toolInfo = $script:__MemoryTools[$toolName]
        if ($toolInfo.Found) {
            $null = $sb.AppendLine("[+] $toolName : $($toolInfo.Path)")
            $foundCount++
        } else {
            $null = $sb.AppendLine("[-] $toolName : 未检测到")
        }
    }

    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("检测到 $foundCount 个内存转储工具")
    if ($foundCount -eq 0) {
        $null = $sb.AppendLine("")
        $null = $sb.AppendLine("[建议] 放置以下工具之一到系统路径以启用内存转储:")
        $null = $sb.AppendLine("  - winpmem: https://github.com/Velocidex/WinPmem")
        $null = $sb.AppendLine("  - DumpIt: https://www.comae.com/")
        $null = $sb.AppendLine("  - Magnet RAM Capture: https://www.magnetforensics.com/")
    }

    __OutFile -Content $sb.ToString() -RelativePath $diagFile
    __AppendSummary -Name "内存工具检测" -FilePath $diagFile -RecordCount "$foundCount 个工具"

    return $foundCount
}

function __InvokeMemoryCapture {
    <#
    .SYNOPSIS
        执行内存转储
    .DESCRIPTION
        使用检测到的内存转储工具执行内存转储
        默认需用户确认，-AutoMemoryDump 参数可自动执行
    #>

    # 检查是否有可用工具
    $availableTool = $null
    $availablePath = ""
    foreach ($toolName in @("winpmem", "MagnetRAMCapture", "DumpIt")) {
        if ($script:__MemoryTools.ContainsKey($toolName) -and $script:__MemoryTools[$toolName].Found) {
            $availableTool = $toolName
            $availablePath = $script:__MemoryTools[$toolName].Path
            break
        }
    }

    if (-not $availableTool) {
        __WriteProgress "未检测到内存转储工具，跳过内存取证"
        return
    }

    __WriteHost "检测到内存转储工具: $availableTool ($availablePath)" -Color "Cyan" -Level 2

    # 检查是否自动执行
    if (-not $script:__AutoMemoryDump) {
        __WriteHost "  使用 -AutoMemoryDump 参数可自动执行内存转储" -Color "DarkGray" -Level 2
        __WriteProgress "内存转储需要 -AutoMemoryDump 参数，跳过"
        return
    }

    # 确认执行
    __WriteHost "  正在执行内存转储（可能需要几分钟，文件较大）..." -Color "Yellow" -Level 2
    __WriteProgress "开始内存转储: $availableTool"

    # 创建内存转储目录
    $memDumpDir = Join-Path $script:__WorkRoot "MemoryDump"
    if (-not (Test-Path $memDumpDir)) {
        New-Item -ItemType Directory -Path $memDumpDir -Force -ErrorAction SilentlyContinue | Out-Null
    }

    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $dumpFile = ""

    __SafeExec -Label "内存转储: $availableTool" -Action {
        switch ($availableTool) {
            "winpmem" {
                $dumpFile = Join-Path $memDumpDir "memory_$timestamp.raw"
                $result = __RunCmd $availablePath $dumpFile 600000  # 10分钟超时
                __WriteProgress "winpmem 结果: $result"
            }
            "MagnetRAMCapture" {
                $dumpFile = Join-Path $memDumpDir "memory_$timestamp.raw"
                $result = __RunCmd $availablePath "/accepteula /go /silent /output `"$dumpFile`"" 600000
                __WriteProgress "MagnetRAMCapture 结果: $result"
            }
            "DumpIt" {
                $dumpFile = Join-Path $memDumpDir "memory_$timestamp.dmp"
                # DumpIt 默认输出到当前目录，需要切换
                $origDir = Get-Location
                Set-Location $memDumpDir
                $result = __RunCmd $availablePath "/accepteula /q" 600000
                Set-Location $origDir
                __WriteProgress "DumpIt 结果: $result"
            }
        }
    }

    # 验证转储文件
    if ($dumpFile -and (Test-Path $dumpFile)) {
        $dumpItem = Get-Item $dumpFile -Force -ErrorAction SilentlyContinue
        if ($dumpItem -and $dumpItem.Length -gt 1MB) {
            $sizeMB = [math]::Round($dumpItem.Length / 1MB, 2)
            $hash = __ComputeSHA256 $dumpFile
            __WriteHost "  内存转储完成: $dumpFile ($sizeMB MB)" -Color "Green" -Level 2
            __WriteHost "  SHA256: $hash" -Color "Green" -Level 2
            __WriteProgress "内存转储成功: $dumpFile ($sizeMB MB, SHA256: $hash)"
        } else {
            __WriteHost "  内存转储文件异常（可能权限不足）" -Color "Yellow" -Level 2
            __WriteProgress "[WARN] 内存转储文件异常: $dumpFile"
        }
    } else {
        __WriteHost "  内存转储失败（文件未生成）" -Color "Red" -Level 2
        __WriteProgress "[WARN] 内存转储失败: 文件未生成"
    }
}

# ============================================================
# 模块九：取证增强采集
# ============================================================

function Invoke-ForensicEnhancementCollection {
    <#
    .SYNOPSIS
        取证增强采集：$MFT、Prefetch、Amcache/Shimcache、注册表Hive、JumpList、LNK、SRUM、USN Journal、内存转储
    #>

    __WriteProgress "=== 模块九：取证增强采集开始 ==="
    __RandomSleep

    # 0) 创建 VSS 快照（管理员权限下）
    if (__IsAdmin -or __IsSystem) {
        __CreateVssSnapshot -DriveLetter "C:"
    } else {
        __WriteProgress "非管理员权限，跳过 VSS 快照创建"
    }

    # 1) 采集 $MFT 信息（E2）
    $mftFile = "SystemInfo\MFTInfo.txt"
    $mftSb = New-Object System.Text.StringBuilder
    $null = $mftSb.AppendLine("=== NTFS $MFT 信息 ===")
    $null = $mftSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")

    # 0) 先用 fsutil fsinfo drives 枚举所有卷
    $null = $mftSb.AppendLine("")
    $null = $mftSb.AppendLine("--- 所有卷列表 (fsutil fsinfo drives) ---")
    __SafeExec -Label "枚举所有卷" -Action {
        $allDrivesOutput = __RunCmd "fsutil.exe" "fsinfo drives" 15000
        if ($allDrivesOutput -and $allDrivesOutput -notmatch "^\[ERROR\]" -and $allDrivesOutput -notmatch "^\[TIMEOUT\]") {
            $null = $mftSb.AppendLine($allDrivesOutput)
            # 从输出中提取驱动器号供后续 ntfsinfo 使用
            if ($allDrivesOutput -match "驱动器:?\s*([A-Za-z:\\ ,]+)") {
                $script:__AllDriveLetters = $Matches[1] -replace '\\\\','' -replace ' ',''
            }
        } else {
            $null = $mftSb.AppendLine("fsutil fsinfo drives 执行失败: $allDrivesOutput")
        }
    }

    # 枚举所有固定磁盘分区并获取 NTFS 详细信息
    __SafeExec -Label "采集NTFS信息" -Action {
        # 优先使用 fsutil 枚举的驱动器，回退到 WMI
        $driveList = @()
        if ($script:__AllDriveLetters) {
            $driveList = $script:__AllDriveLetters -split ',' | Where-Object { $_ -match '^[A-Za-z]:$' } | ForEach-Object { $_.Trim() }
        }
        if ($driveList.Count -eq 0) {
            $volumes = Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue
            foreach ($vol in $volumes) {
                $driveList += $vol.DeviceID
            }
        }
        $driveList = $driveList | Select-Object -Unique
        foreach ($drive in $driveList) {
            $null = $mftSb.AppendLine("")
            $null = $mftSb.AppendLine("--- 卷: $drive ---")
            $ntfsInfo = __RunCmd "fsutil.exe" "fsinfo ntfsinfo $drive" 30000
            if ($ntfsInfo -and $ntfsInfo -notmatch "^\[ERROR\]" -and $ntfsInfo -notmatch "^\[TIMEOUT\]") {
                $null = $mftSb.AppendLine($ntfsInfo)
            } else {
                $null = $mftSb.AppendLine("NTFS信息获取失败: $ntfsInfo")
            }
            __RandomSleep
        }
    }

    __OutFile -Content $mftSb.ToString() -RelativePath $mftFile
    __AppendSummary -Name "NTFS/MFT信息" -FilePath $mftFile -RecordCount "N/A"
    __RandomSleep

    # 2) Prefetch 深度解析（E5）— 解析 .pf 二进制结构
    $prefetchFile = "SystemInfo\PrefetchAnalysis.txt"
    $pfSb = New-Object System.Text.StringBuilder
    $null = $pfSb.AppendLine("=== Prefetch 深度解析 ===")
    $null = $pfSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__PfCount = 0

    $prefetchDir = "$env:SystemRoot\Prefetch"
    if (Test-Path $prefetchDir) {
        __SafeExec -Label "Prefetch深度解析" -Action {
            $pfItems = Get-ChildItem -Path $prefetchDir -Filter "*.pf" -Force -ErrorAction SilentlyContinue
            $null = $pfSb.AppendLine("")
            $null = $pfSb.AppendLine("--- 文件列表 ---")
            $null = $pfSb.AppendLine("文件名`t大小(Bytes)`t修改时间")
            foreach ($pfi in $pfItems) {
                $null = $pfSb.AppendLine("$($pfi.Name)`t$($pfi.Length)`t$($pfi.LastWriteTime)")
                $script:__PfCount++
            }

            # 深度解析每个 .pf 文件
            $null = $pfSb.AppendLine("")
            $null = $pfSb.AppendLine("--- 详细解析 ---")
            foreach ($pfi in $pfItems) {
                __SafeExec -Label "解析 Prefetch: $($pfi.Name)" -Action {
                    $rawBytes = [System.IO.File]::ReadAllBytes($pfi.FullName)
                    if ($rawBytes.Length -lt 84) { return }

                    # Prefetch 文件格式解析（Windows Vista/7/8/10/11）
                    # 偏移 0x00: 版本标识 (0x11=WinXP, 0x17=WinVista/7, 0x1A=Win8+, 0x1E=Win10+)
                    $version = [BitConverter]::ToUInt32($rawBytes, 0)

                    # 偏移 0x04: 文件大小
                    $fileSize = [BitConverter]::ToUInt32($rawBytes, 4)

                    # 偏移 0x0C-0x3F: 预取文件名（UTF-16LE，60字节）
                    $fileNameRaw = [System.Text.Encoding]::Unicode.GetString($rawBytes, 0x0C, 60)
                    $pfFileName = $fileNameRaw.TrimEnd("`0")

                    # 执行次数（不同版本偏移不同）
                    $runCount = 0
                    $lastRunTime = ""
                    if ($version -eq 0x17) {
                        # Vista/7: 执行次数在 0x90，最后运行时间在 0x78（FILETIME）
                        if ($rawBytes.Length -ge 0x94) {
                            $runCount = [BitConverter]::ToUInt32($rawBytes, 0x90)
                            $ft = [BitConverter]::ToInt64($rawBytes, 0x78)
                            if ($ft -gt 0) {
                                try {
                                    $dt = [DateTime]::FromFileTimeUtc($ft)
                                    $lastRunTime = $dt.ToString("yyyy-MM-dd HH:mm:ss")
                                } catch {}
                            }
                        }
                    } elseif ($version -ge 0x1A) {
                        # Win8+: 执行次数在 0xD0（多个运行时间，取第一个）
                        if ($rawBytes.Length -ge 0xD4) {
                            $runCount = [BitConverter]::ToUInt32($rawBytes, 0xD0)
                            # 最后运行时间在 0x80（8个FILETIME，取第一个非零的）
                            for ($rt = 0; $rt -lt 8; $rt++) {
                                $ftOffset = 0x80 + ($rt * 8)
                                if ($ftOffset + 8 -le $rawBytes.Length) {
                                    $ft = [BitConverter]::ToInt64($rawBytes, $ftOffset)
                                    if ($ft -gt 0) {
                                        try {
                                            $dt = [DateTime]::FromFileTimeUtc($ft)
                                            $lastRunTime = $dt.ToString("yyyy-MM-dd HH:mm:ss")
                                        } catch {}
                                        break
                                    }
                                }
                            }
                        }
                    } else {
                        # XP: 执行次数在 0x90
                        if ($rawBytes.Length -ge 0x94) {
                            $runCount = [BitConverter]::ToUInt32($rawBytes, 0x90)
                        }
                    }

                    # 提取依赖文件列表（DLL/驱动）
                    $depFiles = @()
                    if ($version -eq 0x17 -and $rawBytes.Length -ge 0x110) {
                        # Vista/7: 文件名数组偏移在 0x10C，数量在 0x108
                        $fileNameSectionSize = [BitConverter]::ToUInt32($rawBytes, 0x64)
                        $fileNameSectionOffset = [BitConverter]::ToUInt32($rawBytes, 0x68)
                        $fileNameCount = [BitConverter]::ToUInt32($rawBytes, 0x6C)
                        if ($fileNameSectionOffset -gt 0 -and $fileNameSectionSize -gt 0 -and $fileNameCount -gt 0 -and $fileNameCount -lt 500) {
                            $sectionEnd = [Math]::Min($fileNameSectionOffset + $fileNameSectionSize, $rawBytes.Length)
                            $nameBytes = New-Object byte[] ($sectionEnd - $fileNameSectionOffset)
                            [Array]::Copy($rawBytes, $fileNameSectionOffset, $nameBytes, 0, $nameBytes.Length)
                            $nameStr = [System.Text.Encoding]::Unicode.GetString($nameBytes)
                            $depFiles = ($nameStr -split "`0" | Where-Object { $_.Length -gt 2 -and $_ -match "\\." })
                        }
                    } elseif ($version -ge 0x1A -and $rawBytes.Length -ge 0x110) {
                        # Win8+: 文件名数组偏移在 0x10C，数量在 0x108
                        $fileNameSectionSize = [BitConverter]::ToUInt32($rawBytes, 0x64)
                        $fileNameSectionOffset = [BitConverter]::ToUInt32($rawBytes, 0x68)
                        $fileNameCount = [BitConverter]::ToUInt32($rawBytes, 0x6C)
                        if ($fileNameSectionOffset -gt 0 -and $fileNameSectionSize -gt 0 -and $fileNameCount -gt 0 -and $fileNameCount -lt 500) {
                            $sectionEnd = [Math]::Min($fileNameSectionOffset + $fileNameSectionSize, $rawBytes.Length)
                            $nameBytes = New-Object byte[] ($sectionEnd - $fileNameSectionOffset)
                            [Array]::Copy($rawBytes, $fileNameSectionOffset, $nameBytes, 0, $nameBytes.Length)
                            $nameStr = [System.Text.Encoding]::Unicode.GetString($nameBytes)
                            $depFiles = ($nameStr -split "`0" | Where-Object { $_.Length -gt 2 -and $_ -match "\\." })
                        }
                    }

                    $null = $pfSb.AppendLine("")
                    $null = $pfSb.AppendLine("文件: $($pfi.Name)")
                    $null = $pfSb.AppendLine("  版本: 0x$($version.ToString('X2'))")
                    $null = $pfSb.AppendLine("  预取程序: $pfFileName")
                    $null = $pfSb.AppendLine("  执行次数: $runCount")
                    $null = $pfSb.AppendLine("  最后运行: $lastRunTime")
                    $null = $pfSb.AppendLine("  文件大小: $($pfi.Length) Bytes")
                    if ($depFiles.Count -gt 0) {
                        $null = $pfSb.AppendLine("  依赖文件数: $($depFiles.Count)")
                        # 只输出前 20 个依赖文件
                        $showDeps = $depFiles | Select-Object -First 20
                        foreach ($dep in $showDeps) {
                            $null = $pfSb.AppendLine("    - $dep")
                        }
                        if ($depFiles.Count -gt 20) {
                            $null = $pfSb.AppendLine("    ... (共 $($depFiles.Count) 个，仅展示前 20 个)")
                        }
                    }
                    $null = $pfSb.AppendLine("  SHA256: $(__ComputeSHA256 $pfi.FullName)")
                }
                __RandomSleep 50 100
            }
        }
    } else {
        $null = $pfSb.AppendLine("Prefetch 目录不存在或无权限访问: $prefetchDir")
    }

    __OutFile -Content $pfSb.ToString() -RelativePath $prefetchFile
    __AppendSummary -Name "Prefetch深度解析" -FilePath $prefetchFile -RecordCount $script:__PfCount
    __RandomSleep

    # 3) 采集 Amcache / Shimcache（E6）
    $amcacheFile = "SystemInfo\AmcacheShimcache.txt"
    $acSb = New-Object System.Text.StringBuilder
    $null = $acSb.AppendLine("=== Amcache / Shimcache ===")
    $null = $acSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")

    # Amcache.hve
    $null = $acSb.AppendLine("")
    $null = $acSb.AppendLine("--- Amcache.hve ---")
    $amcachePath = "$env:SystemRoot\AppCompat\Programs\Amcache.hve"
    if (Test-Path $amcachePath) {
        __SafeExec -Label "检查Amcache.hve" -Action {
            $amcacheItem = Get-Item $amcachePath -Force -ErrorAction SilentlyContinue
            if ($amcacheItem) {
                $sizeKB = [math]::Round($amcacheItem.Length / 1KB, 2)
                $null = $acSb.AppendLine("路径: $amcachePath")
                $null = $acSb.AppendLine("大小(KB): $sizeKB")
                $null = $acSb.AppendLine("修改时间: $($amcacheItem.LastWriteTime)")
                $null = $acSb.AppendLine("创建时间: $($amcacheItem.CreationTime)")
                $sha256Hash = __ComputeSHA256 $amcachePath
                $null = $acSb.AppendLine("SHA256: $sha256Hash")

                # 复制 Amcache.hve 到工作目录（优先使用 VSS + Raw Copy）
                $amcacheDest = Join-Path $script:__WorkRoot "SystemInfo\Amcache.hve"
                __RawCopyFile -SourcePath $amcachePath -DestPath $amcacheDest -Description "Amcache.hve"
                if (Test-Path $amcacheDest) {
                    $null = $acSb.AppendLine("Amcache.hve 已复制到工作目录")
                } else {
                    $null = $acSb.AppendLine("Amcache.hve 复制失败(文件可能被锁定)")
                }
            }
        }
    } else {
        $null = $acSb.AppendLine("Amcache.hve 不存在: $amcachePath")
    }

    # Shimcache (AppCompatCache)
    $null = $acSb.AppendLine("")
    $null = $acSb.AppendLine("--- Shimcache (AppCompatCache) ---")
    __SafeExec -Label "读取Shimcache" -Action {
        $shimcachePath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
        if (Test-Path $shimcachePath) {
            try {
                $appCompatData = (Get-ItemProperty -Path $shimcachePath -Name "AppCompatCache" -ErrorAction SilentlyContinue).AppCompatCache
                if ($appCompatData) {
                    $shimcacheDest = Join-Path $script:__WorkRoot "SystemInfo\Shimcache.bin"
                    [System.IO.File]::WriteAllBytes($shimcacheDest, $appCompatData)
                    $sizeKB = [math]::Round($appCompatData.Length / 1KB, 2)
                    $null = $acSb.AppendLine("Shimcache 数据已导出: $shimcacheDest")
                    $null = $acSb.AppendLine("大小(KB): $sizeKB")
                    $sha256Hash = __ComputeSHA256 $shimcacheDest
                    $null = $acSb.AppendLine("SHA256: $sha256Hash")
                } else {
                    $null = $acSb.AppendLine("AppCompatCache 数据为空或不存在")
                }
            } catch {
                $null = $acSb.AppendLine("Shimcache 读取失败: $($_.Exception.Message)")
            }
        } else {
            $null = $acSb.AppendLine("AppCompatCache 注册表路径不存在")
        }
    }

    __OutFile -Content $acSb.ToString() -RelativePath $amcacheFile
    __AppendSummary -Name "Amcache/Shimcache" -FilePath $amcacheFile -RecordCount "N/A"
    __RandomSleep

    # 4) 导出注册表 Hive（E7）
    $regHiveFile = "SystemInfo\RegistryHiveExport.txt"
    $rhSb = New-Object System.Text.StringBuilder
    $null = $rhSb.AppendLine("=== 注册表 Hive 导出 ===")
    $null = $rhSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")

    $regHiveDest = Join-Path $script:__WorkRoot "SystemInfo"
    $isSystem = __IsSystem
    $isAdmin = __IsAdmin

    $regHives = @(
        @{Name = "SAM"; Key = "HKLM\SAM"; File = "SAM.hive"},
        @{Name = "SECURITY"; Key = "HKLM\SECURITY"; File = "SECURITY.hive"},
        @{Name = "SYSTEM"; Key = "HKLM\SYSTEM"; File = "SYSTEM.hive"},
        @{Name = "SOFTWARE"; Key = "HKLM\SOFTWARE"; File = "SOFTWARE.hive"}
    )

    foreach ($rh in $regHives) {
        $null = $rhSb.AppendLine("")
        $null = $rhSb.AppendLine("--- $($rh.Name) ---")
        $hiveDestPath = Join-Path $regHiveDest $rh.File

        if (-not $isSystem -and -not $isAdmin) {
            $null = $rhSb.AppendLine("非管理员/SYSTEM权限，跳过 $($rh.Name) 导出")
            continue
        }

        if (-not $isSystem -and $rh.Name -eq "SAM") {
            $null = $rhSb.AppendLine("非 SYSTEM 权限，SAM hive 导出可能失败（需要 SYSTEM 权限）")
        }

        __SafeExec -Label "导出注册表 $($rh.Name)" -Action {
            # 优先从 VSS 快照读取（绕过可能的 Hook）
            $vssSource = __ReadFromVss -OriginalPath "$env:SystemRoot\System32\config\$($rh.Name)" -Description "$($rh.Name) hive"
            if ($vssSource) {
                __RawCopyFile -SourcePath $vssSource -DestPath $hiveDestPath -Description "$($rh.Name) hive"
            } else {
                # 降级：使用 reg save
                $regResult = __RunCmd "reg.exe" "save `"$($rh.Key)`" `"$hiveDestPath`" /y" 30000
            }
            if (Test-Path $hiveDestPath) {
                $null = $rhSb.AppendLine("$($rh.Name) 导出成功: $hiveDestPath")
                $hiveItem = Get-Item $hiveDestPath -Force -ErrorAction SilentlyContinue
                if ($hiveItem) {
                    $sizeKB = [math]::Round($hiveItem.Length / 1KB, 2)
                    $sha256Hash = __ComputeSHA256 $hiveDestPath
                    $null = $rhSb.AppendLine("大小(KB): $sizeKB | SHA256: $sha256Hash")
                }
            } else {
                $null = $rhSb.AppendLine("$($rh.Name) 导出失败")
            }
        }
    }

    __OutFile -Content $rhSb.ToString() -RelativePath $regHiveFile
    __AppendSummary -Name "注册表Hive导出" -FilePath $regHiveFile -RecordCount "N/A"

    __RandomSleep

    # 5) JumpList 采集（E8）— 用户最近打开的文件轨迹
    $jumpFile = "History\JumpListAnalysis.txt"
    $jlSb = New-Object System.Text.StringBuilder
    $null = $jlSb.AppendLine("=== JumpList 分析 ===")
    $null = $jlSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__JumpCount = 0

    __SafeExec -Label "JumpList采集" -Action {
        # AutomaticDestinations
        $autoDestPath = "$env:APPDATA\Microsoft\Windows\Recent\AutomaticDestinations"
        $customDestPath = "$env:APPDATA\Microsoft\Windows\Recent\CustomDestinations"
        $recentPath = "$env:APPDATA\Microsoft\Windows\Recent"

        $null = $jlSb.AppendLine("")
        $null = $jlSb.AppendLine("--- AutomaticDestinations ---")
        if (Test-Path $autoDestPath) {
            $autoItems = Get-ChildItem -Path $autoDestPath -Filter "*.automaticDestinations-ms" -Force -ErrorAction SilentlyContinue
            foreach ($ai in $autoItems) {
                $null = $jlSb.AppendLine("$($ai.Name) | 大小: $($ai.Length) | 修改: $($ai.LastWriteTime) | SHA256: $(__ComputeSHA256 $ai.FullName)")
                $script:__JumpCount++
            }
        } else {
            $null = $jlSb.AppendLine("目录不存在: $autoDestPath")
        }

        $null = $jlSb.AppendLine("")
        $null = $jlSb.AppendLine("--- CustomDestinations ---")
        if (Test-Path $customDestPath) {
            $customItems = Get-ChildItem -Path $customDestPath -Filter "*.customDestinations-ms" -Force -ErrorAction SilentlyContinue
            foreach ($ci in $customItems) {
                $null = $jlSb.AppendLine("$($ci.Name) | 大小: $($ci.Length) | 修改: $($ci.LastWriteTime) | SHA256: $(__ComputeSHA256 $ci.FullName)")
                $script:__JumpCount++
            }
        } else {
            $null = $jlSb.AppendLine("目录不存在: $customDestPath")
        }

        # Recent LNK 文件
        $null = $jlSb.AppendLine("")
        $null = $jlSb.AppendLine("--- Recent LNK 文件 ---")
        if (Test-Path $recentPath) {
            $lnkItems = Get-ChildItem -Path $recentPath -Filter "*.lnk" -Force -ErrorAction SilentlyContinue
            $null = $jlSb.AppendLine("LNK 文件数: $($lnkItems.Count)")
            foreach ($li in $lnkItems) {
                $null = $jlSb.AppendLine("$($li.Name) | 大小: $($li.Length) | 修改: $($li.LastWriteTime)")
                $script:__JumpCount++
            }

            # 解析 LNK 文件结构（Shell Link Binary File Format）
            $null = $jlSb.AppendLine("")
            $null = $jlSb.AppendLine("--- LNK 文件详细解析 ---")
            $lnkParsed = 0
            foreach ($li in $lnkItems) {
                if ($lnkParsed -ge 100) { break }  # 限制解析数量
                __SafeExec -Label "解析LNK: $($li.Name)" -Action {
                    $lnkBytes = [System.IO.File]::ReadAllBytes($li.FullName)
                    if ($lnkBytes.Length -lt 76) { return }

                    # LNK 文件头：偏移 0x00 = 4C 00 00 00
                    $headerCheck = [BitConverter]::ToUInt32($lnkBytes, 0)
                    if ($headerCheck -ne 0x0000004C) { return }

                    # 偏移 0x14: 文件属性标志
                    $fileAttrs = [BitConverter]::ToUInt32($lnkBytes, 0x18)

                    # 偏移 0x1C-0x2B: 创建时间、修改时间、访问时间（FILETIME）
                    $createTime = ""
                    $modifyTime = ""
                    $accessTime = ""
                    try {
                        $ct = [BitConverter]::ToInt64($lnkBytes, 0x1C)
                        if ($ct -gt 0) { $createTime = [DateTime]::FromFileTimeUtc($ct).ToString("yyyy-MM-dd HH:mm:ss") }
                        $mt = [BitConverter]::ToInt64($lnkBytes, 0x24)
                        if ($mt -gt 0) { $modifyTime = [DateTime]::FromFileTimeUtc($mt).ToString("yyyy-MM-dd HH:mm:ss") }
                        $at = [BitConverter]::ToInt64($lnkBytes, 0x2C)
                        if ($at -gt 0) { $accessTime = [DateTime]::FromFileTimeUtc($at).ToString("yyyy-MM-dd HH:mm:ss") }
                    } catch {}

                    # 偏移 0x30: 文件大小
                    $targetSize = [BitConverter]::ToUInt32($lnkBytes, 0x30)

                    # 偏移 0x3C: 热键
                    $hotkey = [BitConverter]::ToUInt16($lnkBytes, 0x3C)

                    # 解析 LinkInfo 结构获取目标路径
                    $targetPath = ""
                    $linkInfoSize = [BitConverter]::ToUInt32($lnkBytes, 0x34)
                    if ($linkInfoSize -gt 0 -and $lnkBytes.Length -gt 0x38 + $linkInfoSize) {
                        $linkInfoOffset = 0x38
                        # LocalBasePath 偏移在 LinkInfo+0x10
                        if ($linkInfoSize -ge 0x18) {
                            $localBasePathOffset = [BitConverter]::ToUInt32($lnkBytes, $linkInfoOffset + 0x10)
                            if ($localBasePathOffset -gt 0 -and $localBasePathOffset -lt $lnkBytes.Length) {
                                # 提取 NULL 结尾的 ASCII 路径
                                $pathStart = $linkInfoOffset + $localBasePathOffset
                                $pathEnd = $pathStart
                                while ($pathEnd -lt $lnkBytes.Length -and $lnkBytes[$pathEnd] -ne 0) { $pathEnd++ }
                                if ($pathEnd -gt $pathStart) {
                                    $targetPath = [System.Text.Encoding]::ASCII.GetString($lnkBytes, $pathStart, $pathEnd - $pathStart)
                                }
                            }
                        }
                    }

                    $null = $jlSb.AppendLine("")
                    $null = $jlSb.AppendLine("LNK: $($li.Name)")
                    $null = $jlSb.AppendLine("  目标路径: $targetPath")
                    $null = $jlSb.AppendLine("  创建时间: $createTime")
                    $null = $jlSb.AppendLine("  修改时间: $modifyTime")
                    $null = $jlSb.AppendLine("  访问时间: $accessTime")
                    $null = $jlSb.AppendLine("  目标大小: $targetSize Bytes")
                    $null = $jlSb.AppendLine("  文件属性: 0x$($fileAttrs.ToString('X8'))")
                    $null = $jlSb.AppendLine("  SHA256: $(__ComputeSHA256 $li.FullName)")
                    $lnkParsed++
                }
                __RandomSleep 50 100
            }
        } else {
            $null = $jlSb.AppendLine("Recent 目录不存在: $recentPath")
        }
    }

    __OutFile -Content $jlSb.ToString() -RelativePath $jumpFile
    __AppendSummary -Name "JumpList/LNK分析" -FilePath $jumpFile -RecordCount $script:__JumpCount
    __RandomSleep

    # 6) SRUM 采集（E9）— 系统资源使用监控
    $srumFile = "SystemInfo\SRUMInfo.txt"
    $srumSb = New-Object System.Text.StringBuilder
    $null = $srumSb.AppendLine("=== SRUM (System Resource Usage Monitor) ===")
    $null = $srumSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")

    __SafeExec -Label "SRUM采集" -Action {
        $srumPath = "$env:SystemRoot\System32\sru\SRUDB.dat"
        if (Test-Path $srumPath) {
            $srumItem = Get-Item $srumPath -Force -ErrorAction SilentlyContinue
            if ($srumItem) {
                $sizeKB = [math]::Round($srumItem.Length / 1KB, 2)
                $null = $srumSb.AppendLine("路径: $srumPath")
                $null = $srumSb.AppendLine("大小(KB): $sizeKB")
                $null = $srumSb.AppendLine("修改时间: $($srumItem.LastWriteTime)")
                $null = $srumSb.AppendLine("SHA256: $(__ComputeSHA256 $srumPath)")

                # 复制 SRUDB.dat 到工作目录
                $srumDest = Join-Path $script:__WorkRoot "SystemInfo\SRUDB.dat"
                __SafeExec -Label "复制SRUDB.dat" -Action {
                    try {
                        # 使用 esentutl 进行 Raw Copy（绕过文件锁）
                        $esentResult = __RunCmd "esentutl.exe" "/y `"$srumPath`" /d `"$srumDest`" /o" 60000
                        if (Test-Path $srumDest) {
                            $null = $srumSb.AppendLine("SRUDB.dat 已复制到工作目录（esentutl）")
                        } else {
                            # 降级：直接复制
                            Copy-Item -Path $srumPath -Destination $srumDest -Force -ErrorAction Stop
                            $null = $srumSb.AppendLine("SRUDB.dat 已复制到工作目录（直接复制）")
                        }
                    } catch {
                        $null = $srumSb.AppendLine("SRUDB.dat 复制失败: $($_.Exception.Message)")
                    }
                }
            }
        } else {
            $null = $srumSb.AppendLine("SRUDB.dat 不存在: $srumPath")
            $null = $srumSb.AppendLine("（SRUM 需要 Windows 7+ / Server 2008 R2+）")
        }
    }

    __OutFile -Content $srumSb.ToString() -RelativePath $srumFile
    __AppendSummary -Name "SRUM采集" -FilePath $srumFile -RecordCount "N/A"
    __RandomSleep

    # 7) USN Journal 采集（E10）— 文件变更日志
    $usnFile = "SystemInfo\USNJournal.txt"
    $usnSb = New-Object System.Text.StringBuilder
    $null = $usnSb.AppendLine("=== USN Journal (文件变更日志) ===")
    $null = $usnSb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $script:__UsnCount = 0

    __SafeExec -Label "USN Journal采集" -Action {
        # 枚举所有 NTFS 卷
        $volumes = Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue
        foreach ($vol in $volumes) {
            $driveLetter = $vol.DeviceID.TrimEnd("\")
            $null = $usnSb.AppendLine("")
            $null = $usnSb.AppendLine("--- 卷: $driveLetter ---")

            # 读取 USN Journal（限制输出行数避免超大输出）
            $usnOut = __RunCmd "fsutil.exe" "usn readjournal $driveLetter" 60000
            if ($usnOut -and $usnOut -notmatch "^\[ERROR\]" -and $usnOut -notmatch "^\[TIMEOUT\]") {
                $usnLines = $usnOut -split "`n"
                # 过滤关键事件类型
                $criticalReasons = @("FILE_CREATE", "FILE_DELETE", "DATA_EXTEND", "DATA_OVERWRITE", "RENAME_NEW_NAME", "CLOSE")
                $filteredLines = @()
                foreach ($ul in $usnLines) {
                    foreach ($cr in $criticalReasons) {
                        if ($ul -match $cr) {
                            $filteredLines += $ul
                            $script:__UsnCount++
                            break
                        }
                    }
                    # 限制最大行数
                    if ($filteredLines.Count -ge 5000) { break }
                }

                $null = $usnSb.AppendLine("总记录数: $($usnLines.Count)")
                $null = $usnSb.AppendLine("关键事件数: $($filteredLines.Count)")
                $null = $usnSb.AppendLine("")
                $null = $usnSb.AppendLine("--- 关键事件（FILE_CREATE/DELETE/RENAME/DATA_EXTEND/OVERWRITE） ---")
                foreach ($fl in $filteredLines) {
                    $null = $usnSb.AppendLine($fl)
                }
                if ($script:__UsnCount -ge 5000) {
                    $null = $usnSb.AppendLine("... (已达到 5000 条上限，建议手动使用 fsutil usn readjournal $driveLetter 获取完整数据)")
                }
            } else {
                $null = $usnSb.AppendLine("USN Journal 读取失败: $usnOut")
            }
            __RandomSleep
        }
    }

    __OutFile -Content $usnSb.ToString() -RelativePath $usnFile
    __AppendSummary -Name "USN Journal" -FilePath $usnFile -RecordCount $script:__UsnCount

    __RandomSleep

    # 8) 内存转储（可选，需 -AutoMemoryDump 参数）
    __WriteHost "内存取证检查..." -Color "DarkCyan" -Level 2
    __InvokeMemoryCapture

    __WriteProgress "=== 模块九：取证增强采集完成 ==="
    __RandomSleep
}

# ============================================================
# 模块十：统一主时间线构建
# ============================================================

function __BuildUnifiedTimeline {
    <#
    .SYNOPSIS
        从所有事件日志 CSV 构建统一主时间线，用于 AI 辅助溯源分析
    .DESCRIPTION
        读取 EventLogs/ 目录下所有 CSV 文件，提取时间戳、事件来源、关键信息，
        按时间排序输出为 UTF-8 BOM 编码的 Timeline.csv
    #>

    __WriteProgress "=== 统一时间线构建开始 ==="
    __RandomSleep

    $eventLogDir = Join-Path $script:__WorkRoot "EventLogs"
    $timelineRecords = @()
    $script:__TotalTimelineRecords = 0

    if (-not (Test-Path $eventLogDir)) {
        __WriteProgress "[WARN] EventLogs 目录不存在，跳过时间线构建"
        return
    }

    # 获取所有 CSV 文件
    $script:__CsvFiles = @()
    __SafeExec -Label "枚举事件日志CSV文件" -Action {
        $script:__CsvFiles = Get-ChildItem -Path $eventLogDir -Filter "*.csv" -Force -ErrorAction SilentlyContinue
    }

    if (-not $script:__CsvFiles -or $script:__CsvFiles.Count -eq 0) {
        __WriteProgress "[WARN] 未发现事件日志 CSV 文件，跳过时间线构建"
        return
    }

    __WriteProgress "发现 $($script:__CsvFiles.Count) 个事件日志 CSV 文件"
    $tlFileIdx = 0

    foreach ($csvFile in $script:__CsvFiles) {
        $logSource = $csvFile.BaseName
        $tlFileIdx++
        __WriteHost "[$tlFileIdx/$($script:__CsvFiles.Count)] 解析: $logSource" -Color "DarkCyan" -Level 2
        __WriteProgress "处理日志: $logSource"

        __SafeExec -Label "解析日志CSV: $logSource" -Action {
            # 读取文件内容
            $fileContent = $null
            try {
                $fileContent = [System.IO.File]::ReadAllText($csvFile.FullName, [System.Text.Encoding]::UTF8)
            } catch {
                __WriteProgress "[WARN] 无法读取文件: $($csvFile.FullName)"
                return
            }

            if ([string]::IsNullOrEmpty($fileContent) -or $fileContent.StartsWith("[无匹配事件]")) {
                return
            }

            # 逐行解析（而非 Import-Csv，兼容 wevtutil 可能不规范的 CSV 格式）
            $lines = $fileContent -split "`r`n"
            if ($lines.Count -lt 2) {
                $lines = $fileContent -split "`n"
            }

            if ($lines.Count -lt 2) {
                return
            }

            # 第一行是 header，确定时间列和事件类型列的位置
            $headerLine = $lines[0]
            $headerParts = (__ParseCsvLine $headerLine)[0]

            # 查找时间列索引
            $timeColIdx = -1
            $eventIdx = -1
            $levelIdx = -1
            $taskIdx = -1
            $opcodeIdx = -1

            for ($hi = 0; $hi -lt $headerParts.Count; $hi++) {
                $hVal = $headerParts[$hi].Trim()
                if ($hVal -match "Time\s*Created|TimeCreated|时间创建|EventTime") {
                    $timeColIdx = $hi
                }
                if ($hVal -match "^Event\s*ID$|^EventID$|^ID$") {
                    $eventIdx = $hi
                }
                if ($hVal -match "^Level$|^LevelDisplayName$|^级别$") {
                    $levelIdx = $hi
                }
                if ($hVal -match "^Task$|^TaskCategory$|^任务$") {
                    $taskIdx = $hi
                }
                if ($hVal -match "^Opcode$|^OpcodeDisplayName$") {
                    $opcodeIdx = $hi
                }
            }

            if ($timeColIdx -eq -1) {
                __WriteProgress "[WARN] 无法识别时间列: $logSource，跳过此文件"
                return
            }

            # 从日志名称提取 EventID 信息（用于 Source 列）
            $sourceEventId = ""
            if ($logSource -match "_(\d+_\d+_\d+)$" -or $logSource -match "_(\d+_\d+)$" -or $logSource -match "_(\d+)$") {
                $sourceEventId = $Matches[1] -replace "_", "/"
            }

            # 解析数据行
            for ($li = 1; $li -lt $lines.Count; $li++) {
                $dataLine = $lines[$li].Trim()
                if ([string]::IsNullOrEmpty($dataLine)) { continue }

                $dataParts = (__ParseCsvLine $dataLine)[0]
                if ($dataParts.Count -lt 2) { continue }

                # 提取时间戳
                $timestamp = ""
                if ($timeColIdx -lt $dataParts.Count) {
                    $timestamp = $dataParts[$timeColIdx].Trim()
                }

                if ([string]::IsNullOrEmpty($timestamp)) { continue }

                # 尝试标准化时间戳格式
                $normalizedTs = __NormalizeTimestamp $timestamp
                if ([string]::IsNullOrEmpty($normalizedTs)) { continue }

                # 提取 EventID
                $eventId = ""
                if ($eventIdx -ge 0 -and $eventIdx -lt $dataParts.Count) {
                    $eventId = $dataParts[$eventIdx].Trim()
                }

                # 构建 Source 列
                $source = $logSource
                if (-not [string]::IsNullOrEmpty($eventId)) {
                    $source = "$logSource($eventId)"
                }

                # 提取关键信息（用户名、源IP、进程名、命令行等）
                $details = __ExtractEventDetails $dataParts $logSource $eventId

                # 确定事件类型
                $eventType = __GetEventType $logSource $eventId

                # 添加记录（使用自定义对象以兼容 PS2.0）
                $record = New-Object PSObject -Property @{
                    SortTime = $normalizedTs
                    Timestamp = $normalizedTs
                    Source = $source
                    EventType = $eventType
                    Details = $details
                }
                $timelineRecords += $record
                $script:__TotalTimelineRecords++
            }
        }

        __RandomSleep 100 300
    }

    # 按时间戳排序
    __WriteProgress "排序时间线记录: $script:__TotalTimelineRecords 条"
    __WriteHost "排序 $script:__TotalTimelineRecords 条记录并写入 Timeline.csv..." -Color "DarkCyan" -Level 2
    if ($timelineRecords.Count -gt 0) {
        # PS2.0 兼容排序：使用 Sort-Object
        $sortedRecords = $timelineRecords | Sort-Object -Property SortTime

        # 输出 CSV（UTF-8 with BOM）
        $timelinePath = Join-Path $script:__WorkRoot "Timeline.csv"
        $timelineSb = New-Object System.Text.StringBuilder

        # 写入 CSV header
        $null = $timelineSb.AppendLine("Timestamp,Source,EventType,Details")

        foreach ($rec in $sortedRecords) {
            # 转义 CSV 字段中的逗号和引号
            $ts = __EscapeCsvField $rec.Timestamp
            $src = __EscapeCsvField $rec.Source
            $et = __EscapeCsvField $rec.EventType
            $det = __EscapeCsvField $rec.Details
            $null = $timelineSb.AppendLine("$ts,$src,$et,$det")
        }

        # UTF-8 BOM 编码输出
        try {
            $utf8Bom = New-Object System.Text.UTF8Encoding($true)
            [System.IO.File]::WriteAllText($timelinePath, $timelineSb.ToString(), $utf8Bom)
            __WriteProgress "时间线已写入: $timelinePath ($script:__TotalTimelineRecords 条记录)"
        } catch {
            # 降级：使用 Out-File
            try {
                $timelineSb.ToString() | Out-File -FilePath $timelinePath -Encoding UTF8 -Force -ErrorAction SilentlyContinue
            } catch {
                __WriteProgress "[WARN] 时间线文件写入失败: $($_.Exception.Message)"
            }
        }

        __AppendSummary -Name "统一时间线" -FilePath "Timeline.csv" -RecordCount $script:__TotalTimelineRecords
    } else {
        __WriteProgress "[WARN] 未提取到有效时间线记录"
        __AppendSummary -Name "统一时间线" -FilePath "Timeline.csv" -RecordCount 0
    }

    __WriteProgress "=== 统一时间线构建完成 ==="
    __RandomSleep
}

function __ParseCsvLine {
    <#
    .SYNOPSIS
        解析单行 CSV（处理 wevtutil 输出中可能不规范的引号和逗号，含跨行字段截断）
    .DESCRIPTION
        返回二维数组: @($fields, $incomplete)
        $incomplete 为 $true 表示当前行在引号内结束（字段跨行），调用方需拼接下一行。
        单字段超过 $MaxFieldLength 时截断并标记 [TRUNCATED]。
    #>
    param(
        [string]$Line,
        [int]$MaxFieldLength = 4096,
        [bool]$ContinueQuote = $false
    )

    $fields = @()
    $currentField = New-Object System.Text.StringBuilder
    $inQuotes = $ContinueQuote

    for ($i = 0; $i -lt $Line.Length; $i++) {
        if ($currentField.Length -ge $MaxFieldLength) {
            $null = $currentField.Append("[TRUNCATED]")
            # 跳到下一个字段分隔符或行尾
            while ($i -lt $Line.Length) {
                if ($inQuotes) {
                    if ($Line[$i] -eq '"' -and ($i + 1 -ge $Line.Length -or $Line[$i + 1] -ne '"')) {
                        $inQuotes = $false
                        $i++
                        break
                    } elseif ($Line[$i] -eq '"') { $i++ }
                } elseif ($Line[$i] -eq ',') {
                    break
                }
                $i++
            }
            $fields += $currentField.ToString()
            $currentField = New-Object System.Text.StringBuilder
            if ($i -ge $Line.Length) { break }
            if (-not $inQuotes -and $Line[$i] -eq ',') { continue }
        }
        $ch = $Line[$i]
        if ($inQuotes) {
            if ($ch -eq '"') {
                if ($i + 1 -lt $Line.Length -and $Line[$i + 1] -eq '"') {
                    # 转义的引号 ""
                    $null = $currentField.Append('"')
                    $i++
                } else {
                    # 结束引号
                    $inQuotes = $false
                }
            } else {
                $null = $currentField.Append($ch)
            }
        } else {
            if ($ch -eq '"') {
                $inQuotes = $true
            } elseif ($ch -eq ',') {
                $fields += $currentField.ToString()
                $currentField = New-Object System.Text.StringBuilder
            } else {
                $null = $currentField.Append($ch)
            }
        }
    }

    # 添加最后一个字段
    $fields += $currentField.ToString()

    return @($fields, $inQuotes)
}

function __NormalizeTimestamp {
    <#
    .SYNOPSIS
        将 wevtutil 输出的时间戳标准化为 yyyy-MM-dd HH:mm:ss 格式
    #>
    param(
        [string]$RawTimestamp
    )

    if ([string]::IsNullOrEmpty($RawTimestamp)) { return "" }

    # wevtutil 常见时间格式：
    # 1. 2026/05/15 02:13:22
    # 2. 2026-05-15T02:13:22.123
    # 3. 2026-05-15 02:13:22
    # 4. 05/15/2026 02:13:22

    try {
        $parsed = $null
        # 尝试直接解析
        if ($RawTimestamp -match "^\d{4}[/\-]\d{2}[/\-]\d{2}[T ]\d{2}:\d{2}:\d{2}") {
            # 标准格式：替换 T 为空格，截断毫秒
            $clean = $RawTimestamp -replace "T", " " -replace "(\d{2}:\d{2}:\d{2})\..*", '$1'
            $parsed = [DateTime]$clean
        } elseif ($RawTimestamp -match "^\d{2}/\d{2}/\d{4}") {
            # MM/dd/yyyy 格式
            $parsed = [DateTime]$RawTimestamp
        }

        if ($parsed) {
            return $parsed.ToString("yyyy-MM-dd HH:mm:ss")
        }

        # 降级：尝试 Get-Date
        $gd = $null
        try {
            $gd = Get-Date -Date $RawTimestamp -ErrorAction SilentlyContinue
            if ($gd) {
                return $gd.ToString("yyyy-MM-dd HH:mm:ss")
            }
        } catch {}
    } catch {}

    # 无法解析则返回原始值（排序时可能不准确，但保留记录）
    return $RawTimestamp
}

function __ExtractEventDetails {
    <#
    .SYNOPSIS
        从事件记录的各字段中提取关键溯源信息（用户名、源IP、进程名、命令行等）
    #>
    param(
        [array]$Fields,
        [string]$LogSource,
        [string]$EventId
    )

    $detailParts = @()

    # 将所有字段拼接为文本进行关键字匹配
    $allText = ($Fields -join " ")

    # 提取用户名（常见格式：DOMAIN\User, User Name, etc.）
    if ($allText -match "Account Name[:\s]+(\S+)") {
        $detailParts += "User: $($Matches[1])"
    } elseif ($allText -match "Subject[:\s]+.*?Account Name[:\s]+(\S+)") {
        $detailParts += "User: $($Matches[1])"
    }

    # 提取源 IP（RDP 1149、4624 等）
    if ($allText -match "Source Network Address[:\s]+(\S+)") {
        $detailParts += "SourceIP: $($Matches[1])"
    } elseif ($allText -match "Source Address[:\s]+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") {
        $detailParts += "SourceIP: $($Matches[1])"
    } elseif ($allText -match "Client Address[:\s]+(\S+)") {
        $detailParts += "SourceIP: $($Matches[1])"
    }

    # 提取进程名和命令行（4688 进程创建）
    if ($allText -match "New Process Name[:\s]+(\S+)") {
        $detailParts += "Process: $($Matches[1])"
    }
    if ($allText -match "Creator Subject.*?Process Name[:\s]+(\S+)") {
        $detailParts += "Parent: $($Matches[1])"
    }
    if ($allText -match "Command Line[:\s]+(.+?)(?:\s+Token|$)") {
        $cmdLine = $Matches[1].Trim()
        if ($cmdLine.Length -gt 200) { $cmdLine = $cmdLine.Substring(0, 200) + "..." }
        $detailParts += "CmdLine: $cmdLine"
    }

    # 提取目标文件/共享（5140 等）
    if ($allText -match "Object Name[:\s]+(\S+)") {
        $detailParts += "Object: $($Matches[1])"
    }
    if ($allText -match "Share Name[:\s]+(\S+)") {
        $detailParts += "Share: $($Matches[1])"
    }

    # 提取服务名（7045 新服务安装）
    if ($allText -match "Service Name[:\s]+(\S+)") {
        $detailParts += "Service: $($Matches[1])"
    }
    if ($allText -match "Service File Name[:\s]+(.+?)(?:\s+Service|$)") {
        $detailParts += "ImagePath: $($Matches[1].Trim())"
    }

    # 提取服务名（4648 显式凭据登录）
    if ($allText -match "Target Server Name[:\s]+(\S+)") {
        $detailParts += "Target: $($Matches[1])"
    }

    # 提取 Logon Type（4624）
    if ($allText -match "Logon Type[:\s]+(\d+)") {
        $logonType = $Matches[1]
        $logonDesc = switch ($logonType) {
            "2"  { "Interactive" }
            "3"  { "Network" }
            "4"  { "Batch" }
            "5"  { "Service" }
            "7"  { "Unlock" }
            "8"  { "NetworkCleartext" }
            "9"  { "NewCredentials" }
            "10" { "RemoteInteractive" }
            "11" { "CachedInteractive" }
            default { "Type$logonType" }
        }
        $detailParts += "LogonType: $logonDesc"
    }

    # 如果没有提取到关键信息，使用前3个非空字段作为摘要
    if ($detailParts.Count -eq 0) {
        $nonEmptyFields = $Fields | Where-Object { -not [string]::IsNullOrEmpty($_.Trim()) -and $_.Trim() -notmatch "^\d+$" }
        if ($nonEmptyFields -and $nonEmptyFields.Count -gt 0) {
            $snippet = ($nonEmptyFields[0..([Math]::Min(2, $nonEmptyFields.Count - 1))] -join " | ")
            if ($snippet.Length -gt 200) { $snippet = $snippet.Substring(0, 200) + "..." }
            $detailParts += $snippet
        }
    }

    return ($detailParts -join " | ")
}

function __GetEventType {
    <#
    .SYNOPSIS
        根据日志来源和 EventID 确定事件类型的可读描述
    #>
    param(
        [string]$LogSource,
        [string]$EventId
    )

    # 基于 LogSource 名称匹配
    if ($LogSource -match "4624") { return "登录成功" }
    if ($LogSource -match "4625") { return "登录失败" }
    if ($LogSource -match "4672") { return "特权分配" }
    if ($LogSource -match "4688") { return "进程创建" }
    if ($LogSource -match "4648") { return "显式凭据登录" }
    if ($LogSource -match "4776") { return "NTLM凭据验证" }
    if ($LogSource -match "4728|4732|4756") { return "用户加入敏感组" }
    if ($LogSource -match "4698|4702") { return "计划任务操作" }
    if ($LogSource -match "5140") { return "网络共享访问" }
    if ($LogSource -match "1102") { return "审计日志清除" }
    if ($LogSource -match "7045") { return "新服务安装" }
    if ($LogSource -match "7036") { return "服务状态变更" }
    if ($LogSource -match "104") { return "系统日志清除" }
    if ($LogSource -match "11707|1033") { return "MSI安装" }
    if ($LogSource -match "4103") { return "PS命令日志" }
    if ($LogSource -match "4104") { return "PS脚本块" }
    if ($LogSource -match "WinRM") { return "WinRM操作" }
    if ($LogSource -match "RDP_LocalSessionMgr") { return "RDP登录" }
    if ($LogSource -match "1149") { return "RDP连接来源IP" }
    if ($LogSource -match "SMBServer") { return "SMB共享访问" }

    # 基于 EventID 匹配
    switch ($EventId) {
        "4624" { return "登录成功" }
        "4625" { return "登录失败" }
        "4672" { return "特权分配" }
        "4688" { return "进程创建" }
        "4648" { return "显式凭据登录" }
        "4776" { return "NTLM凭据验证" }
        "4698" { return "计划任务创建" }
        "4702" { return "计划任务修改" }
        "5140" { return "网络共享访问" }
        "1102" { return "审计日志清除" }
        "7045" { return "新服务安装" }
        "7036" { return "服务状态变更" }
        "1149" { return "RDP连接来源IP" }
        "21"   { return "RDP会话登录" }
        "22"   { return "RDP Shell启动" }
        "25"   { return "RDP重连" }
        default { return "事件" }
    }
}

function __EscapeCsvField {
    <#
    .SYNOPSIS
        转义 CSV 字段中的逗号、引号和换行
    #>
    param(
        [string]$Field
    )

    if ([string]::IsNullOrEmpty($Field)) { return "" }

    # 如果字段包含逗号、引号或换行，用双引号包裹并转义内部引号
    if ($Field -match "[,`"`r`n]") {
        $escaped = $Field -replace '"', '""'
        return "`"$escaped`""
    }

    return $Field
}

# ============================================================
# JSON 序列化辅助函数（PS2.0 兼容）
# ============================================================

function __JsonEscape {
    <#
    .SYNOPSIS
        将字符串转义为 JSON 安全格式（PS2.0 无 ConvertTo-Json）
    #>
    param([string]$Str)
    if ($null -eq $Str -or $Str.Length -eq 0) { return "" }
    $s = $Str
    $s = $s -replace '\\', '\\'
    $s = $s -replace '"', '\"'
    $s = $s -replace "`r", '\r'
    $s = $s -replace "`n", '\n'
    $s = $s -replace "`t", '\t'
    return $s
}

function __ValToJson {
    <#
    .SYNOPSIS
        将 PowerShell 值转换为 JSON 字符串
    #>
    param($Val)
    if ($null -eq $Val) { return "null" }
    if ($Val -is [bool]) { return if ($Val) { "true" } else { "false" } }
    if ($Val -is [int] -or $Val -is [long]) { return "$Val" }
    if ($Val -is [double]) {
        $s = "$Val"
        if ($s -notmatch '\.') { $s = "$s.0" }
        return $s
    }
    # 字符串
    return '"' + (__JsonEscape $Val.ToString()) + '"'
}

function __HashToJsonObj {
    <#
    .SYNOPSIS
        将 Hashtable 转换为 JSON 对象字符串
    #>
    param([hashtable]$Hash)
    if ($null -eq $Hash -or $Hash.Count -eq 0) { return "{}" }
    $parts = @()
    foreach ($k in $Hash.Keys) {
        $v = $Hash[$k]
        $parts += '"' + (__JsonEscape $k.ToString()) + '":' + (__ValToJson $v)
    }
    return "{" + ($parts -join ",") + "}"
}

# ============================================================
# 模块十二点五：统一取证 JSON 报告（含实体关联层）
# ============================================================

function __BuildForensicReport {
    <#
    .SYNOPSIS
        构建统一 ForensicReport.json，聚合所有采集数据为机器可读格式，
        包含进程↔网络↔服务↔用户↔任务的多维度实体关联
    #>

    __WriteProgress "=== 统一取证报告构建开始 ==="
    __RandomSleep
    __WriteHost "构建 ForensicReport.json（含实体关联层）..." -Color "DarkCyan" -Level 2

    $jsonSb = New-Object System.Text.StringBuilder
    $null = $jsonSb.AppendLine("{")
    $null = $jsonSb.AppendLine('  "_metadata": {')

    # 元数据
    $hostname = __JsonEscape $env:COMPUTERNAME
    $collectAt = __JsonEscape (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    $null = $jsonSb.AppendLine('    "tool": "IR-Forensics.ps1",')
    $null = $jsonSb.AppendLine('    "hostname": "' + $hostname + '",')
    $null = $jsonSb.AppendLine('    "collectedAt": "' + $collectAt + '",')
    $null = $jsonSb.AppendLine('    "isAdmin": ' + (__ValToJson (__IsAdmin)) + ',')
    $null = $jsonSb.AppendLine('    "logDays": ' + $script:__LogDays + ',')
    $null = $jsonSb.AppendLine('    "totalModules": 14')

    $null = $jsonSb.AppendLine("  },")
    $null = $jsonSb.AppendLine('  "systemInfo": {')

    # --- 系统信息 ---
    __SafeExec -Label "JSON: 系统信息" -Action {
        $os = Get-WmiObject Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) {
            $null = $jsonSb.AppendLine('    "os": {')
            $null = $jsonSb.AppendLine('      "caption": ' + (__ValToJson $os.Caption) + ',')
            $null = $jsonSb.AppendLine('      "version": ' + (__ValToJson $os.Version) + ',')
            $null = $jsonSb.AppendLine('      "build": ' + (__ValToJson $os.BuildNumber) + ',')
            $null = $jsonSb.AppendLine('      "architecture": ' + (__ValToJson $os.OSArchitecture) + ',')
            $installDateStr = if ($os.InstallDate) { $os.InstallDate.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
            $lastBootStr = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
            $null = $jsonSb.AppendLine('      "installDate": ' + (__ValToJson $installDateStr) + ',')
            $null = $jsonSb.AppendLine('      "lastBoot": ' + (__ValToJson $lastBootStr))
            $null = $jsonSb.AppendLine("    },")
        }

        $cs = Get-WmiObject Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs) {
            $totalMemMB = [math]::Round($cs.TotalPhysicalMemory / 1MB, 0)
            $null = $jsonSb.AppendLine('    "hardware": {')
            $null = $jsonSb.AppendLine('      "manufacturer": ' + (__ValToJson $cs.Manufacturer) + ',')
            $null = $jsonSb.AppendLine('      "model": ' + (__ValToJson $cs.Model) + ',')
            $null = $jsonSb.AppendLine('      "totalMemoryMB": ' + $totalMemMB)
            $null = $jsonSb.AppendLine("    },")
        }

        $tz = __RunCmd "tzutil.exe" "/g" 5000
        if ($tz) { $tz = $tz.Trim() }
        $null = $jsonSb.AppendLine('    "timezone": ' + (__ValToJson $tz))
    }
    $null = $jsonSb.AppendLine("  },")
    $null = $jsonSb.AppendLine('  "securityPosture": {')

    # --- 安全态势 ---
    __SafeExec -Label "JSON: 安全态势" -Action {
        # Defender 状态
        $null = $jsonSb.AppendLine('    "defender": {')
        try {
            $mpPref = Get-MpPreference -ErrorAction SilentlyContinue
            if ($mpPref) {
                $rtEnabled = if ($mpPref.DisableRealtimeMonitoring) { "false" } else { "true" }
                $null = $jsonSb.AppendLine('      "realtimeProtection": ' + $rtEnabled + ',')
                $null = $jsonSb.AppendLine('      "excludedPaths": ' + (__ValToJson ($mpPref.ExclusionPath -join ";")) + ',')
                $null = $jsonSb.AppendLine('      "excludedProcesses": ' + (__ValToJson ($mpPref.ExclusionProcess -join ";")) + ',')
                $null = $jsonSb.AppendLine('      "excludedExtensions": ' + (__ValToJson ($mpPref.ExclusionExtension -join ";")) + ',')
                $null = $jsonSb.AppendLine('      "excludedIPs": ' + (__ValToJson ($mpPref.ExclusionIpAddress -join ";")))
            } else {
                $null = $jsonSb.AppendLine('      "status": "unavailable"')
            }
        } catch {
            $null = $jsonSb.AppendLine('      "status": "error: ' + (__JsonEscape $_.Exception.Message) + '"')
        }
        $null = $jsonSb.AppendLine("    },")

        # UAC
        $null = $jsonSb.AppendLine('    "uac": {')
        try {
            $enableLUA = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "EnableLUA" -ErrorAction SilentlyContinue).EnableLUA
            $consent = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin
            $null = $jsonSb.AppendLine('      "enabled": ' + (__ValToJson ($enableLUA -eq 1)) + ',')
            $null = $jsonSb.AppendLine('      "consentBehaviorAdmin": ' + (__ValToJson $consent))
        } catch {
            $null = $jsonSb.AppendLine('      "status": "unavailable"')
        }
        $null = $jsonSb.AppendLine("    },")

        # AlwaysInstallElevated
        $null = $jsonSb.AppendLine('    "alwaysInstallElevated": {')
        $aieHKLM = $false; $aieHKCU = $false
        try {
            $aieHKLM = ((Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue).AlwaysInstallElevated -eq 1)
        } catch {}
        try {
            $aieHKCU = ((Get-ItemProperty -Path "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue).AlwaysInstallElevated -eq 1)
        } catch {}
        $null = $jsonSb.AppendLine('      "hklm": ' + (__ValToJson $aieHKLM) + ',')
        $null = $jsonSb.AppendLine('      "hkcu": ' + (__ValToJson $aieHKCU))
        $null = $jsonSb.AppendLine("    }")
    }
    $null = $jsonSb.AppendLine("  },")
    $null = $jsonSb.AppendLine('  "users": {')

    # --- 用户 ---
    __SafeExec -Label "JSON: 用户信息" -Action {
        # 本地用户
        $userEntries = @()
        try {
            if ($script:__PSMajor -ge 5) {
                $users = Get-LocalUser -ErrorAction SilentlyContinue
                foreach ($u in $users) {
                    $ue = '{'
                    $ue += '"name":' + (__ValToJson $u.Name) + ','
                    $ue += '"enabled":' + (__ValToJson $u.Enabled) + ','
                    $ue += '"description":' + (__ValToJson $u.Description) + ','
                    $lastLogon = if ($u.LastLogon) { $u.LastLogon.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
                    $ue += '"lastLogon":' + (__ValToJson $lastLogon)
                    $ue += '}'
                    $userEntries += $ue
                }
            }
        } catch {}
        $null = $jsonSb.AppendLine('    "localUsers": [' + ($userEntries -join ",") + '],')

        # Administrators 组
        $adminOut = __RunCmd "net.exe" "localgroup Administrators" 15000
        $adminMembers = @()
        if ($adminOut) {
            $inMembers = $false
            foreach ($al in ($adminOut -split "`n")) {
                if ($al -match "^--") { $inMembers = $true; continue }
                if ($al -match "^The command completed") { break }
                if ($inMembers -and $al.Trim().Length -gt 0) {
                    $adminMembers += $al.Trim()
                }
            }
        }
        $null = $jsonSb.AppendLine('    "administratorsGroup": [' + (($adminMembers | ForEach-Object { '"' + (__JsonEscape $_) + '"' }) -join ",") + '],')

        # RDP 用户组
        $rdpOut = __RunCmd "net.exe" "localgroup `"Remote Desktop Users`"" 15000
        $rdpMembers = @()
        if ($rdpOut) {
            $inMembers = $false
            foreach ($rl in ($rdpOut -split "`n")) {
                if ($rl -match "^--") { $inMembers = $true; continue }
                if ($rl -match "^The command completed") { break }
                if ($inMembers -and $rl.Trim().Length -gt 0) {
                    $rdpMembers += $rl.Trim()
                }
            }
        }
        $null = $jsonSb.AppendLine('    "rdpUsersGroup": [' + (($rdpMembers | ForEach-Object { '"' + (__JsonEscape $_) + '"' }) -join ",") + '],')

        # 当前登录会话
        $sessionOut = __RunCmd "quser.exe" "" 10000
        $sessionEntries = @()
        if ($sessionOut) {
            foreach ($sl in ($sessionOut -split "`n")) {
                $sl = $sl.Trim()
                if ($sl.Length -gt 0 -and $sl -notmatch "^USERNAME|^>|^$") {
                    $sessionEntries += '"' + (__JsonEscape $sl) + '"'
                }
            }
        }
        $null = $jsonSb.AppendLine('    "currentSessions": [' + ($sessionEntries -join ",") + ']')
    }
    $null = $jsonSb.AppendLine("  },")
    $null = $jsonSb.AppendLine('  "processes": [')

    # --- 进程 ---
    $script:__ProcJsonCache = @()
    __SafeExec -Label "JSON: 进程列表" -Action {
        $allProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
        if (-not $allProcs) { $allProcs = @() }
        $procHash = @{}
        foreach ($p in $allProcs) { $procHash[$p.ProcessId] = $p }

        # LOLBin 名称集
        $lolbinSet = @{}
        $lolbinNames = @("certutil.exe","bitsadmin.exe","mshta.exe","regsvr32.exe","rundll32.exe",
            "installutil.exe","wmic.exe","cscript.exe","wscript.exe","cmstp.exe","regsvcs.exe",
            "regasm.exe","msbuild.exe","csc.exe","ieexec.exe","odbcconf.exe","msiexec.exe",
            "powershell.exe","pwsh.exe","cmd.exe","net.exe","net1.exe","schtasks.exe","sc.exe",
            "nslookup.exe","ftp.exe","tftp.exe","certreq.exe","findstr.exe","replace.exe",
            "forfiles.exe","scriptrunner.exe","SyncAppvPublishingServer.exe","pcalua.exe",
            "extrac32.exe","makecab.exe","expand.exe","esentutl.exe","reg.exe","regini.exe",
            "control.exe","hh.exe","infDefaultInstall.exe","msdt.exe")
        foreach ($lbn in $lolbinNames) { $lolbinSet[$lbn] = $true }

        foreach ($p in $allProcs) {
            $pid = $p.ProcessId
            $name = __JsonEscape $p.Name
            $ppid = $p.ParentProcessId
            $parentName = ""
            if ($procHash.ContainsKey($ppid)) { $parentName = __JsonEscape $procHash[$ppid].Name }
            $owner = __JsonEscape (__GetProcessOwnerSafe $p)
            $cmdLine = __JsonEscape $p.CommandLine
            $exePath = __JsonEscape $p.ExecutablePath

            $isLOL = "false"
            $lolRisks = "[]"
            if ($lolbinSet.ContainsKey($p.Name.ToLower())) {
                $isLOL = "true"
                $risks = @()
                if ($p.CommandLine -match "-enc\s|-EncodedCommand\s+|-e\s+[A-Za-z0-9+/=]{20,}|FromBase64String") {
                    $risks += '"base64"'
                }
                if ($p.CommandLine -match "IEX\s*\(|Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile") {
                    $risks += '"remote_exec"'
                }
                if ($p.CommandLine -match "http://|https://" -and $p.CommandLine -notmatch "microsoft\.com|windows\.com|msftncsi\.com") {
                    $risks += '"external_url"'
                }
                $lolRisks = "[" + ($risks -join ",") + "]"
            }

            $pe = '{'
            $pe += '"pid":' + $pid + ','
            $pe += '"name":"' + $name + '",'
            $pe += '"parentPid":' + $ppid + ','
            $pe += '"parentName":"' + $parentName + '",'
            $pe += '"owner":"' + $owner + '",'
            $pe += '"isLOLBin":' + $isLOL + ','
            $pe += '"lolbinRisks":' + $lolRisks + ','
            $pe += '"commandLine":"' + $cmdLine + '",'
            $pe += '"exePath":"' + $exePath + '"'
            $pe += '}'
            $script:__ProcJsonCache += $pe
        }
    }
    $null = $jsonSb.AppendLine('    ' + ($script:__ProcJsonCache -join "," + "`r`n    "))
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "networkConnections": [')

    # --- 网络连接 ---
    $script:__NetJsonCache = @()
    __SafeExec -Label "JSON: 网络连接" -Action {
        $netRaw = __RunCmd "netstat.exe" "-ano" 30000
        if ($netRaw) {
            $netRawClean = $netRaw -replace "^\[TIMEOUT\]\s*.*?`r?`n", "" -replace "^\[ERROR\].*?`r?`n", ""
            $procHash = @{}
            $allProcs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
            if ($allProcs) { foreach ($p in $allProcs) { $procHash[$p.ProcessId] = $p } }

            $netLines = $netRaw -split "`n"
            foreach ($nl in $netLines) {
                if ($nl -match "^\s*(TCP|UDP)\s+([\d\.\[\]\:]+)\s+([\d\.\[\]\:\*]+)\s+(\w+)?\s+(\d+)\s*$") {
                    $proto = $Matches[1]
                    $local = __JsonEscape $Matches[2]
                    $remote = __JsonEscape $Matches[3]
                    $state = if ($Matches[4]) { __JsonEscape $Matches[4] } else { "-" }
                    $pid = [int]$Matches[5]
                    if ($pid -le 0 -or $pid -ge 65536) { continue }
                    $pName = ""
                    $pOwner = ""
                    if ($procHash.ContainsKey($pid)) {
                        $pName = __JsonEscape $procHash[$pid].Name
                        $pOwner = __JsonEscape (__GetProcessOwnerSafe $procHash[$pid])
                    }
                    $nc = '{'
                    $nc += '"proto":"' + $proto + '",'
                    $nc += '"local":"' + $local + '",'
                    $nc += '"remote":"' + $remote + '",'
                    $nc += '"state":"' + $state + '",'
                    $nc += '"pid":' + $pid + ','
                    $nc += '"process":"' + $pName + '",'
                    $nc += '"owner":"' + $pOwner + '"'
                    $nc += '}'
                    $script:__NetJsonCache += $nc
                }
            }
        }
    }
    $null = $jsonSb.AppendLine('    ' + ($script:__NetJsonCache -join "," + "`r`n    "))
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "services": [')

    # --- 服务 ---
    $script:__SvcJsonCache = @()
    __SafeExec -Label "JSON: 服务列表" -Action {
        $svcs = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue
        if ($svcs) {
            foreach ($s in $svcs) {
                $svcName = __JsonEscape $s.Name
                $dispName = __JsonEscape $s.DisplayName
                $svcState = __JsonEscape $s.State
                $startMode = __JsonEscape $s.StartMode
                $pathName = __JsonEscape $s.PathName
                $svcPid = $s.ProcessId
                $se = '{'
                $se += '"name":"' + $svcName + '",'
                $se += '"displayName":"' + $dispName + '",'
                $se += '"state":"' + $svcState + '",'
                $se += '"startMode":"' + $startMode + '",'
                $se += '"pathName":"' + $pathName + '",'
                $se += '"pid":' + $svcPid
                $se += '}'
                $script:__SvcJsonCache += $se
            }
        }
    }
    $null = $jsonSb.AppendLine('    ' + ($script:__SvcJsonCache -join "," + "`r`n    "))
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "scheduledTasks": [')

    # --- 计划任务 ---
    $script:__TaskJsonCache = @()
    __SafeExec -Label "JSON: 计划任务" -Action {
        $taskOut = __RunCmd "schtasks.exe" "/query /fo csv /v" 120000
        if ($taskOut -and $taskOut -notmatch "^\[ERROR\]") {
            $taskLines = $taskOut -split "`n"
            if ($taskLines.Count -ge 2) {
                $headerLine = $taskLines[0]
                $headerParts = $headerLine -split '","'
                # 查找关键列
                $tnIdx = -1; $taIdx = -1; $nsIdx = -1; $trIdx = -1; $scIdx = -1
                for ($hi = 0; $hi -lt $headerParts.Count; $hi++) {
                    $h = $headerParts[$hi] -replace '"', ''
                    if ($h -match "^TaskName") { $tnIdx = $hi }
                    if ($h -match "^Task To Run" -or $h -match "^TaskToRun") { $taIdx = $hi }
                    if ($h -match "^Next Run Time" -or $h -match "^NextRunTime") { $nsIdx = $hi }
                    if ($h -match "^Status") { $scIdx = $hi }
                    if ($h -match "^Triggers") { $trIdx = $hi }
                }
                for ($li = 1; $li -lt $taskLines.Count; $li++) {
                    $tl = $taskLines[$li].Trim()
                    if ($tl.Length -eq 0) { continue }
                    $parts = $tl -split '","'
                    $taskName = ""; $taskAction = ""; $nextRun = ""; $status = ""; $triggers = ""
                    if ($tnIdx -ge 0 -and $tnIdx -lt $parts.Count) { $taskName = $parts[$tnIdx] -replace '"', '' }
                    if ($taIdx -ge 0 -and $taIdx -lt $parts.Count) { $taskAction = $parts[$taIdx] -replace '"', '' }
                    if ($nsIdx -ge 0 -and $nsIdx -lt $parts.Count) { $nextRun = $parts[$nsIdx] -replace '"', '' }
                    if ($scIdx -ge 0 -and $scIdx -lt $parts.Count) { $status = $parts[$scIdx] -replace '"', '' }
                    if ($trIdx -ge 0 -and $trIdx -lt $parts.Count) { $triggers = $parts[$trIdx] -replace '"', '' }
                    if ([string]::IsNullOrEmpty($taskName)) { continue }

                    # 跳过表头行
                    if ($taskName -eq "TaskName") { continue }

                    $te = '{'
                    $te += '"name":"' + (__JsonEscape $taskName) + '",'
                    $te += '"action":"' + (__JsonEscape $taskAction) + '",'
                    $te += '"nextRun":"' + (__JsonEscape $nextRun) + '",'
                    $te += '"status":"' + (__JsonEscape $status) + '",'
                    $te += '"triggers":"' + (__JsonEscape $triggers) + '"'
                    $te += '}'
                    $script:__TaskJsonCache += $te
                }
            }
        }
    }
    $null = $jsonSb.AppendLine('    ' + ($script:__TaskJsonCache -join "," + "`r`n    "))
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "startupItems": [')

    # --- 启动项 ---
    __SafeExec -Label "JSON: 启动项" -Action {
        $startupPaths = @()
        try { $allUsersSP = [Environment]::GetFolderPath("CommonStartup") } catch { $allUsersSP = "$env:ALLUSERSPROFILE\Microsoft\Windows\Start Menu\Programs\Startup" }
        $currentUserSP = [Environment]::GetFolderPath("Startup")
        if ($allUsersSP) { $startupPaths += $allUsersSP }
        if ($currentUserSP) { $startupPaths += $currentUserSP }

        $suEntries = @()
        foreach ($sp in $startupPaths) {
            if (Test-Path $sp) {
                $items = Get-ChildItem -Path $sp -Force -ErrorAction SilentlyContinue
                foreach ($item in $items) {
                    $su = '{'
                    $su += '"name":"' + (__JsonEscape $item.Name) + '",'
                    $su += '"path":"' + (__JsonEscape $item.FullName) + '",'
                    $su += '"modified":"' + (__JsonEscape $item.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")) + '",'
                    $su += '"location":"' + (__JsonEscape $sp) + '"'
                    $su += '}'
                    $suEntries += $su
                }
            }
        }
        $null = $jsonSb.AppendLine('    ' + ($suEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "registryAutoStart": [')

    # --- 注册表自启动 ---
    __SafeExec -Label "JSON: 注册表自启动" -Action {
        $regPaths = @(
            @{Name="HKLM Run"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"},
            @{Name="HKLM RunOnce"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"},
            @{Name="HKCU Run"; Path="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"},
            @{Name="HKCU RunOnce"; Path="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"},
            @{Name="HKLM Run (Wow6432)"; Path="HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"},
            @{Name="HKCU Run (Wow6432)"; Path="HKCU:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"}
        )
        $regEntries = @()
        foreach ($r in $regPaths) {
            if (Test-Path $r.Path) {
                $props = Get-ItemProperty -Path $r.Path -ErrorAction SilentlyContinue
                if ($props) {
                    $propNames = $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | Select-Object -ExpandProperty Name
                    foreach ($pn in $propNames) {
                        $pv = $props.$pn
                        if ([string]::IsNullOrEmpty($pv)) { continue }
                        $re = '{'
                        $re += '"location":"' + (__JsonEscape $r.Name) + '",'
                        $re += '"key":"' + (__JsonEscape $pn) + '",'
                        $re += '"value":"' + (__JsonEscape $pv.ToString()) + '"'
                        $re += '}'
                        $regEntries += $re
                    }
                }
            }
        }
        $null = $jsonSb.AppendLine('    ' + ($regEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "installedSoftware": [')

    # --- 已安装软件 ---
    __SafeExec -Label "JSON: 已安装软件" -Action {
        $swEntries = @()
        $swPaths = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
                     "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")
        foreach ($swp in $swPaths) {
            try {
                $items = Get-ItemProperty -Path $swp -ErrorAction SilentlyContinue
                foreach ($it in $items) {
                    if ($it.DisplayName) {
                        $sw = '{'
                        $sw += '"name":"' + (__JsonEscape $it.DisplayName) + '",'
                        $sw += '"version":"' + (__JsonEscape $it.DisplayVersion) + '",'
                        $sw += '"publisher":"' + (__JsonEscape $it.Publisher) + '",'
                        $sw += '"installDate":"' + (__JsonEscape $it.InstallDate) + '"'
                        $sw += '}'
                        $swEntries += $sw
                    }
                }
            } catch {}
        }
        $null = $jsonSb.AppendLine('    ' + ($swEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "hotfixes": [')

    # --- 补丁 ---
    __SafeExec -Label "JSON: 补丁列表" -Action {
        $hfEntries = @()
        try {
            $hotfixes = Get-WmiObject Win32_QuickFixEngineering -ErrorAction SilentlyContinue
            if ($hotfixes) {
                foreach ($hf in $hotfixes) {
                    $hfe = '{'
                    $hfe += '"hotfixId":"' + (__JsonEscape $hf.HotFixID) + '",'
                    $hfInstalled = if ($hf.InstalledOn) { $hf.InstalledOn } else { "" }
                    $hfe += '"installedOn":"' + (__JsonEscape $hfInstalled) + '",'
                    $hfe += '"description":"' + (__JsonEscape $hf.Description) + '"'
                    $hfe += '}'
                    $hfEntries += $hfe
                }
            }
        } catch {}
        $null = $jsonSb.AppendLine('    ' + ($hfEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "usbHistory": [')

    # --- USB 历史 ---
    __SafeExec -Label "JSON: USB历史" -Action {
        $usbEntries = @()
        try {
            $usbPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
            if (Test-Path $usbPath) {
                $devices = Get-ChildItem -Path $usbPath -ErrorAction SilentlyContinue
                foreach ($dev in $devices) {
                    $devName = $dev.PSChildName
                    $devSub = Get-ChildItem -Path $dev.PSPath -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($devSub) {
                        $friendlyName = ""
                        $deviceDesc = ""
                        try {
                            $devProps = Get-ItemProperty -Path $devSub.PSPath -ErrorAction SilentlyContinue
                            $friendlyName = $devProps.FriendlyName
                            $deviceDesc = $devProps.DeviceDesc
                        } catch {}
                        $ue = '{'
                        $ue += '"deviceId":"' + (__JsonEscape $devName) + '",'
                        $ue += '"friendlyName":"' + (__JsonEscape $friendlyName) + '",'
                        $ue += '"deviceDesc":"' + (__JsonEscape $deviceDesc) + '"'
                        $ue += '}'
                        $usbEntries += $ue
                    }
                }
            }
        } catch {}
        $null = $jsonSb.AppendLine('    ' + ($usbEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "userAssist": [')

    # --- UserAssist ---
    __SafeExec -Label "JSON: UserAssist" -Action {
        $uaEntries = @()
        $uaPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        if (Test-Path $uaPath) {
            $uaKeys = Get-ChildItem -Path $uaPath -ErrorAction SilentlyContinue
            foreach ($uak in $uaKeys) {
                $countSub = Get-ChildItem -Path $uak.PSPath -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($countSub) {
                    $subKeys = Get-ChildItem -Path $countSub.PSPath -ErrorAction SilentlyContinue
                    foreach ($sk in $subKeys) {
                        $rot13 = $sk.PSChildName
                        $decoded = ""
                        for ($ri = 0; $ri -lt $rot13.Length; $ri++) {
                            $c = [int][char]$rot13[$ri]
                            if ($c -ge 65 -and $c -le 90) {
                                $c = ($c - 65 + 13) % 26 + 65
                            } elseif ($c -ge 97 -and $c -le 122) {
                                $c = ($c - 97 + 13) % 26 + 97
                            }
                            $decoded += [char]$c
                        }
                        $rawBytes = $null
                        try { $rawBytes = Get-ItemProperty -Path $sk.PSPath -ErrorAction SilentlyContinue } catch {}
                        $ua = '{'
                        $ua += '"path":"' + (__JsonEscape $decoded) + '",'
                        $ua += '"rot13":"' + (__JsonEscape $rot13) + '"'
                        $ua += '}'
                        $uaEntries += $ua
                        if ($uaEntries.Count -ge 500) { break }
                    }
                }
                if ($uaEntries.Count -ge 500) { break }
            }
        }
        $null = $jsonSb.AppendLine('    ' + ($uaEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "shellbags": [')

    # --- Shellbags ---
    __SafeExec -Label "JSON: Shellbags" -Action {
        $sbEntries = @()
        $sbPaths = @(
            "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
            "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags",
            "HKCU:\Software\Microsoft\Windows\Shell\BagMRU",
            "HKCU:\Software\Microsoft\Windows\Shell\Bags"
        )
        foreach ($sbp in $sbPaths) {
            if (Test-Path $sbp) {
                $sbSubs = Get-ChildItem -Path $sbp -Recurse -Depth 1 -ErrorAction SilentlyContinue
                foreach ($sbs in $sbSubs) {
                    $sbe = '{'
                    $sbe += '"root":"' + (__JsonEscape $sbp) + '",'
                    $sbe += '"key":"' + (__JsonEscape $sbs.PSChildName) + '"'
                    $sbe += '}'
                    $sbEntries += $sbe
                    if ($sbEntries.Count -ge 500) { break }
                }
            }
            if ($sbEntries.Count -ge 500) { break }
        }
        $null = $jsonSb.AppendLine('    ' + ($sbEntries -join "," + "`r`n    "))
    }
    $null = $jsonSb.AppendLine("  ],")
    $null = $jsonSb.AppendLine('  "entityCorrelations": {')

    # --- 实体关联层 ---
    __WriteProgress "构建实体关联层..."
    __SafeExec -Label "JSON: 实体关联" -Action {
        # 进程↔网络关联 (PID → connections)
        $pidToConns = @{}
        foreach ($nj in $script:__NetJsonCache) {
            if ($nj -match '"pid":(\d+)') {
                $npid = $Matches[1]
                if (-not $pidToConns.ContainsKey($npid)) { $pidToConns[$npid] = @() }
                $pidToConns[$npid] += $npid
            }
        }
        $p2nJson = @()
        foreach ($pk in $pidToConns.Keys) {
            $p2nJson += '"' + $pk + '":' + $pidToConns[$pk].Count
        }
        $null = $jsonSb.AppendLine('    "processToNetwork": {' + ($p2nJson -join ",") + '},')

        # 进程↔服务关联 (服务PID → 进程)
        $svcToProc = @{}
        foreach ($sj in $script:__SvcJsonCache) {
            if ($sj -match '"pid":(\d+)') {
                $spid = $Matches[1]
                if ($spid -gt 0) {
                    if (-not $svcToProc.ContainsKey($spid)) { $svcToProc[$spid] = @() }
                    if ($sj -match '"name":"([^"]+)"') {
                        $svcToProc[$spid] += '"' + (__JsonEscape $Matches[1]) + '"'
                    }
                }
            }
        }
        $s2pJson = @()
        foreach ($sk in $svcToProc.Keys) {
            $s2pJson += '"' + $sk + '":[' + ($svcToProc[$sk] -join ",") + ']'
        }
        $null = $jsonSb.AppendLine('    "serviceToProcess": {' + ($s2pJson -join ",") + '},')

        # 用户↔进程关联
        $userToProc = @{}
        foreach ($pj in $script:__ProcJsonCache) {
            if ($pj -match '"pid":(\d+)' -and $pj -match '"owner":"([^"]*)"') {
                $upid = $Matches[1]
                $uowner = $Matches[2]
                if ([string]::IsNullOrEmpty($uowner)) { continue }
                if (-not $userToProc.ContainsKey($uowner)) { $userToProc[$uowner] = @() }
                $userToProc[$uowner] += $upid
            }
        }
        $u2pJson = @()
        foreach ($uk in $userToProc.Keys) {
            $u2pJson += '"' + (__JsonEscape $uk) + '":[' + ($userToProc[$uk] -join ",") + ']'
        }
        $null = $jsonSb.AppendLine('    "userToProcesses": {' + ($u2pJson -join ",") + '},')

        # LOLBin 汇总（含风险）
        $lolSummary = @()
        foreach ($pj in $script:__ProcJsonCache) {
            if ($pj -match '"isLOLBin":true') {
                $lpid = ""; $lname = ""; $lrisks = ""; $lowner = ""
                if ($pj -match '"pid":(\d+)') { $lpid = $Matches[1] }
                if ($pj -match '"name":"([^"]+)"') { $lname = $Matches[1] }
                if ($pj -match '"lolbinRisks":(\[[^\]]*\])') { $lrisks = $Matches[1] }
                if ($pj -match '"owner":"([^"]*)"') { $lowner = $Matches[1] }
                $hasNet = if ($pidToConns.ContainsKey($lpid)) { "true" } else { "false" }
                $ls = '{'
                $ls += '"pid":' + $lpid + ','
                $ls += '"name":"' + $lname + '",'
                $ls += '"owner":"' + $lowner + '",'
                $ls += '"risks":' + $lrisks + ','
                $ls += '"hasNetworkConnection":' + $hasNet
                $ls += '}'
                $lolSummary += $ls
            }
        }
        $null = $jsonSb.AppendLine('    "lolbinSummary": [' + ($lolSummary -join ",") + '],')

        # 可疑路径检测
        $suspPaths = @()
        $dangerDirs = @("\\Temp\\", "\\AppData\\Local\\Temp\\", "\\Users\\Public\\", "\\Downloads\\", "\\ProgramData\\")
        foreach ($pj in $script:__ProcJsonCache) {
            if ($pj -match '"exePath":"([^"]*)"' -and $pj -match '"pid":(\d+)' -and $pj -match '"name":"([^"]*)"') {
                $ePath = $Matches[1]
                $ePid = $Matches[2]
                $eName = $Matches[3]
                if ([string]::IsNullOrEmpty($ePath)) { continue }
                $ePathLower = $ePath.ToLower()
                foreach ($dd in $dangerDirs) {
                    if ($ePathLower.Contains($dd.ToLower()) -and $ePathLower -notmatch "\\windows\\") {
                        $sp = '{'
                        $sp += '"pid":' + $ePid + ','
                        $sp += '"process":"' + (__JsonEscape $eName) + '",'
                        $sp += '"path":"' + (__JsonEscape $ePath) + '",'
                        $sp += '"reason":"non-standard path (' + (__JsonEscape $dd) + ')"'
                        $sp += '}'
                        $suspPaths += $sp
                        break
                    }
                }
            }
        }
        $null = $jsonSb.AppendLine('    "suspiciousPaths": [' + ($suspPaths -join ",") + '],')

        # 计划任务↔可执行文件映射
        $taskToExe = @()
        foreach ($tj in $script:__TaskJsonCache) {
            if ($tj -match '"action":"([^"]*)"' -and $tj -match '"name":"([^"]*)"') {
                $tAction = $Matches[1]
                $tName = $Matches[2]
                if ([string]::IsNullOrEmpty($tAction) -or $tAction -eq "N/A") { continue }
                # 提取可执行路径
                $exeMatch = ""
                if ($tAction -match '([A-Za-z]:\\[^" ]+\.exe)') {
                    $exeMatch = $Matches[1]
                } elseif ($tAction -match '([A-Za-z]:\\[^" ]+\.ps1)') {
                    $exeMatch = $Matches[1]
                } elseif ($tAction -match '([A-Za-z]:\\[^" ]+\.vbs)') {
                    $exeMatch = $Matches[1]
                } elseif ($tAction -match '([A-Za-z]:\\[^" ]+\.bat)') {
                    $exeMatch = $Matches[1]
                }
                if ($exeMatch) {
                    $tx = '{'
                    $tx += '"task":"' + (__JsonEscape $tName) + '",'
                    $tx += '"executable":"' + (__JsonEscape $exeMatch) + '"'
                    $tx += '}'
                    $taskToExe += $tx
                }
            }
        }
        $null = $jsonSb.AppendLine('    "scheduledTaskToExecutable": [' + ($taskToExe -join ",") + ']')
    }
    $null = $jsonSb.AppendLine("  }")

    $null = $jsonSb.AppendLine("}")

    # 写出文件
    $reportPath = Join-Path $script:__WorkRoot "ForensicReport.json"
    try {
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($reportPath, $jsonSb.ToString(), $utf8Bom)
        __WriteProgress "统一取证报告已写入: $reportPath"
        __AppendSummary -Name "统一取证报告" -FilePath "ForensicReport.json" -RecordCount "结构化"
    } catch {
        __WriteProgress "[WARN] ForensicReport.json 写入失败: $($_.Exception.Message)"
        try {
            $jsonSb.ToString() | Out-File -FilePath $reportPath -Encoding UTF8 -Force -ErrorAction SilentlyContinue
        } catch {}
    }

    __WriteProgress "=== 统一取证报告构建完成 ==="
    __RandomSleep
}

# ============================================================
# 模块十二点六：自动化攻击链推断
# ============================================================

function __AnalyzeAttackChain {
    <#
    .SYNOPSIS
        自动检测攻击链特征，输出 AttackChain.json
    .DESCRIPTION
        基于采集数据自动识别可疑模式：LOLBin+外联(C2)、可疑计划任务、
        多持久化组合、Temp目录自启动、非标准路径进程、高权限+外联、
        Base64编码命令等，附 MITRE ATT&CK 映射和风险评分
    #>

    __WriteProgress "=== 攻击链分析开始 ==="
    __RandomSleep
    __WriteHost "执行攻击链自动推断..." -Color "DarkCyan" -Level 2

    $findings = @()
    $findingId = 0

    # --- 规则1: LOLBin + 外联 → 潜在 C2 ---
    __WriteProgress "规则1: LOLBin+外联检测..."
    foreach ($pj in $script:__ProcJsonCache) {
        if ($pj -match '"isLOLBin":true' -and $pj -match '"pid":(\d+)') {
            $lpid = $Matches[1]
            $hasConn = $false
            foreach ($nj in $script:__NetJsonCache) {
                if ($nj -match '"pid":' + $lpid) { $hasConn = $true; break }
            }
            if ($hasConn) {
                $lname = ""; $lowner = ""; $lcmd = ""
                if ($pj -match '"name":"([^"]*)"') { $lname = $Matches[1] }
                if ($pj -match '"owner":"([^"]*)"') { $lowner = $Matches[1] }
                if ($pj -match '"commandLine":"([^"]*)"') { $lcmd = $Matches[1] }
                $findingId++
                $sev = "MEDIUM"
                $conf = "MEDIUM"
                # Base64/远程执行特征→提级
                if ($lcmd -match "base64|IEX|Invoke-Expression|DownloadString") { $sev = "HIGH"; $conf = "HIGH" }
                if ($lcmd -match "http://|https://" -and $lcmd -notmatch "microsoft\.com|windows\.com") { $sev = "HIGH" }

                $f = '{'
                $f += '"id":"AC-' + $findingId.ToString("000") + '",'
                $f += '"severity":"' + $sev + '",'
                $f += '"confidence":"' + $conf + '",'
                $f += '"title":"LOLBin process with network connection",'
                $f += '"description":"' + (__JsonEscape "LOLBin $lname (PID $lpid, owner $lowner) has active network connection(s). This is a common C2 channel pattern.") + '",'
                $f += '"evidence":{"pid":' + $lpid + ',"process":"' + (__JsonEscape $lname) + '","owner":"' + (__JsonEscape $lowner) + '"},'
                $f += '"mitreTactics":["TA0002","TA0011"],'
                $f += '"mitreTechniques":["T1218","T1105"]'
                $f += '}'
                $findings += $f
            }
        }
    }

    # --- 规则2: 可疑计划任务（非标准路径或系统外路径执行） ---
    __WriteProgress "规则2: 可疑计划任务检测..."
    $suspectDirs = @("\\Temp\", "\\AppData\\", "\\Users\\Public\\", "\\Downloads\\", "\\Desktop\\", "\\PerfLogs\\")
    foreach ($tj in $script:__TaskJsonCache) {
        if ($tj -match '"action":"([^"]*)"' -and $tj -match '"name":"([^"]*)"') {
            $tAction = $Matches[1]
            $tName = $Matches[2]
            if ([string]::IsNullOrEmpty($tAction) -or $tAction -eq "N/A") { continue }
            $tActionLower = $tAction.ToLower()
            $isSusp = $false
            $suspReason = ""
            foreach ($sd in $suspectDirs) {
                if ($tActionLower.Contains($sd.ToLower())) {
                    $isSusp = $true
                    $suspReason = "executable in $sd"
                    break
                }
            }
            # 检查 .vbs/.ps1/.bat/.js 脚本类型
            if (-not $isSusp) {
                if ($tActionLower -match "\.(vbs|ps1|bat|js|hta|wsf)\b") {
                    $isSusp = $true
                    $suspReason = "script-based task ($($Matches[1]))"
                }
            }
            if ($isSusp) {
                $findingId++
                $f = '{'
                $f += '"id":"AC-' + $findingId.ToString("000") + '",'
                $f += '"severity":"MEDIUM",'
                $f += '"confidence":"MEDIUM",'
                $f += '"title":"Suspicious scheduled task",'
                $f += '"description":"' + (__JsonEscape "Task '$tName' runs from a non-standard location or uses scripting: $suspReason. Action: $tAction") + '",'
                $f += '"evidence":{"taskName":"' + (__JsonEscape $tName) + '","action":"' + (__JsonEscape $tAction) + '"},'
                $f += '"mitreTactics":["TA0003","TA0002"],'
                $f += '"mitreTechniques":["T1053"]'
                $f += '}'
                $findings += $f
            }
        }
    }

    # --- 规则3: 非标准路径进程（Temp/Downloads/Public 等目录） ---
    __WriteProgress "规则3: 非标准路径进程检测..."
    $nonStdCount = 0
    foreach ($pj in $script:__ProcJsonCache) {
        if ($pj -match '"exePath":"([^"]*)"' -and $pj -match '"pid":(\d+)' -and $pj -match '"name":"([^"]*)"') {
            $ePath = $Matches[1]
            $ePid = $Matches[2]
            $eName = $Matches[3]
            if ([string]::IsNullOrEmpty($ePath)) { continue }
            $ePathLower = $ePath.ToLower()
            $isSusp = $false
            $reason = ""
            foreach ($sd in $suspectDirs) {
                if ($ePathLower.Contains($sd.ToLower()) -and $ePathLower -notmatch "\\windows\\") {
                    $isSusp = $true
                    $reason = $sd
                    break
                }
            }
            if ($isSusp) {
                $nonStdCount++
                if ($nonStdCount -le 20) {
                    $findingId++
                    $eOwner = ""
                    if ($pj -match '"owner":"([^"]*)"') { $eOwner = $Matches[1] }
                    $f = '{'
                    $f += '"id":"AC-' + $findingId.ToString("000") + '",'
                    $f += '"severity":"HIGH",'
                    $f += '"confidence":"HIGH",'
                    $f += '"title":"Process running from non-standard location",'
                    $f += '"description":"' + (__JsonEscape "$eName (PID $ePid, owner $eOwner) running from $reason. Legitimate software rarely executes from this path.") + '",'
                    $f += '"evidence":{"pid":' + $ePid + ',"process":"' + (__JsonEscape $eName) + '","path":"' + (__JsonEscape $ePath) + '"},'
                    $f += '"mitreTactics":["TA0002"],'
                    $f += '"mitreTechniques":["T1204","T1059"]'
                    $f += '}'
                    $findings += $f
                }
            }
        }
    }
    if ($nonStdCount -gt 20) {
        $findingId++
        $f = '{'
        $f += '"id":"AC-' + $findingId.ToString("000") + '",'
        $f += '"severity":"HIGH",'
        $f += '"confidence":"LOW",'
        $f += '"title":"Mass non-standard path processes",'
        $f += '"description":"' + (__JsonEscape "$nonStdCount processes detected running from non-standard locations. May indicate widespread compromise or benign application behavior.") + '",'
        $f += '"evidence":{"totalCount":' + $nonStdCount + '},'
        $f += '"mitreTactics":["TA0002"]'
        $f += '}'
        $findings += $f
    }

    # --- 规则4: Base64 编码命令检测 ---
    __WriteProgress "规则4: Base64命令检测..."
    foreach ($pj in $script:__ProcJsonCache) {
        if ($pj -match '"lolbinRisks":\[.*"base64".*\]') {
            if ($pj -match '"pid":(\d+)' -and $pj -match '"name":"([^"]*)"') {
                $bPid = $Matches[1]
                $bName = $Matches[2]
                $bCmd = ""
                if ($pj -match '"commandLine":"([^"]*)"') { $bCmd = $Matches[1] }
                $hasNet = $false
                foreach ($nj in $script:__NetJsonCache) {
                    if ($nj -match '"pid":' + $bPid) { $hasNet = $true; break }
                }
                $sev = if ($hasNet) { "HIGH" } else { "MEDIUM" }
                $findingId++
                $f = '{'
                $f += '"id":"AC-' + $findingId.ToString("000") + '",'
                $f += '"severity":"' + $sev + '",'
                $f += '"confidence":"HIGH",'
                $f += '"title":"Base64 encoded command execution",'
                $f += '"description":"' + (__JsonEscape "$bName (PID $bPid) executed with Base64-encoded arguments. This is a common obfuscation technique used by malware and penetration testing tools.") + '",'
                $f += '"evidence":{"pid":' + $bPid + ',"process":"' + (__JsonEscape $bName) + '","hasNetwork":' + (__ValToJson $hasNet) + '},'
                $f += '"mitreTactics":["TA0005","TA0002"],'
                $f += '"mitreTechniques":["T1027","T1059"]'
                $f += '}'
                $findings += $f
            }
        }
    }

    # --- 规则5: 高权限（SYSTEM/LOCAL SERVICE）+ 外联 → 风险提升 ---
    __WriteProgress "规则5: 高权限+外联检测..."
    $privPids = @{}
    foreach ($pj in $script:__ProcJsonCache) {
        if ($pj -match '"owner":"(NT AUTHORITY\\\\SYSTEM|NT AUTHORITY\\\\LOCAL SERVICE|NT AUTHORITY\\\\NETWORK SERVICE)"' -and $pj -match '"pid":(\d+)') {
            $privPids[$Matches[2]] = $true
        }
    }
    $privNetCount = 0
    foreach ($nj in $script:__NetJsonCache) {
        if ($nj -match '"pid":(\d+)') {
            $np = $Matches[1]
            if ($privPids.ContainsKey($np)) {
                $privNetCount++
            }
        }
    }
    if ($privNetCount -gt 50) {
        $findingId++
        $f = '{'
        $f += '"id":"AC-' + $findingId.ToString("000") + '",'
        $f += '"severity":"LOW",'
        $f += '"confidence":"LOW",'
        $f += '"title":"High number of privileged network connections",'
        $f += '"description":"' + (__JsonEscape "$privNetCount SYSTEM/LOCAL SERVICE network connections detected. May be normal for servers (IIS, SQL), investigate for unexpected services.") + '",'
        $f += '"evidence":{"privilegedConnectionCount":' + $privNetCount + '},'
        $f += '"mitreTactics":["TA0011"]'
        $f += '}'
        $findings += $f
    }

    # --- 规则6: 多持久化机制组合 ---
    __WriteProgress "规则6: 多持久化组合检测..."
    $persistCount = 0
    # 统计注册表自启动项数量
    $regCount = 0
    foreach ($pj in $script:__ProcJsonCache) {
        # actually let me check from registryAutoStart
    }
    # Simplified: count from reg auto-start
    $regAutoCount = 0
    # We already have this data from __BuildForensicReport, but it's not cached in a variable
    # Let's re-query
    $regPaths = @(
        @{Name="HKLM Run"; Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"},
        @{Name="HKCU Run"; Path="HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"}
    )
    $regItemCount = 0
    foreach ($r in $regPaths) {
        if (Test-Path $r.Path) {
            try {
                $props = Get-ItemProperty -Path $r.Path -ErrorAction SilentlyContinue
                if ($props) {
                    $regItemCount += ($props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" }).Count
                }
            } catch {}
        }
    }
    $taskCount = $script:__TaskJsonCache.Count
    if ($taskCount -gt 100 -and $regItemCount -gt 3) {
        $findingId++
        $f = '{'
        $f += '"id":"AC-' + $findingId.ToString("000") + '",'
        $f += '"severity":"INFO",'
        $f += '"confidence":"LOW",'
        $f += '"title":"Multiple persistence mechanisms detected",'
        $f += '"description":"' + (__JsonEscape "$taskCount scheduled tasks and $regItemCount registry auto-start entries found. Common in enterprise environments but check for unauthorized additions.") + '",'
        $f += '"evidence":{"scheduledTasks":' + $taskCount + ',"registryAutoStartEntries":' + $regItemCount + '},'
        $f += '"mitreTactics":["TA0003"]'
        $f += '}'
        $findings += $f
    }

    # --- 规则7: 管理员组异常成员 ---
    __WriteProgress "规则7: 管理员组检查..."
    $adminOut = __RunCmd "net.exe" "localgroup Administrators" 15000
    if ($adminOut) {
        $adminMembers = @()
        $inMembers = $false
        foreach ($al in ($adminOut -split "`n")) {
            if ($al -match "^--") { $inMembers = $true; continue }
            if ($al -match "^The command completed") { break }
            if ($inMembers -and $al.Trim().Length -gt 0) {
                $adminMembers += $al.Trim()
            }
        }
        $suspAdmins = @()
        $knownGood = @("Administrator", "Domain Admins", "Enterprise Admins")
        foreach ($am in $adminMembers) {
            $isKnown = $false
            foreach ($kg in $knownGood) {
                if ($am -match $kg) { $isKnown = $true; break }
            }
            if (-not $isKnown) { $suspAdmins += $am }
        }
        if ($suspAdmins.Count -gt 2) {
            $findingId++
            $f = '{'
            $f += '"id":"AC-' + $findingId.ToString("000") + '",'
            $f += '"severity":"MEDIUM",'
            $f += '"confidence":"LOW",'
            $f += '"title":"Unusual number of non-standard administrators",'
            $f += '"description":"' + (__JsonEscape "$($suspAdmins.Count) non-standard accounts in Administrators group: $($suspAdmins -join ', ')") + '",'
            $f += '"evidence":{"suspiciousAdminCount":' + $suspAdmins.Count + '},'
            $f += '"mitreTactics":["TA0004","TA0003"],'
            $f += '"mitreTechniques":["T1098"]'
            $f += '}'
            $findings += $f
        }
    }

    # --- 汇总 & 风险评分 ---
    $sevHigh = 0; $sevMed = 0; $sevLow = 0; $sevInfo = 0
    foreach ($f in $findings) {
        if ($f -match '"severity":"HIGH"') { $sevHigh++ }
        elseif ($f -match '"severity":"MEDIUM"') { $sevMed++ }
        elseif ($f -match '"severity":"LOW"') { $sevLow++ }
        else { $sevInfo++ }
    }

    $overallRisk = "LOW"
    if ($sevHigh -ge 3) { $overallRisk = "CRITICAL" }
    elseif ($sevHigh -ge 1) { $overallRisk = "HIGH" }
    elseif ($sevMed -ge 3) { $overallRisk = "MEDIUM" }

    # 构建 AttackChain.json
    $acSb = New-Object System.Text.StringBuilder
    $null = $acSb.AppendLine("{")
    $null = $acSb.AppendLine('  "_metadata": {')
    $null = $acSb.AppendLine('    "tool": "IR-Forensics.ps1",')
    $null = $acSb.AppendLine('    "hostname": "' + (__JsonEscape $env:COMPUTERNAME) + '",')
    $null = $acSb.AppendLine('    "analysisTime": "' + (__JsonEscape (Get-Date -Format "yyyy-MM-dd HH:mm:ss")) + '",')
    $null = $acSb.AppendLine('    "totalProcesses": ' + $script:__ProcJsonCache.Count + ',')
    $null = $acSb.AppendLine('    "totalConnections": ' + $script:__NetJsonCache.Count)
    $null = $acSb.AppendLine("  },")
    $null = $acSb.AppendLine('  "summary": {')
    $null = $acSb.AppendLine('    "high": ' + $sevHigh + ',')
    $null = $acSb.AppendLine('    "medium": ' + $sevMed + ',')
    $null = $acSb.AppendLine('    "low": ' + $sevLow + ',')
    $null = $acSb.AppendLine('    "info": ' + $sevInfo + ',')
    $null = $acSb.AppendLine('    "totalFindings": ' + $findings.Count + ',')
    $null = $acSb.AppendLine('    "overallRisk": "' + $overallRisk + '"')
    $null = $acSb.AppendLine("  },")
    $null = $acSb.AppendLine('  "findings": [')

    if ($findings.Count -gt 0) {
        $null = $acSb.AppendLine("    " + ($findings -join "," + "`r`n    "))
        $null = $acSb.AppendLine("  ]")
    } else {
        $null = $acSb.AppendLine("  ]")
    }
    $null = $acSb.AppendLine("}")

    # 写出文件
    $acPath = Join-Path $script:__WorkRoot "AttackChain.json"
    try {
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($acPath, $acSb.ToString(), $utf8Bom)
        __WriteProgress "攻击链分析已写入: $acPath"
        __AppendSummary -Name "攻击链分析" -FilePath "AttackChain.json" -RecordCount "$overallRisk ($($findings.Count) findings)"
    } catch {
        __WriteProgress "[WARN] AttackChain.json 写入失败: $($_.Exception.Message)"
        try {
            $acSb.ToString() | Out-File -FilePath $acPath -Encoding UTF8 -Force -ErrorAction SilentlyContinue
        } catch {}
    }

    # 输出控制台摘要
    Write-Host ""
    Write-Host "  === 攻击链分析摘要 ===" -ForegroundColor Cyan
    Write-Host "  整体风险评估: $overallRisk" -ForegroundColor $(if ($overallRisk -eq "CRITICAL") { "Red" } elseif ($overallRisk -eq "HIGH") { "Red" } elseif ($overallRisk -eq "MEDIUM") { "Yellow" } else { "Green" })
    Write-Host "  发现可疑项: HIGH=$sevHigh MEDIUM=$sevMed LOW=$sevLow INFO=$sevInfo" -ForegroundColor White
    Write-Host ""

    __WriteProgress "=== 攻击链分析完成 ==="
    __RandomSleep
}

# ============================================================
# 完整性校验链
# ============================================================

function __BuildIntegrityChain {
    <#
    .SYNOPSIS
        对所有证据文件生成 SHA256 哈希，建立证据完整性链
    .DESCRIPTION
        枚举工作目录下所有输出文件，计算 SHA256，生成 SHA256SUM.txt
        格式：hash  文件路径（兼容 sha256sum 工具验证）
    #>

    __WriteProgress "=== 完整性校验链构建开始 ==="
    __WriteHost "构建 SHA256 完整性校验链..." -Color "DarkCyan" -Level 2

    $sha256File = "SHA256SUM.txt"
    $sb = New-Object System.Text.StringBuilder

    # 头部元信息
    $null = $sb.AppendLine("# ============================================================")
    $null = $sb.AppendLine("# SHA256 完整性校验链")
    $null = $sb.AppendLine("# 主机名: $env:COMPUTERNAME")
    $null = $sb.AppendLine("# 采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $sb.AppendLine("# 操作员: $env:USERNAME")
    $null = $sb.AppendLine("# 工具: IR-Forensics.ps1")
    $null = $sb.AppendLine("# ============================================================")
    $null = $sb.AppendLine("")

    # 脚本自身 hash
    __SafeExec -Label "计算脚本自身hash" -Action {
        $scriptPath = Join-Path $script:__ScriptDir "light_zwh_IR-Forensics.ps1"
        if (Test-Path $scriptPath) {
            $scriptHash = __ComputeSHA256 $scriptPath
            $null = $sb.AppendLine("# 脚本自身: $scriptPath")
            $null = $sb.AppendLine("# 脚本SHA256: $scriptHash")
            $null = $sb.AppendLine("")
        }
    }

    # 枚举工作目录下所有文件（排除 SHA256SUM.txt 自身）
    $fileCount = 0
    __SafeExec -Label "枚举证据文件" -Action {
        $allFiles = Get-ChildItem -Path $script:__WorkRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne "SHA256SUM.txt" } |
            Sort-Object { $_.FullName }

        foreach ($af in $allFiles) {
            # 计算相对路径
            $relPath = $af.FullName.Replace($script:__WorkRoot, "").TrimStart("\", "/")
            $hash = __ComputeSHA256 $af.FullName

            # 格式：hash  文件路径（兼容 sha256sum 工具）
            $null = $sb.AppendLine("$hash  $relPath")
            $fileCount++
        }
    }

    # 尾部
    $null = $sb.AppendLine("")
    $null = $sb.AppendLine("# 文件总数: $fileCount")
    $null = $sb.AppendLine("# 生成时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")

    # 写入文件
    __OutFile -Content $sb.ToString() -RelativePath $sha256File
    __AppendSummary -Name "SHA256完整性校验链" -FilePath $sha256File -RecordCount "$fileCount 个文件"

    # 对 SHA256SUM.txt 自身计算 hash 并输出到控制台
    $sha256SumPath = Join-Path $script:__WorkRoot $sha256File
    if (Test-Path $sha256SumPath) {
        $selfHash = __ComputeSHA256 $sha256SumPath
        Write-Host ""
        Write-Host "  [完整性校验] SHA256SUM.txt 自身哈希:" -ForegroundColor Cyan
        Write-Host "  $selfHash  SHA256SUM.txt" -ForegroundColor White
        Write-Host "  （验证命令: certutil -hashfile SHA256SUM.txt SHA256）" -ForegroundColor DarkGray
        Write-Host ""
        __WriteProgress "SHA256SUM.txt 自身哈希: $selfHash"
    }

    __WriteProgress "=== 完整性校验链构建完成（$fileCount 个文件） ==="
}

# ============================================================
# 数据打包与输出
# ============================================================

function Invoke-DataPackaging {
    <#
    .SYNOPSIS
        巡检数据打包与归档
    #>

    __WriteProgress "=== 数据打包开始 ==="
    __RandomSleep

    # 1) 生成摘要索引
    $summaryFile = "_Summary_Report.txt"
    $summarySb = New-Object System.Text.StringBuilder

    $null = $summarySb.AppendLine("========================================")
    $null = $summarySb.AppendLine("  应急响应取证报告 - 主索引")
    $null = $summarySb.AppendLine("========================================")
    $null = $summarySb.AppendLine("主机名: $env:COMPUTERNAME")
    $null = $summarySb.AppendLine("采集时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $null = $summarySb.AppendLine("管理员权限: $(__IsAdmin)")
    $null = $summarySb.AppendLine("SYSTEM 账户: $(__IsSystem)")
    $null = $summarySb.AppendLine("日志采集天数: $($script:__LogDays)")
    $null = $summarySb.AppendLine("")
    $null = $summarySb.AppendLine("Archive Password: $($script:__ZipPassword)")
    if ($script:__GeneratedZipPassword) {
        $null = $summarySb.AppendLine("Password Source: AUTO-GENERATED (COMPUTERNAME_SHA256 + Timestamp)")
    } else {
        $null = $summarySb.AppendLine("Password Source: USER-PROVIDED")
    }
    $null = $summarySb.AppendLine("")
    $null = $summarySb.AppendLine("| 采集项 | 文件路径 | 记录数 |")
    $null = $summarySb.AppendLine("|--------|----------|--------|")

    foreach ($item in $script:__SummaryItems) {
        $null = $summarySb.AppendLine($item)
    }

    # 时间线条目
    $null = $summarySb.AppendLine("")
    $null = $summarySb.AppendLine("=== 统一时间线 ===")
    $timelineCsvPath = Join-Path $script:__WorkRoot "Timeline.csv"
    if (Test-Path $timelineCsvPath) {
        try {
            $tlContent = [System.IO.File]::ReadAllText($timelineCsvPath, [System.Text.Encoding]::UTF8)
            $tlLines = $tlContent -split "`n"
            $tlDataLines = ($tlLines | Where-Object { $_.Trim().Length -gt 0 -and $_ -notmatch "^Timestamp,Source" }).Count
            $null = $summarySb.AppendLine("Timeline.csv | $tlDataLines 条记录")
        } catch {
            $null = $summarySb.AppendLine("Timeline.csv | 读取失败")
        }
    } else {
        $null = $summarySb.AppendLine("Timeline.csv | 未生成")
    }

    $null = $summarySb.AppendLine("")
    $null = $summarySb.AppendLine("=== 诊断跳过项 ===")
    if ($script:__SkipModules.Count -gt 0) {
        foreach ($sm in $script:__SkipModules) {
            $null = $summarySb.AppendLine("- 由于终端策略，${sm}采集未执行")
        }
    } else {
        $null = $summarySb.AppendLine("无跳过项")
    }

    # 占位：加密状态标记（将在打包后更新）
    $script:__ZipEncrypted = $false

    # 记录脚本自身哈希（操作留痕，在打包前写入摘要）
    __SafeExec -Label "记录脚本哈希" -Action {
        # 使用脚本顶层已保存的路径（函数内 $MyInvocation 指向当前函数而非脚本）
        $scriptPath = Join-Path $script:__ScriptDir "IR-Forensics.ps1"
        if ($scriptPath -and (Test-Path $scriptPath)) {
            $scriptHash = __ComputeSHA256 $scriptPath
            $scriptItem = Get-Item $scriptPath -Force -ErrorAction SilentlyContinue
            $scriptSizeKB = if ($scriptItem) { [math]::Round($scriptItem.Length / 1KB, 2) } else { "N/A" }
            $null = $summarySb.AppendLine("")
            $null = $summarySb.AppendLine("=== 脚本操作留痕 ===")
            $null = $summarySb.AppendLine("脚本路径: $scriptPath")
            $null = $summarySb.AppendLine("脚本SHA256: $scriptHash")
            $null = $summarySb.AppendLine("脚本大小(KB): $scriptSizeKB")
            $null = $summarySb.AppendLine("留痕时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
            __WriteProgress "脚本哈希已记录: $scriptHash"
        }
    }

    __OutFile -Content $summarySb.ToString() -RelativePath $summaryFile

    # 1.5) 构建完整性校验链（在 ZIP 打包前）
    __BuildIntegrityChain

    # 2) ZIP 打包（优先7-Zip加密，否则Shell.Application COM）
    $hostname = $env:COMPUTERNAME
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $zipName = "${hostname}_Report_${timestamp}.zip"
    $zipPath = Join-Path (Split-Path $script:__WorkRoot -Parent) $zipName

    __WriteProgress "正在打包: $zipName"

    # 优先使用 7-Zip（支持密码加密），否则使用 Shell.Application COM
    __WriteHost "创建归档文件..." -Color "DarkCyan" -Level 2
    $sevenZipPaths = @(
        "$env:ProgramFiles\7-Zip\7z.exe",
        "${env:ProgramFiles(x86)}\7-Zip\7z.exe",
        "$env:ProgramW6432\7-Zip\7z.exe"
    )
    $sevenZip = $null
    foreach ($szp in $sevenZipPaths) {
        if (Test-Path $szp) {
            $sevenZip = $szp
            break
        }
    }

    if ($sevenZip) {
        # 使用 7-Zip 加密打包
        $script:__ZipEncrypted = $true
        __SafeExec -Label "7-Zip加密打包" -Action {
            $sevenZipArgs = "a -tzip -p`"$($script:__ZipPassword)`" -mx=5 `"$zipPath`" `"$($script:__WorkRoot)\*`""
            $szResult = __RunCmd $sevenZip $sevenZipArgs 300000
            __WriteProgress "7-Zip 打包结果: $szResult"
        }
    } else {
        # 使用 Shell.Application COM 对象打包（兼容 PS2.0，但无法加密）
        __WriteProgress "7-Zip 不可用，使用 Shell.Application COM 打包（无加密）"

        __SafeExec -Label "创建ZIP包" -Action {
            # 创建空 ZIP 文件（带标准 ZIP 头）
            $zipHeader = [char]0x50 + [char]0x4B + [char]0x05 + [char]0x06 + ("`0" * 18)
            [System.IO.File]::WriteAllText($zipPath, $zipHeader, [System.Text.Encoding]::ASCII)

            $shellApp = New-Object -ComObject Shell.Application
            $zipFolder = $shellApp.Namespace($zipPath)
            $srcFolder = $shellApp.Namespace($script:__WorkRoot)

            if ($zipFolder -and $srcFolder) {
                # 复制所有项目到 ZIP
                $items = $srcFolder.Items()
                $zipFolder.CopyHere($items, 0x14)  # 0x14 = 无进度 + 无确认

                # 等待打包完成（COM 操作是异步的）
                $waitCount = 0
                $maxWait = 120
                while ($waitCount -lt $maxWait) {
                    Start-Sleep -Seconds 2
                    try {
                        $fileInfo = Get-Item $zipPath -Force -ErrorAction SilentlyContinue
                        if ($fileInfo -and $fileInfo.Length -gt 22) {
                            $size1 = $fileInfo.Length
                            Start-Sleep -Seconds 2
                            $fileInfo2 = Get-Item $zipPath -Force -ErrorAction SilentlyContinue
                            $size2 = $fileInfo2.Length
                            if ($size1 -eq $size2 -and $size2 -gt 22) {
                                break
                            }
                        }
                    } catch {}
                    $waitCount++
                }
            }
        }
    }

    # 3) 验证 ZIP
    $zipCreated = $false
    if (Test-Path $zipPath) {
        $zipItem = Get-Item $zipPath -Force -ErrorAction SilentlyContinue
        if ($zipItem -and $zipItem.Length -gt 22) {
            $zipCreated = $true
            $zipSizeMB = [math]::Round($zipItem.Length / 1MB, 2)
            __WriteProgress "ZIP 打包完成: $zipPath ($zipSizeMB MB)"
        }
    }

    if (-not $zipCreated) {
        __WriteProgress "[WARN] ZIP 打包可能失败，尝试备用方式..."
        # 备用：直接复制工作目录到最终位置
        $backupDir = Join-Path (Split-Path $script:__WorkRoot -Parent) "${hostname}_Report_${timestamp}"
        __SafeExec -Label "备用方式复制数据" -Action {
            Copy-Item -Path $script:__WorkRoot -Destination $backupDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    __RandomSleep

    # 4) 安全擦除工作目录明文文件
    __WriteProgress "正在安全擦除工作目录..."
    __WriteHost "安全擦除工作目录明文文件..." -Color "DarkCyan" -Level 2
    __SafeExec -Label "安全擦除" -Action {
        # 分块随机覆写后删除（避免 OOM，不使用 cipher /w）
        $allFiles = Get-ChildItem -Path $script:__WorkRoot -Recurse -File -Force -ErrorAction SilentlyContinue
        $chunkSize = 4096
        $chunk = New-Object byte[] $chunkSize
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        foreach ($af in $allFiles) {
            $stream = $null
            try {
                $stream = [System.IO.File]::OpenWrite($af.FullName)
                while ($stream.Position -lt $af.Length) {
                    $rng.GetBytes($chunk)
                    $toWrite = [Math]::Min($chunkSize, $af.Length - $stream.Position)
                    $stream.Write($chunk, 0, $toWrite)
                }
            } catch {
                __WriteProgress "[WARN] 覆写文件失败: $($af.FullName) - $($_.Exception.Message)"
            } finally {
                if ($stream) { try { $stream.Close() } catch {} }
            }
            try { Remove-Item $af.FullName -Force -ErrorAction SilentlyContinue } catch {}
        }
        if ($rng) { $rng.Dispose() }
    }

    # 5) 删除工作目录
    __SafeExec -Label "清理工作目录" -Action {
        # 多次尝试删除
        for ($i = 0; $i -lt 5; $i++) {
            try {
                Remove-Item -Path $script:__WorkRoot -Recurse -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Seconds 2
            }
        }
    }

    # 输出最终结果
    if ($zipCreated) {
        $zipSizeMB = [math]::Round((Get-Item $zipPath -Force).Length / 1MB, 2)
        if ($script:__ZipEncrypted) {
            Write-Host ""
            Write-Host "  [+] 加密归档: $zipPath ($zipSizeMB MB)" -ForegroundColor Green
        } else {
            Write-Host ""
            Write-Host "  [!] 未加密归档: $zipPath ($zipSizeMB MB)" -ForegroundColor Yellow
            Write-Host "  [!] 7-Zip 不可用，ZIP 未加密，请手动保护文件" -ForegroundColor Yellow
        }
    }

    # 更新摘要报告中的加密状态标注（写入 ZIP 旁的独立标记文件）
    if (-not $script:__ZipEncrypted) {
        $warningFile = Join-Path (Split-Path $script:__WorkRoot -Parent) "${hostname}_Report_${timestamp}_WARNING.txt"
        $warningContent = "WARNING: ZIP archive is NOT encrypted (7-Zip not available).`r`nPlease protect the archive file manually before transfer.`r`n"
        try {
            [System.IO.File]::WriteAllText($warningFile, $warningContent, [System.Text.Encoding]::UTF8)
        } catch {}
    }

    __WriteProgress "=== 数据打包与清理完成 ==="
}

# ============================================================
# 主入口：日常巡检流程
# ============================================================

function Start-IRForensics {
    <#
    .SYNOPSIS
        Windows 应急响应取证主入口，用于护网/攻防演练场景的数据提取与溯源分析
    .PARAMETER LogDays
        采集日志的天数范围，默认7天
    .PARAMETER ZipPassword
        ZIP归档加密密码，不指定则自动生成
    .PARAMETER Fast
        快速模式，跳过所有延迟
    .PARAMETER Stealth
        隐蔽模式，添加随机延迟降低 EDR 告警（默认不延迟）
    .PARAMETER AutoMemoryDump
        自动执行内存转储（需检测到 winpmem/DumpIt/Magnet RAM Capture）
    .EXAMPLE
        powershell -NoProfile -ExecutionPolicy Bypass -File .\IR-Forensics.ps1
        powershell -NoProfile -ExecutionPolicy Bypass -File .\IR-Forensics.ps1 -LogDays 14 -Fast
        powershell -NoProfile -ExecutionPolicy Bypass -File .\IR-Forensics.ps1 -Stealth
        powershell -NoProfile -ExecutionPolicy Bypass -File .\IR-Forensics.ps1 -ZipPassword "MyP@ss"
    .NOTES
        Recommended execution: powershell -NoProfile -ExecutionPolicy Bypass -File .\IR-Forensics.ps1
    #>
    param(
        [int]$LogDays = 7,
        [string]$ZipPassword = '',
        [switch]$Fast,
        [switch]$Stealth,
        [switch]$AutoMemoryDump
    )

    $script:__LogDays = $LogDays
    $script:__FastMode = $Fast.IsPresent
    $script:__StealthMode = $Stealth.IsPresent
    $script:__AutoMemoryDump = $AutoMemoryDump.IsPresent

    # 应用 ZIP 密码（如果函数参数覆盖了脚本参数）
    if (-not [string]::IsNullOrEmpty($ZipPassword)) {
        $script:__ZipPassword = $ZipPassword
        $script:__GeneratedZipPassword = $null
    } elseif ([string]::IsNullOrEmpty($script:__ZipPassword)) {
        try {
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            $compNameBytes = [System.Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME)
            $hashBytes = $sha256.ComputeHash($compNameBytes)
            $sha256.Clear()
            $hexPart = [BitConverter]::ToString($hashBytes, 0, 4).Replace("-", "")
            $tsPart = (Get-Date -Format "HHmmss")
            $script:__ZipPassword = "${hexPart}_${tsPart}"
            $script:__GeneratedZipPassword = $script:__ZipPassword
        } catch {
            $script:__ZipPassword = "Def4ult_$(Get-Date -Format 'HHmmss')"
            $script:__GeneratedZipPassword = $script:__ZipPassword
        }
    }

    # 检测 PowerShell 版本并记录
    $psVer = $PSVersionTable.PSVersion
    __WriteProgress "PowerShell 版本: $psVer (Major: $($script:__PSMajor))"

    # 初始化工作目录
    __WriteHost "初始化工作目录..." -Color "Gray"
    __InitWorkDir

    # 尝试以 Bypass 方式重新执行（如果当前受限）
    try {
        $execPolicy = Get-ExecutionPolicy -ErrorAction SilentlyContinue
        __WriteProgress "当前执行策略: $execPolicy"
    } catch {}

    # 权限提示
    if (-not (__IsAdmin)) {
        Write-Host "[提示] 当前非管理员权限，部分采集项（安全日志、服务详情等）将受限" -ForegroundColor Yellow
        __WriteProgress "非管理员权限运行，部分采集受限"
    }

    # 启动总计时
    $globalTimer = [System.Diagnostics.Stopwatch]::StartNew()

    # ---- 执行巡检模块 ----
    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "  IR-Forensics - Windows 应急响应取证" -ForegroundColor Cyan
    Write-Host "  作者: zwh_light" -ForegroundColor Cyan
    Write-Host "  主机: $env:COMPUTERNAME | 日志范围: $($script:__LogDays)天 | 步骤: 16" -ForegroundColor Cyan
    if ($script:__FastMode) {
        Write-Host "  快速模式已启用（跳过所有延迟）" -ForegroundColor Yellow
    }
    if ($script:__StealthMode) {
        Write-Host "  隐蔽模式已启用（随机延迟降低 EDR 告警）" -ForegroundColor Yellow
    }
    if ($script:__AutoMemoryDump) {
        Write-Host "  自动内存转储已启用" -ForegroundColor Yellow
    }
    Write-Host "========================================" -ForegroundColor Cyan

    # 模块零：诊断前置
    __StepStart
    __WriteHost "[1/16] 环境诊断..." -Color "Cyan"
    Invoke-PreCheckDiagnostics
    __StepEnd

    # 模块一：基础信息
    __StepStart
    __WriteHost "[2/16] 基础信息采集..." -Color "Cyan"
    Invoke-SystemInfoCollection
    __StepEnd

    # 模块二：用户与权限
    __StepStart
    __WriteHost "[3/16] 用户与权限分析..." -Color "Cyan"
    Invoke-UserPrivilegeCollection
    __StepEnd

    # 模块三：进程服务网络
    __StepStart
    __WriteHost "[4/16] 进程·服务·网络采集..." -Color "Cyan"
    Invoke-LiveResponseCollection
    __StepEnd

    # 模块四：持久化与启动项
    __StepStart
    __WriteHost "[5/16] 持久化痕迹扫描..." -Color "Cyan"
    Invoke-PersistenceCollection
    __StepEnd

    # 模块五：关键日志
    __StepStart
    __WriteHost "[6/16] 事件日志提取..." -Color "Cyan"
    Invoke-EventLogCollection
    __StepEnd

    # 模块六：痕迹与历史
    __StepStart
    __WriteHost "[7/16] 操作痕迹与历史..." -Color "Cyan"
    Invoke-HistoryCollection
    __StepEnd

    # 模块七：Web巡检
    __StepStart
    __WriteHost "[8/16] Web 服务器审计..." -Color "Cyan"
    Invoke-WebCheckCollection
    __StepEnd

    if ($script:__HasWebServer) {
    # 模块八：WebShell 文件检测
    __StepStart
    __WriteHost "[9/16] WebShell 文件扫描..." -Color "Cyan"
    Invoke-WebShellDetection
    __StepEnd

    # 模块九：内存马检测
    __StepStart
    __WriteHost "[10/16] 内存马检测..." -Color "Cyan"
    Invoke-MemoryHorseDetection
    __StepEnd
    } else {
        __WriteHost "[9-10/16] 跳过: 未检测到Web服务器" -Color "DarkGray"
        __WriteProgress "[9-10/16] 跳过WebShell与内存马检测 - 未发现Web服务器"
    }
    # 模块十：文件与注册表关键项
    __StepStart
    __WriteHost "[11/16] 文件与注册表关键项..." -Color "Cyan"
    Invoke-FileSystemAndRegistryCollection
    __StepEnd

    # 模块十一：取证增强采集
    __StepStart
    __WriteHost "[12/16] 取证增强采集..." -Color "Cyan"
    Invoke-ForensicEnhancementCollection
    __StepEnd

    # 模块十二：统一时间线构建
    __StepStart
    __WriteHost "[13/16] 统一时间线构建..." -Color "Cyan"
    __BuildUnifiedTimeline
    __StepEnd

    # 模块十二点五：统一取证JSON报告（含实体关联层）
    __StepStart
    __WriteHost "[14/16] 取证报告构建（含实体关联）..." -Color "Cyan"
    __BuildForensicReport
    __StepEnd

    # 模块十二点六：自动化攻击链推断
    __StepStart
    __WriteHost "[15/16] 攻击链自动推断..." -Color "Cyan"
    __AnalyzeAttackChain
    __StepEnd

    # 数据打包
    __StepStart
    __WriteHost "[16/16] 数据打包与清理..." -Color "Cyan"
    Invoke-DataPackaging
    __StepEnd

    $globalTimer.Stop()
    Write-Host ""
    Write-Host "========================================" -ForegroundColor Green
    Write-Host "  巡检完成: $($globalTimer.Elapsed.ToString('mm\:ss')) 总耗时" -ForegroundColor Green
    Write-Host "========================================" -ForegroundColor Green
}

# ---- 脚本启动 ----
# 支持直接运行或作为模块加载
# 使用 MyInvocation 的 InvocationName 来判断是否为直接运行
if ($MyInvocation.InvocationName -ne '.') {
    Start-IRForensics @PSBoundParameters
}
