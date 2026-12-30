# EasyTier 叠加网 + 远程桌面画质探针（在【发起控制的那台】Windows 上跑）
#
# 用途：画面糊的时候，用数据分清是网络、叠加网中转，还是远程桌面自己降质。
# 三层归因见 SKILL.md §4c。本脚本取证第 1、2 层，并确认第 3 层的连接形态。
# 只读，不改任何东西，不需要管理员。
#
# 用法（会话开着的时候跑，糊的时候跑最有价值）:
#   powershell -NoProfile -ExecutionPolicy Bypass -File quality_probe.ps1 -Target <组网设备IP> -Seconds 30
#   ... -RelayHostHint <服务器组网IP>        # 告诉它哪台是合法中转（服务器），否则只报是谁
#   ... -Trace                             # 卡住时看走到哪一步（trace 文件路径会打印出来）
#   ... -WithRetrans                       # 额外取 TCP 重传（这台机器上慢到 ~2 分钟，默认关）
param(
  [Parameter(Mandatory=$true)][string]$Target,
  [int]$Seconds = 30,
  [string]$Adapter = 'et_*',
  [string]$RelayHostHint = '',
  [int]$DirectPort = 21118,
  [switch]$Trace,
  [switch]$WithRetrans
)

$ErrorActionPreference = 'SilentlyContinue'
# PS 5.1 下 native 命令的 stderr 重定向（`2>$null`）与 `| Out-Host` 都可能死锁：
# 所有外部命令一律 (a) 不接 2>$null，(b) 需要过滤时先赋值给变量，(c) 大输出走临时文件。
$script:TraceFile = Join-Path $env:TEMP 'quality_probe.trace.txt'
if ($Trace) { Set-Content -Path $script:TraceFile -Value '' -Encoding UTF8 }
function Tr($m) { if ($Trace) { Add-Content -Path $script:TraceFile -Value ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) -Encoding UTF8 } }

Write-Host "== 画质探针 $Target  计划 $Seconds 次采样  $(Get-Date -Format 'HH:mm:ss')"
Tr "start"

# ---------- 1. 远程桌面走的是哪条路（第 3 层的连接形态）----------
Tr "step1 begin"
$conns = @(Get-NetTCPConnection -RemoteAddress $Target -State Established)
Tr "step1 conns=$($conns.Count)"
if ($conns.Count -gt 0) {
  foreach ($c in $conns) {
    $proc = (Get-Process -Id $c.OwningProcess).ProcessName
    Write-Host ("  会话连接: {0}:{1} -> {2}:{3}  进程={4}" -f $c.LocalAddress,$c.LocalPort,$c.RemoteAddress,$c.RemotePort,$proc)
  }
  if (-not ($conns | Where-Object { $_.RemotePort -eq $DirectPort })) {
    Write-Host "  [!] 没有 $DirectPort 端口的连接 —— 可能不是直连，去查远程桌面自己的中继/ID 连接" -ForegroundColor Yellow
  }
} else {
  $rdsk = @(Get-Process | Where-Object { $_.ProcessName -match 'RustDesk' } | Select-Object -ExpandProperty Id)
  $other = @(Get-NetTCPConnection -State Established | Where-Object {
    ($_.RemotePort -in 21114..21119 -or $rdsk -contains $_.OwningProcess) -and $_.RemoteAddress -notmatch '^127\.'
  })
  if ($other.Count -gt 0) {
    Write-Host "  [!] 有远程桌面连接，但没一条连到 $Target ：" -ForegroundColor Yellow
    foreach ($o in $other) {
      Write-Host ("      {0}:{1} 进程={2}" -f $o.RemoteAddress, $o.RemotePort, (Get-Process -Id $o.OwningProcess).ProcessName)
    }
    Write-Host "      → 第 3 层：走的是工具的公网/自建中继，跟叠加网无关"
  } else {
    Write-Host "  [!] 没有任何远程桌面连接 —— 先把会话打开再跑" -ForegroundColor Yellow
  }
}
Tr "step1 done"

# ---------- 2. TCP 重传（默认不做！）----------
# ⚠️ 实测这台机器上 `netstat -s -p tcp` 单次要 68 秒（不是死锁，是真的慢），
#    而且它是**机器全局计数器**，不按连接分，两次相减还得夹着采样窗口——性价比极低。
#    所以默认不取；要取就显式加 -WithRetrans，并接受多花 2 分钟。
#    另外 netstat 的 stdout 直接接管道在这台机器上也会挂，必须走临时文件。
function Get-TcpRetrans {
  $f = Join-Path $env:TEMP ('nsstat_' + [Guid]::NewGuid().ToString('N') + '.txt')
  Tr "netstat begin $f"
  cmd /c "netstat -s -p tcp > `"$f`" 2>nul"
  Tr "netstat cmd returned"
  $hit = Get-Content $f | Select-String -Pattern '重新传输|Retransmit' | Select-Object -First 1
  Remove-Item $f -Force
  if ($hit -and "$hit" -match '=\s*([\d,]+)\s*$') { return [int64]($Matches[1].Replace(',','')) }
  return -1
}
$n0 = -1
if ($WithRetrans) { $n0 = Get-TcpRetrans }

# ---------- 3. 采样窗口：网卡字节增量 + ICMP RTT ----------
$a0 = Get-NetAdapterStatistics -Name $Adapter | Select-Object -First 1
if (-not $a0) { Write-Host "  [!] 找不到叠加网卡 $Adapter（先跑 Get-NetAdapter 看名字）" -ForegroundColor Yellow }
Tr "step3 adapter=$($a0.Name)"

$rtt = @(); $sent = 0
$win = [Diagnostics.Stopwatch]::StartNew()
for ($i = 1; $i -le $Seconds; $i++) {
  $sent++
  $o = ping -n 1 -w 1000 $Target
  $txt = ($o -join ' ')
  if ($txt -match '(\d+)\s*ms') { $rtt += [int]$Matches[1] }
  if ($Trace -and ($i % 5 -eq 0)) { Tr "ping $i/$Seconds" }
}
$a1 = Get-NetAdapterStatistics -Name $Adapter | Select-Object -First 1
$elapsed = [math]::Round([math]::Max(1, $win.Elapsed.TotalSeconds), 1)
$n1 = -1
if ($WithRetrans) { $n1 = Get-TcpRetrans }
Tr "step3 done"

# ---------- 4. 报告 ----------
$rx = [int64]$a1.ReceivedBytes - [int64]$a0.ReceivedBytes
$tx = [int64]$a1.SentBytes    - [int64]$a0.SentBytes
$rt = if ($n0 -ge 0 -and $n1 -ge 0) { $n1 - $n0 } else { -1 }

if ($rtt.Count -eq 0) {
  Write-Host "  ICMP 全部超时：叠加网没通，或目标禁 ping（EasyTier 默认代答 ping，禁了就是没通）" -ForegroundColor Red
  $loss = 100; $avg = 99999; $sd = 0; $mx = 0; $mn = 0
} else {
  # ⚠️ 不要改回 Measure-Object -Average -Maximum -StandardDeviation：
  #    5.1 下不带 -Property 用 -StandardDeviation 会**静默失败**（错误被 SilentlyContinue 吞掉），
  #    结果是 avg/max/σ 全空，看着像"没有丢包也没有延迟"。手算，别赌。
  $sum = 0; $mx = 0; $mn = 999999
  foreach ($v in $rtt) { $sum += $v; if ($v -gt $mx) { $mx = $v }; if ($v -lt $mn) { $mn = $v } }
  $avg = $sum / $rtt.Count
  $vs = 0; foreach ($v in $rtt) { $vs += ($v - $avg) * ($v - $avg) }
  $sd = if ($rtt.Count -gt 1) { [math]::Sqrt($vs / ($rtt.Count - 1)) } else { 0 }
  $avg = [math]::Round($avg, 1); $sd = [math]::Round($sd, 1)
  $loss = [math]::Round((1 - $rtt.Count / [math]::Max(1,$sent)) * 100, 1)
}
Write-Host ("  采样窗口 {0}s / 发出 {1} 个 ICMP，回复 {2} 个（丢包 {3}%）" -f $elapsed, $sent, $rtt.Count, $loss)
Write-Host ("  RTT min={3} avg={0} max={1} 抖动σ={2} ms" -f $avg, $mx, $sd, $mn)
Write-Host ("  叠加网卡增量: 收 {0:N2} Mbps / 发 {1:N2} Mbps（画面静止时接近 0 是正常的）" -f `
  ($rx * 8 / $elapsed / 1Mb), ($tx * 8 / $elapsed / 1Mb))
if (-not $WithRetrans) {
  Write-Host "  TCP 重传: 未采样（默认关；-WithRetrans 才取，这台机器上要多花约 2 分钟）"
} elseif ($rt -lt 0) {
  Write-Host "  TCP 重传: 取不到（netstat 解析失败）"
} elseif ($rt -eq 0) {
  Write-Host "  TCP 重传增量: 0"
} else {
  Write-Host ("  TCP 重传增量: {0}（机器全局，含其他应用）" -f $rt) -ForegroundColor Yellow
}

# ---------- 5. 第 2 层：谁在转发 ----------
Write-Host "  -- 第 2 层：下一跳是谁 --"
$cli = (Get-Command easytier-cli -ErrorAction SilentlyContinue).Source
if ($cli) {
  $rf = Join-Path $env:TEMP ('et_route_' + [Guid]::NewGuid().ToString('N') + '.json')
  cmd /c "`"$cli`" -o json route > `"$rf`" 2>nul"
  $routes = Get-Content $rf | ConvertFrom-Json
  Remove-Item $rf -Force
  foreach ($r in $routes) {
    if ($r.ipv4 -like "$Target*") {
      switch ($r.next_hop_ipv4) {
        'DIRECT' { Write-Host "    $Target 下一跳=DIRECT（直连，无中转）✅" }
        '-'      { Write-Host "    这是本机" }
        default  {
          if ($RelayHostHint -and $r.next_hop_ipv4 -like "$RelayHostHint*") {
            Write-Host ("    {0} 经 {1} 中转 = 指定的服务器 ✅" -f $Target, $r.next_hop_ipv4)
          } else {
            Write-Host ("    {0} 经 {1} 中转 —— 这台设备在转发，按 clients.md §0b 关掉它" -f $Target, $r.next_hop_ipv4) -ForegroundColor Red
          }
        }
      }
      if ($r.next_hop_ipv4_lat_first -and $r.next_hop_ipv4_lat_first -notin @('-','DIRECT')) {
        Write-Host ("      （latency_first 会改道 {0} —— 别开它）" -f $r.next_hop_ipv4_lat_first)
      }
    }
  }
} else {
  Write-Host "    本机没有 easytier-cli（QtEasyTier 不开放 RPC）→ 用 GUI 路由页看 next_hop" -ForegroundColor Yellow
}

# ---------- 6. 结论 ----------
Write-Host ""
Write-Host "== 判定 ==" -ForegroundColor Cyan
if ($loss -ge 1 -or $rt -gt 20) {
  Write-Host "  第 1 层（链路本身）可疑：有丢包或重传。先修接入链路——改中转策略不会让画面变清晰。"
} elseif ($rtt.Count -gt 0 -and $avg -lt 60 -and $loss -lt 1) {
  Write-Host "  网络是干净的（丢包<1%、RTT 低、抖动小）→ 糊来自第 3 层：远程桌面自己的画质策略"
  Write-Host "  按顺序查这四条（都在发起端的会话设置里，不是服务器上）："
  Write-Host "    1) 编解码 + 4:4:4：日志里找 peer_info 的 supported_encoding.i444；"
  Write-Host "       若 h264/h265 为 false，当前的 H.265 只能 4:2:0，文字必发虚 → 改 VP9/AV1 并勾 i444"
  Write-Host "    2) ABR：日志出现 'Set fps to 13/26' 就是自适应在降规格 → 关自适应或改'图像质量优先'"
  Write-Host "    3) 缩放：本机 Windows 显示缩放(如 150%) + 窗口非 1:1 → 整幅被重采样；用'原始大小'或让远端分辨率与窗口整数匹配"
  Write-Host "    4) 两端版本不一致 → 先统一版本再测（编解码协商与画质策略都会变）"
} else {
  Write-Host "  数据不够定论（远端画面可能静止）。让远端有内容变化（拖窗口/放视频）再跑一次。"
}
if ($Trace) { Write-Host "  trace: $script:TraceFile" }
