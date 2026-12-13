param(
    [ValidateSet("all", "wx", "qq")]
    [string]$Source = "all",
    [string]$DbStorage = "",
    [string]$QqDb = "",
    [int]$Port = 5050,
    [switch]$SkipExtract,
    [switch]$SkipDecrypt
)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location $PSScriptRoot

Write-Host "=== 本地聊天记录只读查看器（微信 4.x / QQNT 9.9.x）===" -ForegroundColor Cyan

# 检查依赖（用 find_spec 避免 stderr 导致 PowerShell 5.1 误中断）
python -c "import importlib.util, sys; sys.exit(0 if all(importlib.util.find_spec(m) for m in ('flask','Crypto','zstandard')) else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Host "[*] 正在安装 Python 依赖..." -ForegroundColor Yellow
    python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] 依赖安装失败，请检查 Python/pip 环境。" -ForegroundColor Red
        exit 1
    }
}

$wxArgs = @()
if ($DbStorage) { $wxArgs += $DbStorage }

$qqArgs = @()
if ($QqDb) { $qqArgs += $QqDb }

$wxOk = $false
$qqOk = $false

# ---- 微信 4.x ----
if ($Source -in @("all", "wx")) {
    $hasWxProc = [bool](Get-Process -Name "Weixin" -ErrorAction SilentlyContinue)
    if (-not $SkipExtract) {
        if ($hasWxProc) {
            Write-Host "[WX 1/2] 正在从运行中的微信 4.x 提取只读密钥..." -ForegroundColor Green
            python -X utf8 src\extract_keys_v4.py @wxArgs
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[WX] 提取密钥失败（若仅查看 QQ 可忽略，或以管理员权限重试）。" -ForegroundColor Yellow
            }
        } else {
            Write-Host "[WX] 未检测到运行中的 Weixin.exe，跳过微信提钥。" -ForegroundColor DarkYellow
        }
    }
    if (-not $SkipDecrypt) {
        if (Test-Path (Join-Path $PSScriptRoot "wx4_keys.json")) {
            Write-Host "[WX 2/2] 正在解密微信本地数据库并合并 WAL..." -ForegroundColor Green
            python -X utf8 src\decrypt_final_v4.py @wxArgs
            if ($LASTEXITCODE -eq 0) { $wxOk = $true }
        } else {
            Write-Host "[WX] 未找到 wx4_keys.json，跳过微信解密。" -ForegroundColor DarkYellow
        }
    } else {
        $wxOk = $true
    }
}

# ---- QQNT 9.9.x ----
if ($Source -in @("all", "qq")) {
    $hasQqProc = [bool](Get-Process -Name "QQ" -ErrorAction SilentlyContinue)
    if (-not $SkipExtract) {
        if ($hasQqProc) {
            Write-Host "[QQ 1/2] 正在从运行中的 QQNT 提取只读密钥..." -ForegroundColor Cyan
            python -X utf8 src\extract_keys_qq.py @qqArgs
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[QQ] 提取密钥失败（若仅查看微信可忽略，或以管理员权限重试）。" -ForegroundColor Yellow
            }
        } else {
            Write-Host "[QQ] 未检测到运行中的 QQ.exe，跳过 QQ 提钥。" -ForegroundColor DarkYellow
        }
    }
    if (-not $SkipDecrypt) {
        if (Test-Path (Join-Path $PSScriptRoot "qq_keys.json")) {
            Write-Host "[QQ 2/2] 正在解密 QQNT 本地数据库并合并 WAL..." -ForegroundColor Cyan
            python -X utf8 src\decrypt_qq.py @qqArgs
            if ($LASTEXITCODE -eq 0) { $qqOk = $true }
        } else {
            Write-Host "[QQ] 未找到 qq_keys.json，跳过 QQ 解密。" -ForegroundColor DarkYellow
        }
    } else {
        $qqOk = $true
    }
}

if (-not $wxOk -and -not $qqOk) {
    Write-Host "[!] 微信和 QQ 均未成功解密，请确认至少有一个客户端已登录运行后重试。" -ForegroundColor Red
    exit 1
}

$serverArgs = @("--source", $Source, "--host", "127.0.0.1", "--port", "$Port")
if ($DbStorage) { $serverArgs = @($DbStorage) + $serverArgs }
if ($QqDb) { $serverArgs += @("--qq-dir", $QqDb) }

Write-Host "[*] 正在启动本机只读服务: http://127.0.0.1:$Port/" -ForegroundColor Green
Write-Host "    顶部可一键切换 微信 / QQ，按 Ctrl+C 可停止服务。" -ForegroundColor DarkGray
python -X utf8 src\api_server.py @serverArgs
