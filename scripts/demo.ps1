# VeriKalkanı — Demo
#
# PostgreSQL ve MySQL için maskeleme ÖNCESİ (doğrudan DB) ve SONRASI (proxy)
# karşılaştırmasını gösterir. Uygulama açık veri çektiğini sanır; proxy PII'yı
# şeffafça maskeler.
#
# Önkoşullar:
#   docker compose up -d           (postgres + mysql çalışıyor olmalı)
#   go/bin/proxy.exe, go/bin/mysqltest.exe derli
#   rust/target/debug/examples/faz1_test.exe derli
#
# Çalıştırma:  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1

$ErrorActionPreference = "Stop"
$root      = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$faz1      = Join-Path $root "rust\target\debug\examples\faz1_test.exe"
$mysqltest = Join-Path $root "go\bin\mysqltest.exe"
$goProxy   = Join-Path $root "go\bin\proxy.exe"

function Section($t) { Write-Host "`n============================================================" -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Cyan; Write-Host "============================================================" -ForegroundColor Cyan }
function Sub($t)     { Write-Host "`n>>> $t" -ForegroundColor Yellow }

Section "VeriKalkani Demo - Seffaf PII Maskeleme Proxy'si"
Write-Host "Ayni veri; once dogrudan DB'den (acik), sonra proxy'den (maskeli)."

# ---------------- PostgreSQL ----------------
Section "PostgreSQL"

Sub "DOGRUDAN veritabani (:5432) - MASKESIZ"
$env:VK_TARGET = "127.0.0.1:5432"; & $faz1

Sub "PROXY uzerinden (:6432) - MASKELI"
$env:VK_QUIET = "1"
$pg = Start-Process -FilePath $goProxy -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 1
$env:VK_TARGET = "127.0.0.1:6432"; & $faz1
Stop-Process -Id $pg.Id -Force
Remove-Item Env:\VK_QUIET

# ---------------- MySQL ----------------
Section "MySQL"

Sub "DOGRUDAN veritabani (:3306) - MASKESIZ"
$env:VK_TARGET = "127.0.0.1:3306"; & $mysqltest

Sub "PROXY uzerinden (:6433, mysql modu) - MASKELI"
$env:VK_QUIET = "1"; $env:VK_PROTO = "mysql"; $env:VK_LISTEN = "127.0.0.1:6433"; $env:VK_UPSTREAM = "127.0.0.1:3306"
$my = Start-Process -FilePath $goProxy -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 1
$env:VK_TARGET = "127.0.0.1:6433"; & $mysqltest
Stop-Process -Id $my.Id -Force
Remove-Item Env:\VK_QUIET, Env:\VK_PROTO, Env:\VK_LISTEN, Env:\VK_UPSTREAM

Section "Demo bitti"
Write-Host "Ayni motor (internal/engine) iki DB protokolunu de maskeledi." -ForegroundColor Green
