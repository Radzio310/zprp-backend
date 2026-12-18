<#
.SYNOPSIS
  Probne odtworzenie nocnej kopii (R2) w Dockerze i porownanie z liczbami z produkcji.

.DESCRIPTION
  1. Pobiera z R2 najnowszy dump bazy i archiwum plikow (albo bierze pliki lokalne: -LocalDump/-LocalTar).
  2. Stawia postgres:<wersja z dumpa> w Dockerze i robi pg_restore.
  3. Porownuje liczby wierszy (i plikow) z JSON-em z tools/restore_drill/prod_counts.py.
  Kopia jest z nocy, wiec mniejsze liczby w tabelach pisanych na biezaco sa dopuszczalne;
  brak tabeli albo 0 wierszy przy niepustej produkcji to BLAD.

  Klucze R2 z env: BACKUP_S3_ENDPOINT, BACKUP_S3_BUCKET, BACKUP_S3_ACCESS_KEY_ID,
  BACKUP_S3_SECRET_ACCESS_KEY, opcjonalnie BACKUP_S3_PREFIX (domyslnie backups), BACKUP_S3_REGION.
  Pobieranie idzie przez obraz amazon/aws-cli (psql ani aws na Windowsie nie sa potrzebne).

.EXAMPLE
  railway ssh "python tools/restore_drill/prod_counts.py" > prod_counts.json
  .\restore_drill.ps1 -CountsJson .\prod_counts.json
#>
param(
  [Parameter(Mandatory = $true)][string]$CountsJson,
  [string]$WorkDir = (Join-Path $env:TEMP 'restore_drill'),
  [string]$LocalDump,
  [string]$LocalTar,
  [switch]$Keep
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$script:errors = New-Object System.Collections.ArrayList
$script:warns = New-Object System.Collections.ArrayList
$container = "restore-drill-$([guid]::NewGuid().ToString('N').Substring(0,8))"

function Fail([string]$msg) { Write-Host "BLAD: $msg" -ForegroundColor Red; Cleanup; exit 1 }
function Cleanup { if (-not $Keep) { docker rm -f $container 2>$null | Out-Null } }
function Step([string]$msg) { Write-Host "`n== $msg" -ForegroundColor Cyan }
function HumanSize([double]$b) {
  foreach ($u in 'B', 'KB', 'MB', 'GB') { if ($b -lt 1024) { return ('{0:N1} {1}' -f $b, $u) }; $b = $b / 1024 }
  return ('{0:N1} TB' -f $b)
}

# Ocena jednej pozycji: zwraca @{Level='OK'|'WARN'|'ERR'; Note=...}
function Compare-Count($prod, $rest) {
  if ($null -eq $rest) { return @{ Level = 'ERR'; Note = 'brak w odtworzonej kopii' } }
  if ($prod -gt 0 -and $rest -eq 0) { return @{ Level = 'ERR'; Note = '0 wierszy, a produkcja ma ' + $prod } }
  if ($rest -lt $prod) {
    $diff = $prod - $rest
    if ($diff -gt 20 -and ($diff / $prod) -gt 0.10) { return @{ Level = 'WARN'; Note = "mniej o $diff ($([math]::Round(100*$diff/$prod))%)" } }
    return @{ Level = 'OK'; Note = "mniej o $diff (zapisy po kopii)" }
  }
  return @{ Level = 'OK'; Note = '' }
}

if (-not (Test-Path $CountsJson)) { Fail "Nie ma pliku $CountsJson (uruchom prod_counts.py przez railway ssh)." }
$counts = Get-Content -Raw -Encoding UTF8 $CountsJson | ConvertFrom-Json
if (-not $counts.database -or -not $counts.database.tables) { Fail 'JSON nie wyglada na wynik prod_counts.py.' }
docker version --format '{{.Server.Version}}' 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'Docker nie dziala (uruchom Docker Desktop).' }

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$meta = @{}

# --- 1. Pobranie kopii -------------------------------------------------------
Step '1. Kopia do odtworzenia'
if ($LocalDump) {
  $dumpGz = (Resolve-Path $LocalDump).Path
  $tarFile = if ($LocalTar) { (Resolve-Path $LocalTar).Path } else { $null }
  Write-Host "Tryb lokalny: $dumpGz"
} else {
  foreach ($v in 'BACKUP_S3_ENDPOINT', 'BACKUP_S3_BUCKET', 'BACKUP_S3_ACCESS_KEY_ID', 'BACKUP_S3_SECRET_ACCESS_KEY') {
    if (-not [Environment]::GetEnvironmentVariable($v)) { Fail "Brak zmiennej srodowiskowej $v." }
  }
  $env:AWS_ACCESS_KEY_ID = $env:BACKUP_S3_ACCESS_KEY_ID
  $env:AWS_SECRET_ACCESS_KEY = $env:BACKUP_S3_SECRET_ACCESS_KEY
  $env:AWS_DEFAULT_REGION = if ($env:BACKUP_S3_REGION) { $env:BACKUP_S3_REGION } else { 'auto' }
  $bucket = $env:BACKUP_S3_BUCKET
  $prefix = if ($env:BACKUP_S3_PREFIX) { $env:BACKUP_S3_PREFIX.TrimEnd('/') } else { 'backups' }
  function Invoke-Aws {
    docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION -v "${WorkDir}:/work" amazon/aws-cli --endpoint-url $env:BACKUP_S3_ENDPOINT @args
  }
  function Get-Latest([string]$kind) {
    $key = (Invoke-Aws s3api list-objects-v2 --bucket $bucket --prefix "$prefix/$kind/daily/" --query 'sort_by(Contents,&LastModified)[-1].Key' --output text) | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0 -or -not $key -or $key -eq 'None') { return $null }
    return $key.Trim()
  }
  $dumpKey = Get-Latest 'postgres'
  if (-not $dumpKey) { Fail 'Nie znaleziono dumpa bazy w R2.' }
  $tarKey = Get-Latest 'uploads'
  foreach ($k in @($dumpKey, $tarKey)) {
    if (-not $k) { continue }
    $name = Split-Path $k -Leaf
    Write-Host "Pobieram $k"
    Invoke-Aws s3 cp "s3://$bucket/$k" "/work/$name" --only-show-errors
    if ($LASTEXITCODE -ne 0) { Fail "Pobranie $k nie powiodlo sie." }
    $head = (Invoke-Aws s3api head-object --bucket $bucket --key $k --output json) -join "`n" | ConvertFrom-Json
    $want = $head.Metadata.sha256
    $got = (Get-FileHash -Algorithm SHA256 (Join-Path $WorkDir $name)).Hash.ToLower()
    if ($want -and $want -ne $got) { Fail "Suma sha256 sie nie zgadza dla $name (R2: $want, plik: $got)." }
    if ($want) { Write-Host "  sha256 zgodna ($name)" } else { [void]$script:warns.Add("Brak sha256 w metadanych $name (starsza kopia).") }
    if ($k -eq $dumpKey) { $meta.server_version = $head.Metadata.server_version; $meta.table_data = $head.Metadata.table_data }
  }
  $dumpGz = Join-Path $WorkDir (Split-Path $dumpKey -Leaf)
  $tarFile = if ($tarKey) { Join-Path $WorkDir (Split-Path $tarKey -Leaf) } else { $null }
  $meta.dump_name = Split-Path $dumpKey -Leaf
}
if (-not $meta.dump_name) { $meta.dump_name = Split-Path $dumpGz -Leaf }

# gunzip
$dumpFile = Join-Path $WorkDir 'restore.dump'
if ($dumpGz -like '*.gz') {
  $in = [IO.File]::OpenRead($dumpGz); $gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
  $out = [IO.File]::Create($dumpFile); $gz.CopyTo($out); $out.Close(); $gz.Close(); $in.Close()
} else { Copy-Item $dumpGz $dumpFile -Force }
Write-Host ("Dump: {0}, po rozpakowaniu {1}" -f (HumanSize (Get-Item $dumpGz).Length), (HumanSize (Get-Item $dumpFile).Length))

# --- 2. Wersja i kontener ----------------------------------------------------
Step '2. PostgreSQL w Dockerze'
$major = $null
if ($meta.server_version -match '^(\d+)') { $major = $Matches[1] }
if (-not $major) {
  $hdr = docker run --rm -v "${WorkDir}:/d" postgres:17 pg_restore --list /d/restore.dump 2>$null | Select-String 'Dumped from database version (\d+)'
  if ($hdr) { $major = $hdr.Matches[0].Groups[1].Value }
}
if (-not $major) { $major = '17'; [void]$script:warns.Add('Nie ustalono wersji serwera z dumpa, uzyto postgres:17.') }
Write-Host "Wersja serwera z dumpa: $major -> obraz postgres:$major"
docker run -d --name $container -e POSTGRES_PASSWORD=drill "postgres:$major" | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "Nie udalo sie uruchomic postgres:$major." }
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Seconds 2
  docker exec $container psql -U postgres -h 127.0.0.1 -tAc 'select 1' 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) { $ready = $true; break }
}
if (-not $ready) { Fail 'Postgres w kontenerze nie wstal w 2 minuty.' }

# --- 3. pg_restore -----------------------------------------------------------
Step '3. pg_restore'
docker cp $dumpFile "${container}:/tmp/restore.dump" | Out-Null
docker exec $container createdb -U postgres drill | Out-Null
docker exec $container sh -c 'pg_restore --no-owner --no-acl -U postgres -d drill /tmp/restore.dump 2>/tmp/restore.err; echo $? >/tmp/restore.rc' | Out-Null
$rc = (docker exec $container cat /tmp/restore.rc) | Select-Object -First 1
$errLines = @(docker exec $container sh -c 'grep -i "error" /tmp/restore.err | head -20')
$restoreErrCount = [int](docker exec $container sh -c 'grep -ci "error" /tmp/restore.err' | Select-Object -First 1)
Write-Host "pg_restore zakonczony kodem $rc, linii z bledem: $restoreErrCount"

$tableRows = docker exec $container psql -U postgres -d drill -h 127.0.0.1 -tA -F '|' -c "select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text from information_schema.tables where table_schema='public' and table_type='BASE TABLE' order by 1"
$restored = @{}
foreach ($line in $tableRows) { if ($line -match '^(.+)\|(\d+)$') { $restored[$Matches[1]] = [int64]$Matches[2] } }
Write-Host "Odtworzono tabel: $($restored.Count)"

# --- 4. Porownanie tabel -----------------------------------------------------
$tblOk = 0; $tblRows = @()
foreach ($p in $counts.database.tables.PSObject.Properties) {
  $r = if ($restored.ContainsKey($p.Name)) { $restored[$p.Name] } else { $null }
  $res = Compare-Count ([int64]$p.Value) $r
  if ($res.Level -eq 'OK') { $tblOk++ }
  $tblRows += [pscustomobject]@{ Name = $p.Name; Prod = $p.Value; Rest = $r; Level = $res.Level; Note = $res.Note }
}
$extra = @($restored.Keys | Where-Object { -not ($counts.database.tables.PSObject.Properties.Name -contains $_) })

# --- 5. Pliki ----------------------------------------------------------------
$fileRows = @()
if ($tarFile -and (Test-Path $tarFile)) {
  Step '5. Pliki z archiwum'
  $ex = Join-Path $WorkDir 'files'
  if (Test-Path $ex) { Remove-Item -Recurse -Force $ex }
  New-Item -ItemType Directory -Force -Path $ex | Out-Null
  tar -xzf $tarFile -C $ex
  if ($LASTEXITCODE -ne 0) { [void]$script:errors.Add("Rozpakowanie archiwum plikow nie powiodlo sie (kod $LASTEXITCODE).") }
  $restoredDirs = @{}
  if (Test-Path (Join-Path $ex 'volume')) {
    Get-ChildItem (Join-Path $ex 'volume') -Directory | ForEach-Object { $restoredDirs[$_.Name] = $_.FullName }
  } elseif (Test-Path (Join-Path $ex 'uploads')) { $restoredDirs['static'] = (Join-Path $ex 'uploads') }
  foreach ($p in $counts.volume.dirs.PSObject.Properties) {
    $files = $null; $bytes = 0
    if ($restoredDirs.ContainsKey($p.Name)) {
      $list = @(Get-ChildItem $restoredDirs[$p.Name] -Recurse -File -ErrorAction SilentlyContinue)
      $files = $list.Count; $bytes = ($list | Measure-Object Length -Sum).Sum
    }
    $res = Compare-Count ([int64]$p.Value.files) $files
    $fileRows += [pscustomobject]@{ Name = $p.Name; ProdFiles = $p.Value.files; RestFiles = $files; ProdBytes = $p.Value.bytes; RestBytes = $bytes; Level = $res.Level; Note = $res.Note }
  }
} else {
  [void]$script:warns.Add('Brak archiwum plikow - pominieto porownanie plikow.')
}

# --- Raport ------------------------------------------------------------------
Write-Host "`n================ RAPORT PROBNEGO ODTWORZENIA ================" -ForegroundColor Yellow
Write-Host "Kopia:            $($meta.dump_name)"
Write-Host "Dane produkcji z: $($counts.generated_at)"
Write-Host "PostgreSQL:       postgres:$major (produkcja: $($counts.database.server_version))"
Write-Host "pg_restore:       kod $rc, linii z bledem $restoreErrCount"
Write-Host ("Tabele:           {0} z {1} bez uwag" -f $tblOk, $tblRows.Count)
$bad = @($tblRows | Where-Object { $_.Level -eq 'ERR' })
$warnT = @($tblRows | Where-Object { $_.Level -eq 'WARN' })
foreach ($t in $bad) { Write-Host ("  BLAD  {0}: {1}" -f $t.Name, $t.Note) -ForegroundColor Red; [void]$script:errors.Add("Tabela $($t.Name): $($t.Note)") }
foreach ($t in $warnT) { Write-Host ("  UWAGA {0}: prod {1}, kopia {2} - {3}" -f $t.Name, $t.Prod, $t.Rest, $t.Note) -ForegroundColor DarkYellow; [void]$script:warns.Add("Tabela $($t.Name): $($t.Note)") }
$drift = @($tblRows | Where-Object { $_.Level -eq 'OK' -and $_.Note })
if ($drift.Count) { Write-Host "  Roznice dopuszczalne (zapisy po kopii): $($drift.Count) tabel, np. " + (($drift | Select-Object -First 5 | ForEach-Object { "$($_.Name) -$($_.Prod - $_.Rest)" }) -join ', ') }
if ($extra.Count) { Write-Host "  Tabele tylko w kopii (nowe po zrzucie liczb?): $($extra -join ', ')" }
if ($fileRows.Count) {
  Write-Host 'Pliki:'
  foreach ($f in $fileRows) {
    $c = switch ($f.Level) { 'ERR' { 'Red' } 'WARN' { 'DarkYellow' } default { 'Green' } }
    Write-Host ("  {0,-12} prod {1} plikow ({2}) / kopia {3} ({4}) {5}" -f $f.Name, $f.ProdFiles, (HumanSize $f.ProdBytes), $f.RestFiles, (HumanSize $f.RestBytes), $f.Note) -ForegroundColor $c
    if ($f.Level -eq 'ERR') { [void]$script:errors.Add("Katalog $($f.Name): $($f.Note)") }
    if ($f.Level -eq 'WARN') { [void]$script:warns.Add("Katalog $($f.Name): $($f.Note)") }
  }
}
if ($restoreErrCount -gt 0) {
  Write-Host 'Pierwsze bledy pg_restore:'; $errLines | Select-Object -First 5 | ForEach-Object { Write-Host "  $_" }
  [void]$script:warns.Add("pg_restore zglosil $restoreErrCount linii z bledem.")
}
foreach ($w in $script:warns) { if ($w -notlike 'Tabela*' -and $w -notlike 'Katalog*') { Write-Host "UWAGA: $w" -ForegroundColor DarkYellow } }

Write-Host ''
if ($script:errors.Count -gt 0) { Write-Host "WYNIK: ODTWORZENIE NIEUDANE ($($script:errors.Count) bledow)" -ForegroundColor Red; $code = 1 }
elseif ($script:warns.Count -gt 0) { Write-Host "WYNIK: ODTWORZONO, ale sa uwagi ($($script:warns.Count))" -ForegroundColor DarkYellow; $code = 0 }
else { Write-Host 'WYNIK: ODTWORZENIE UDANE - dane zgodne z produkcja (z dokladnoscia do nocnych zapisow)' -ForegroundColor Green; $code = 0 }
if ($Keep) { Write-Host "Kontener zostawiony: $container (haslo postgres: drill, baza: drill). Usun: docker rm -f $container" }
Cleanup
exit $code
