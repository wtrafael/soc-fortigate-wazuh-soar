<#
.SYNOPSIS
  Copia os backups cifrados mais recentes das VMs do SOC para esta máquina.

.DESCRIPTION
  Para cada host, baixa /var/backups/soc/<host>-latest.tar.gz.p7m por scp e
  grava em <Destino>\<AAAA-MM-DD>\. Os arquivos continuam cifrados: sem a chave
  privada, o conteúdo não pode ser lido. Com -Verificar e -Chave, decifra numa
  pasta temporária, lista o conteúdo e confere o MANIFESTO.txt, sem deixar nada
  decifrado no disco.

  Precisa do cliente OpenSSH do Windows (scp). Para -Verificar, do openssl.exe
  que vem com o Git for Windows.

.EXAMPLE
  .\Get-SocBackup.ps1 -Hosts 'usuario@IP_DO_MANAGER','usuario@IP_DO_MISP'

.EXAMPLE
  .\Get-SocBackup.ps1 -Hosts 'usuario@IP_DO_MANAGER' -Verificar -Chave "$env:USERPROFILE\Documents\soc-backups\chave\backup-key.pem"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string[]] $Hosts,
    [string] $Destino = (Join-Path $env:USERPROFILE 'Documents\soc-backups'),
    [int] $ManterDias = 30,
    [switch] $Verificar,
    [string] $Chave,
    [string] $OpenSsl = 'C:\Program Files\Git\usr\bin\openssl.exe'
)

$ErrorActionPreference = 'Stop'
# "powershell -File" entrega a lista como um texto só ("a,b"): separa de novo
$Hosts = $Hosts | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }
$hoje = Get-Date -Format 'yyyy-MM-dd'
$pasta = Join-Path $Destino $hoje
New-Item -ItemType Directory -Force -Path $pasta | Out-Null

if ($Verificar) {
    if (-not $Chave -or -not (Test-Path $Chave)) { throw 'Use -Chave com o caminho da chave privada para verificar.' }
    if (-not (Test-Path $OpenSsl)) { throw "openssl não encontrado em $OpenSsl (instale o Git for Windows ou use -OpenSsl)." }
}

$falhas = 0
foreach ($h in $Hosts) {
    $nome = ($h -split '@')[-1]
    Write-Host "== $h"
    $remoto = "${h}:/var/backups/soc/*-latest.tar.gz.p7m"
    $tmp = Join-Path $pasta "_baixando-$nome"
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    & scp -q $remoto $tmp
    if ($LASTEXITCODE -ne 0) { Write-Warning "scp falhou para $h"; $falhas++; continue }

    foreach ($f in Get-ChildItem $tmp -Filter '*-latest.tar.gz.p7m') {
        $host_ = $f.Name -replace '-latest\.tar\.gz\.p7m$', ''
        $final = Join-Path $pasta "$host_.tar.gz.p7m"
        Move-Item -Force $f.FullName $final
        $tam = [math]::Round((Get-Item $final).Length / 1MB, 2)
        Write-Host "   $host_ -> $final ($tam MB)"
        if ((Get-Item $final).Length -lt 1024) { Write-Warning "   arquivo suspeito de tão pequeno"; $falhas++ }

        if ($Verificar) {
            $work = Join-Path $env:TEMP ("socbk-" + [guid]::NewGuid())
            New-Item -ItemType Directory -Path $work | Out-Null
            try {
                $tgz = Join-Path $work 'b.tar.gz'
                & $OpenSsl cms -decrypt -binary -inform DER -in $final -inkey $Chave -out $tgz
                if ($LASTEXITCODE -ne 0) { throw 'falha ao decifrar' }
                $itens = (& tar -tzf $tgz | Measure-Object).Count
                & tar -xzf $tgz -C $work ./MANIFESTO.txt
                $manifesto = Get-Content (Join-Path $work 'MANIFESTO.txt')
                $papel = ($manifesto | Select-String '^papel:').Line
                $data = ($manifesto | Select-String '^data:').Line
                Write-Host "   verificado: $itens itens; $papel; $data"
            } catch {
                Write-Warning "   verificação falhou: $_"; $falhas++
            } finally {
                Remove-Item -Recurse -Force $work
            }
        }
    }
    Remove-Item -Recurse -Force $tmp
}

# Retenção local
Get-ChildItem $Destino -Directory |
    Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}$' -and $_.LastWriteTime -lt (Get-Date).AddDays(-$ManterDias) } |
    Remove-Item -Recurse -Force

if ($falhas -gt 0) { Write-Error "$falhas falha(s)"; exit 1 }
Write-Host "Backups em $pasta"
