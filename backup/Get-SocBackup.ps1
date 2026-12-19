<#
.SYNOPSIS
  Copia os backups cifrados mais recentes das VMs do SOC para esta máquina.

.DESCRIPTION
  Para cada host, baixa /var/backups/soc/<host>-latest.tar.gz.p7m por scp e
  grava em <Destino>\<AAAA-MM-DD>\. Os arquivos continuam cifrados: sem a chave
  privada, o conteúdo não pode ser lido. Com -Verificar e -Chave, decifra numa
  pasta temporária, lista o conteúdo e confere o MANIFESTO.txt, sem deixar nada
  decifrado no disco.

  Usa o sftp do cliente OpenSSH do Windows, em modo não interativo. Com
  -Identidade, usa uma chave própria para backup; no servidor, essa chave pode
  ser restrita a sftp somente leitura (ver backup/README.md). Para -Verificar,
  precisa do openssl.exe que vem com o Git for Windows.

.EXAMPLE
  .\Get-SocBackup.ps1 -Hosts 'usuario@IP_DO_MANAGER','usuario@IP_DO_MISP'

.EXAMPLE
  .\Get-SocBackup.ps1 -Hosts 'usuario@IP_DO_MANAGER','usuario@IP_DO_MISP' -Identidade "$env:USERPROFILE\.ssh\soc-backup-pull"

.EXAMPLE
  # Agendador de Tarefas
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File Get-SocBackup.ps1 -Hosts usuario@IP1,usuario@IP2 -Identidade C:\...\soc-backup-pull -Log C:\...\get-socbackup.log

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
    [string] $OpenSsl = 'C:\Program Files\Git\usr\bin\openssl.exe',
    [string] $Identidade,
    [string] $Log
)

$ErrorActionPreference = 'Stop'
# Para o Agendador de Tarefas: use -File e -Log (redirecionar com *>> dentro de
# -Command é frágil). O código de saída 1 aparece como LastTaskResult.
if ($Log) { Start-Transcript -Path $Log -Append | Out-Null }
try {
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
    $tmp = Join-Path $pasta "_baixando-$nome"
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null

    # sftp em lote: funciona com a chave restrita a sftp-server -R
    $lote = Join-Path $tmp 'lote.sftp'
    # O sftp trata "\" entre aspas como escape: usa barras normais no caminho local
    $tmpSftp = $tmp -replace '\\', '/'
    Set-Content -Encoding ascii -Path $lote -Value @("lcd `"$tmpSftp`"", 'get /var/backups/soc/*-latest.tar.gz.p7m')
    $opcoes = @('-q', '-b', $lote, '-o', 'BatchMode=yes')
    if ($Identidade) { $opcoes += @('-i', $Identidade, '-o', 'IdentitiesOnly=yes') }
    & sftp @opcoes $h
    Remove-Item $lote
    if ($LASTEXITCODE -ne 0) { Write-Warning "sftp falhou para $h"; $falhas++; continue }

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

if ($falhas -gt 0) { Write-Host "ERRO: $falhas falha(s)"; $codigo = 1 }
else { Write-Host "Backups em $pasta"; $codigo = 0 }
} catch {
    Write-Host "ERRO: $_"; $codigo = 1
} finally {
    if ($Log) { Stop-Transcript | Out-Null }
}
exit $codigo
