# Contraste manual de CRIBA (OE4) para Windows. Comprobaciones independientes, SIN Nmap ni codigo de CRIBA.
# Uso, desde la carpeta del proyecto:
#   powershell -ExecutionPolicy Bypass -File contraste\contraste_manual.ps1 vm-prueba
#   powershell -ExecutionPolicy Bypass -File contraste\contraste_manual.ps1 router-xiaomi
# Solo contra dispositivos propios. La prueba de credenciales (C03) solo se hace en vm-prueba.
param([Parameter(Mandatory=$true)][string]$Id, [switch]$SoloTls)
$ErrorActionPreference = 'Continue'
$Raiz = Split-Path -Parent $PSScriptRoot
$yaml = Get-Content (Join-Path $Raiz "dispositivos\$Id\dispositivo.yaml")
$IP  = ((@($yaml | Where-Object { $_ -match '^ip:' }) -join '') -replace '^ip:\s*','' -replace "['`"]",'').Trim()
$Dom = ((@($yaml | Where-Object { $_ -match '^dominio:' }) -join '') -replace '^dominio:\s*','' -replace "['`"]",'').Trim()
if (-not $IP) { throw "No encuentro la IP de $Id" }
$Sal = Join-Path $Raiz "contraste\$Id"; New-Item -ItemType Directory -Force $Sal | Out-Null
$F = Join-Path $Sal ("salida_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmm'))
function Out([string]$t) { Write-Host $t; Add-Content -Path $F -Value $t -Encoding UTF8 }
function Seccion([string]$t) { Out ''; Out "################ $t ################" }
function Abierto([int]$p, [int]$ms = 3000) {
  $c = New-Object Net.Sockets.TcpClient
  try { $ok = $c.ConnectAsync($IP, $p).Wait($ms) -and $c.Connected } catch { $ok = $false } finally { $c.Close() }
  return $ok
}
function HablaTls([int]$p) {
  # Deteccion previa con SslStream de .NET y espera limitada, para no lanzar openssl contra puertos que no hablan TLS
  $c = New-Object Net.Sockets.TcpClient
  try {
    if (-not $c.ConnectAsync($IP, $p).Wait(3000)) { return $false }
    # Sincrono: el callback de PowerShell no puede ejecutarse en un hilo del grupo (la version asincrona fallaba)
    $c.ReceiveTimeout = 4000; $c.SendTimeout = 4000
    $ssl = New-Object Net.Security.SslStream($c.GetStream(), $false, { $true })
    $ssl.AuthenticateAsClient($IP)
    return $ssl.IsAuthenticated
  } catch { return $false } finally { $c.Close() }
}
function Herr([string]$n, [string[]]$extra = @()) {
  $c = Get-Command $n -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  foreach ($e in $extra) { if (Test-Path $e) { return $e } }
  return $null
}
$curl    = Herr 'curl.exe'
$openssl = Herr 'openssl.exe' @('C:\Program Files\Git\usr\bin\openssl.exe','C:\Program Files\Git\mingw64\bin\openssl.exe')
$ssh     = Herr 'ssh.exe'

Seccion "Contraste manual de $Id - $(Get-Date -Format s)"
Out "Herramientas: curl=$curl | openssl=$openssl | ssh=$ssh | PowerShell $($PSVersionTable.PSVersion)"
if ($openssl) { Out ("openssl: " + (& $openssl version)) }
if ($ssh) { $v = cmd /c "`"$ssh`" -V 2>&1"; Out ("ssh: " + ($v -join ' ')) }

if ($SoloTls) { $abiertos = [int[]](Get-Content (Join-Path $Sal 'puertos_abiertos.txt')) } else {
Seccion "1. Barrido TCP completo con TcpClient de .NET (C01, C02, C10, C12) - unos minutos"
$abiertos = New-Object System.Collections.Generic.List[int]
$lote = 500
for ($ini = 1; $ini -le 65535; $ini += $lote) {
  $fin = [Math]::Min($ini + $lote - 1, 65535)
  $tareas = @{}
  foreach ($p in $ini..$fin) { $c = New-Object Net.Sockets.TcpClient; $tareas[$p] = @($c, $c.ConnectAsync($IP, $p)) }
  try { [Threading.Tasks.Task]::WaitAll(@($tareas.Values | ForEach-Object { $_[1] }), 1500) | Out-Null } catch {}
  foreach ($p in $tareas.Keys) { $c, $t = $tareas[$p]; if ($t.Status -eq 'RanToCompletion' -and $c.Connected) { $abiertos.Add($p) }; $c.Close() }
  Write-Progress -Activity 'Barrido TCP' -Status "$fin / 65535" -PercentComplete ($fin * 100 / 65535)
}
$abiertos.Sort(); $abiertos | Set-Content (Join-Path $Sal 'puertos_abiertos.txt')
Out ("Puertos TCP abiertos: " + ($abiertos -join ' '))

Seccion "2. Puertos de los catalogos, uno a uno"
foreach ($p in 21,23,2323,1883,8883,554,8554,5555,5037,5005,8000) { Out ("  $p/tcp: " + $(if (Abierto $p) {'abierto'} else {'cerrado'})) }

Seccion "3. Banners de servicio (C01, C07, C09)"
foreach ($p in $abiertos) {
  $c = New-Object Net.Sockets.TcpClient
  try {
    if ($c.ConnectAsync($IP, $p).Wait(3000)) {
      $s = $c.GetStream(); $s.ReadTimeout = 3000; $buf = New-Object byte[] 300
      try { $n = $s.Read($buf, 0, 300); if ($n -gt 0) { $b = [Text.Encoding]::ASCII.GetString($buf, 0, $n) -replace '[\r\n]+',' ' ; Out "  $p/tcp banner: $($b.Substring(0,[Math]::Min(200,$b.Length)))" } } catch {}
    }
  } catch {} finally { $c.Close() }
}

Seccion "4. Cabeceras y rutas HTTP/HTTPS con curl.exe (C05, C09)"
$rutas = '/','/admin','/admin/','/administrator','/config','/configuration','/settings','/setup','/system','/management','/status','/cgi-bin/','/api/config','/api/settings','/api/system'
foreach ($p in $abiertos) { foreach ($esq in 'http','https') {
  $cod = & $curl -sk -m 5 -o NUL -w '%{http_code}' "${esq}://${IP}:$p/"
  if ($cod -eq '000') { continue }
  Out "--- ${esq}://IP:$p"
  (& $curl -sk -m 5 -I "${esq}://${IP}:$p/") | ForEach-Object { if ($_.Trim()) { Out "    $_" } }
  foreach ($r in $rutas) { Out ("    {0,-16} {1}" -f $r, (& $curl -sk -m 5 -o NUL -w '%{http_code} -> %{redirect_url}' "${esq}://${IP}:$p$r")) }
} }

}
Seccion "5. Versiones de TLS aceptadas con openssl (C04)"
if (-not $openssl) { Out "  openssl no encontrado (viene con Git para Windows). Paso omitido." } else {
  foreach ($p in $abiertos) {
    if (-not (HablaTls $p)) { continue }
    Out "--- $p/tcp habla TLS"
    foreach ($v in 'tls1','tls1_1','tls1_2','tls1_3') {
      if ($v -eq 'tls1_3') { $o = ('' | & $openssl s_client -connect "${IP}:$p" "-$v" 2>&1 | Out-String) }
      else { $o = ('' | & $openssl s_client -connect "${IP}:$p" "-$v" -cipher 'DEFAULT:@SECLEVEL=0' 2>&1 | Out-String) }
      $m = [regex]::Match($o, 'Cipher is (\S+)')
      if ($m.Success -and $m.Groups[1].Value -ne '(NONE)') { Out "    ${v}: ACEPTADO ($($m.Groups[1].Value))" } else { Out "    ${v}: RECHAZADO" }
    }
  }
}

if ($SoloTls) { Seccion "Fin (solo TLS)"; return }
Seccion "6. MQTT: CONNECT anonimo escrito a mano (C06, C10)"
$connect = [byte[]](0x10,0x0C,0x00,0x04,0x4D,0x51,0x54,0x54,0x04,0x02,0x00,0x3C,0x00,0x00)
foreach ($p in 1883,8883) {
  if (-not (Abierto $p)) { Out "  ${p}: cerrado"; continue }
  $c = New-Object Net.Sockets.TcpClient
  try {
    $c.ReceiveTimeout = 5000; $c.SendTimeout = 5000; $c.Connect($IP, $p); $s = $c.GetStream()
    if ($p -eq 8883) { $ssl = New-Object Net.Security.SslStream($s, $false, { $true }); $ssl.AuthenticateAsClient($IP); $s = $ssl }
    $s.ReadTimeout = 5000; $s.Write($connect, 0, $connect.Length); $r = New-Object byte[] 4; $n = $s.Read($r, 0, 4)
    if ($n -ge 4 -and $r[0] -eq 0x20) { Out "  ${p}: CONNACK, codigo de retorno $($r[3]) $(if ($r[3] -eq 0) {'(ACEPTA conexion anonima)'} else {'(rechaza la conexion anonima)'})" }
    else { Out "  ${p}: respuesta inesperada ($n bytes)" }
  } catch { Out "  ${p}: error $($_.Exception.Message)" } finally { $c.Close() }
}

Seccion "7. SSH: version y algoritmos que ofrece el servidor (C07, C11)"
if ($ssh -and (Abierto 22)) {
  (& $ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o ConnectTimeout=5 "nadie@$IP" exit 2>&1) |
    Where-Object { "$_" -match 'Remote protocol version|peer server KEXINIT|KEX algorithms|host key algorithms|ciphers ctos|MACs ctos' } | ForEach-Object { Out "    $_" }
} else { Out "  22/tcp cerrado o ssh no disponible" }

Seccion "8. DNS: version de BIND (C07)"
if (Abierto 53) { (nslookup -class=chaos -type=txt version.bind $IP 2>&1) | ForEach-Object { Out "    $_" } } else { Out "  53/tcp cerrado" }

Seccion "9. security.txt del fabricante (C08)"
if ($Dom) { (& $curl -sv -m 10 "https://$Dom/.well-known/security.txt" -o NUL 2>&1) | Where-Object { "$_" -match 'SSL|TLS|schannel|HTTP/|error|Could not' } | ForEach-Object { Out "    $_" } }
else { Out "  Sin dominio declarado" }

if ($Id -eq 'vm-prueba') {
  Seccion "10. Credenciales por defecto (C03) - INTRUSIVO, solo VM propia"
  $pares = @(@('admin','admin'),@('admin','password'),@('admin','1234'),@('admin',''),@('root','root'),@('root','toor'),@('user','user'),@('test','test'))
  $askpass = Join-Path $env:TEMP 'criba_askpass.cmd'
  foreach ($par in $pares) {
    $u, $c = $par
    $cod = & $curl -s -m 8 -u "${u}:$c" "ftp://$IP/" -o NUL -w '%{http_code}'
    Out ("  FTP  {0}:{1} -> codigo {2} {3}" -f $u, $(if ($c) {$c} else {'<vacia>'}), $cod, $(if ($cod -in '226','250') {'ACEPTADO'} else {''}))
    if ($ssh) {
      Set-Content $askpass "@echo $c" -Encoding ASCII
      $env:SSH_ASKPASS = $askpass; $env:SSH_ASKPASS_REQUIRE = 'force'; $env:DISPLAY = 'x'
      & $ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o ConnectTimeout=5 -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no "$u@$IP" exit 2>$null
      Out ("  SSH  {0}:{1} -> {2}" -f $u, $(if ($c) {$c} else {'<vacia>'}), $(if ($LASTEXITCODE -eq 0) {'ACEPTADO'} else {'rechazado'}))
    }
    Start-Sleep -Seconds 3
  }
  Out "  AVISO: si todos los SSH salen rechazados, comprueba a mano admin/admin con: ssh admin@IP (SSH_ASKPASS puede no funcionar en Windows)"
  Remove-Item $askpass -ErrorAction SilentlyContinue
  Remove-Item Env:SSH_ASKPASS, Env:SSH_ASKPASS_REQUIRE, Env:DISPLAY -ErrorAction SilentlyContinue
}

Seccion "Fin. Salida guardada en contraste\$Id\"
