#!/usr/bin/env bash
# Contraste manual de CRIBA (OE4). Comprobaciones independientes, SIN Nmap ni codigo de CRIBA.
# Uso (desde la carpeta del proyecto, en Linux o WSL):  bash contraste/contraste_manual.sh vm-prueba
#                                                       bash contraste/contraste_manual.sh router-xiaomi
# Solo contra dispositivos propios. La prueba de credenciales (C03) solo se hace en vm-prueba.
set -u
ID="${1:?Indica el id del dispositivo (vm-prueba o router-xiaomi)}"
RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
IP="$(grep -E '^ip:' "$RAIZ/dispositivos/$ID/dispositivo.yaml" | awk '{print $2}' | tr -d "'\"\r")"
DOM="$(grep -E '^dominio:' "$RAIZ/dispositivos/$ID/dispositivo.yaml" 2>/dev/null | awk '{print $2}' | tr -d "'\"\r")"
[ -n "$IP" ] || { echo "No encuentro la IP de $ID"; exit 1; }
SAL="$RAIZ/contraste/$ID"; mkdir -p "$SAL"
F="$SAL/salida_$(date +%Y%m%d_%H%M).txt"
exec > >(tee "$F") 2>&1
T=3   # segundos de espera por conexion

seccion(){ echo; echo "################ $* ################"; }
abierto(){ timeout "$T" bash -c "exec 3<>/dev/tcp/$IP/$1" 2>/dev/null && echo abierto || echo cerrado; }

seccion "Contraste manual de $ID - $(date -Is)"
echo "Herramientas:"; for h in openssl curl ssh nc dig mosquitto_sub sshpass; do printf '  %-14s %s\n' "$h" "$(command -v $h || echo 'NO INSTALADA')"; done
openssl version; curl --version | head -1; ssh -V 2>&1

seccion "1. Barrido TCP completo con /dev/tcp de bash (C01, C02, C10, C12) - tarda unos minutos"
seq 1 65535 | xargs -P 256 -I{} bash -c "timeout 1 bash -c 'exec 3<>/dev/tcp/$IP/{}' 2>/dev/null && echo {}" | sort -n > "$SAL/puertos_abiertos.txt"
echo "Puertos TCP abiertos: $(tr '\n' ' ' < "$SAL/puertos_abiertos.txt")"

seccion "2. Puertos de los catalogos, uno a uno"
for p in 21 23 2323 1883 8883 554 8554 5555 5037 5005 8000; do echo "  $p/tcp: $(abierto $p)"; done

seccion "3. Banners de servicio (C01, C07, C09)"
for p in $(cat "$SAL/puertos_abiertos.txt"); do
  b="$(timeout 4 bash -c "exec 3<>/dev/tcp/$IP/$p; timeout 3 head -c 300 <&3" 2>/dev/null | tr -d '\r' | tr '\n' ' ' | cut -c1-200)"
  [ -n "$b" ] && echo "  $p/tcp banner: $b"
done

seccion "4. Cabeceras y rutas HTTP/HTTPS (C05, C09)"
RUTAS="/ /admin /admin/ /administrator /config /configuration /settings /setup /system /management /status /cgi-bin/ /api/config /api/settings /api/system"
for p in $(cat "$SAL/puertos_abiertos.txt"); do
  for esq in http https; do
    c="$(curl -sk -m 5 -o /dev/null -w '%{http_code}' "$esq://$IP:$p/")"
    [ "$c" = "000" ] && continue
    echo "--- $esq://IP:$p"
    curl -sk -m 5 -I "$esq://$IP:$p/" | tr -d '\r' | sed 's/^/    /'
    for r in $RUTAS; do printf '    %-16s %s\n' "$r" "$(curl -sk -m 5 -o /dev/null -w '%{http_code} -> %{redirect_url}' "$esq://$IP:$p$r")"; done
  done
done

seccion "5. Versiones de TLS aceptadas con openssl (C04)"
for p in $(cat "$SAL/puertos_abiertos.txt"); do
  if echo | timeout 5 openssl s_client -connect "$IP:$p" -tls1_2 -servername "$IP" </dev/null >/dev/null 2>&1 || \
     echo | timeout 5 openssl s_client -connect "$IP:$p" -tls1_3 </dev/null >/dev/null 2>&1 || \
     echo | timeout 5 openssl s_client -connect "$IP:$p" -tls1 -cipher 'DEFAULT:@SECLEVEL=0' </dev/null >/dev/null 2>&1; then
    echo "--- $p/tcp habla TLS"
    for v in tls1 tls1_1 tls1_2 tls1_3; do
      if [ "$v" = tls1_3 ]; then o="$(echo | timeout 5 openssl s_client -connect "$IP:$p" -$v 2>&1)"; else o="$(echo | timeout 5 openssl s_client -connect "$IP:$p" -$v -cipher 'DEFAULT:@SECLEVEL=0' 2>&1)"; fi
      if echo "$o" | grep -q 'Cipher is (NONE)\|alert\|wrong version\|no protocols available\|handshake failure'; then echo "    $v: RECHAZADO"; 
      elif echo "$o" | grep -q 'Cipher is'; then echo "    $v: ACEPTADO ($(echo "$o" | grep -m1 'Cipher is' | sed 's/.*Cipher is //'))"; else echo "    $v: sin respuesta"; fi
    done
  fi
done

seccion "6. MQTT anonimo con mosquitto_sub (C06, C10)"
for p in 1883 8883; do
  [ "$(abierto $p)" = abierto ] || { echo "  $p: cerrado"; continue; }
  if [ "$p" = 8883 ]; then extra="--insecure --cafile /etc/ssl/certs/ca-certificates.crt"; else extra=""; fi
  echo "--- $p/tcp"; timeout 10 mosquitto_sub -h "$IP" -p "$p" $extra -t '#' -C 1 -W 6 -v 2>&1 | head -3 | sed 's/^/    /'
  echo "    (codigo de salida: $?)"
done

seccion "7. SSH: version y algoritmos que ofrece el servidor (C07, C11)"
if [ "$(abierto 22)" = abierto ]; then
  ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 nadie@"$IP" exit 2>&1 \
    | grep -E 'Remote protocol version|peer server KEXINIT|KEX algorithms|host key algorithms|ciphers ctos|MACs ctos' | sed 's/^/    /'
else echo "  22/tcp cerrado"; fi

seccion "8. DNS: version de BIND (C07)"
[ "$(abierto 53)" = abierto ] && dig +short +time=3 @"$IP" version.bind chaos txt | sed 's/^/    /' || echo "  53/tcp cerrado"

seccion "9. security.txt del fabricante (C08)"
if [ -n "$DOM" ]; then curl -sv -m 10 "https://$DOM/.well-known/security.txt" -o /dev/null 2>&1 | grep -E 'SSL|TLS|HTTP/|error|Could not' | sed 's/^/    /'
else echo "  Sin dominio declarado"; fi

if [ "$ID" = vm-prueba ]; then
seccion "10. Credenciales por defecto (C03) - INTRUSIVO, solo VM propia"
while read -r u c; do
  [ "$c" = "-" ] && c=""
  r="$(curl -s -m 8 -u "$u:$c" "ftp://$IP/" -o /dev/null -w '%{http_code}')"
  echo "  FTP  $u:${c:-<vacia>} -> codigo $r $( [ "$r" = 226 ] || [ "$r" = 250 ] && echo ACEPTADO)"
  if command -v sshpass >/dev/null; then
    sshpass -p "$c" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o PreferredAuthentications=password -o PubkeyAuthentication=no "$u@$IP" true 2>/dev/null \
      && echo "  SSH  $u:${c:-<vacia>} -> ACEPTADO" || echo "  SSH  $u:${c:-<vacia>} -> rechazado"
  fi
  sleep 3
done <<'PARES'
admin admin
admin password
admin 1234
admin -
root root
root toor
user user
test test
PARES
fi

seccion "Fin. Salida guardada en contraste/$ID/"
