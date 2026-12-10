# Linux. Скорость загрузки через нативный клиент

9 декабря 2026 года клиент `mvpn-core` в профиле Cargo release скачивал файлы через официальный sing-box 1.14.6 на той же Linux VM. Каждый curl открывал новое SOCKS5-соединение и получал по HTTP ровно 64 МиБ. В двух сериях работали один или четыре одновременных curl.

| Выход | curl одновременно | Полезная скорость, Гбит/с (диапазон трёх запусков) | Время партии, с | CPU клиента, с | CPU клиента, % одного vCPU | Пик RSS, МиБ | TTFB, мс |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hysteria2 auto | 1 | 3,91 (3,47–4,73) | 0,137 | 0,11 | 72,9 | 17,0 | 1,20 |
| Hysteria2 auto | 4 | 4,54 (4,45–4,91) | 0,473 | 0,45 | 97,3 | 20,6 | 3,30 |
| VLESS + REALITY + Vision, Chrome | 1 | 4,50 (4,44–4,69) | 0,119 | 0,07 | 58,6 | 15,8 | 42,92 |
| VLESS + REALITY + Vision, Chrome | 4 | 10,78 (9,77–11,15) | 0,199 | 0,22 | 109,0 | 17,4 | 51,33 |

Скорость, длительность и CPU приведены как отдельные медианы трёх партий. Для строки с четырьмя потоками за партию передано 256 МиБ. Скорость равна суммарному числу бит полезной нагрузки, делённому на время от запуска первой команды curl до завершения последней. CPU — разница `utime + stime` процесса клиента в `/proc/PID/stat`, разрешение счётчика 10 мс. Проценты вычислены для каждой партии до взятия медианы. RSS — максимальный `VmHWM` клиента за серию. TTFB — медиана `time_starttransfer` по всем HTTP-запросам соответствующей строки, включая подключение к SOCKS и открытие назначения. Сервер, curl и HTTP origin работали на тех же vCPU, их CPU и RSS в таблицу не включены.

## Условия

- KVM, 4 vCPU Ryzen 5 5600X, Linux 6.8.0-147-generic, доступная affinity 0–3. Все соединения шли через loopback с MTU 65536. Искусственные задержки и потери не вводились. TCP системы использовал CUBIC. Системный TUN в измерении отсутствует.
- Сборка `cargo build --release --bin mvpn-core`, rustc 1.97.1, стандартный release-профиль. SHA-256 измеренного клиента `124e09342053385bb567211a87f90578e23a3946a244f42d5e37f43b177d4989`. Эталон — sing-box 1.14.6 для Linux amd64, revision `a713aee3058f97f3facc98e85244a3e73c82dca1`, SHA-256 `b25ff28e2c9e90e1d2f201736d156200f2d5cd22ce98578e40bdbb6c2cfc31d2`.
- Для каждой строки запускались новые клиент и сервер. Одна загрузка 1 МиБ прогревала маршрут до начала замеров. Hysteria2 с нулевыми лимитами и без `bbr_profile` повторно использовал QUIC-соединение. VLESS открывал новое TCP/TLS-соединение с REALITY и профилем Chrome для каждого запроса. Для локальной цели REALITY использовался TLS-сервер OpenSSL с ALPN `h2,http/1.1`, для Hysteria2 — доверенный тестовый сертификат.
- BusyBox httpd отдавал несжатый файл из tmpfs. curl 8.5.0 использовал HTTP и SOCKS5. Внутренний запрос к origin был открытым HTTP, поэтому измерение Vision не характеризует ускоренную обработку внутреннего TLS. Числа описывают пропускную способность этого loopback-тракта. WAN, TUN, Windows и скорость клиента sing-box здесь не измерялись.

## Воспроизведение

Нужны curl, BusyBox с httpd, OpenSSL, jq и два исполняемых файла. Следующие команды рассчитаны на Bash. Установите `SING_BOX` в абсолютный путь к sing-box 1.14.6. Работайте из корня репозитория, выбрав свободные локальные порты. Тестовые ключи хранятся во временном каталоге.

```bash
cargo build --locked --release --bin mvpn-core
CORE="$PWD/target/release/mvpn-core"
SOURCE="$PWD"
: "${SING_BOX:?absolute path to sing-box 1.14.6}"
work=$(mktemp -d /dev/shm/mvpn-measure.XXXXXXXX)
cd "$work"
umask 077
mkdir origin
truncate -s 64M origin/data
truncate -s 1M origin/warm
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=CA:FALSE \
  -keyout server.key -out server.pem 2>/dev/null
cp server.pem ca.pem
busybox httpd -f -p 127.0.0.1:18080 -h "$work/origin" & origin_pid=$!
openssl s_server -quiet -www -cert server.pem -key server.key \
  -accept 127.0.0.1:18444 -alpn h2,http/1.1 >/dev/null 2>&1 & cover_pid=$!
```

Для Hysteria2 используйте конфигурации из примеров. Чтобы совпадал тип входа, замените `mixed` на `socks`. Номер порта 1080 задан в примере.

```bash
jq '.inbounds[0].type="socks"' "$SOURCE/examples/client.json" >client.json
cp "$SOURCE/examples/server.json" server.json
```

Для серии VLESS подготовьте ту же пару файлов с другим транспортом. Адрес назначения REALITY ведёт к локальному процессу OpenSSL.

```bash
"$SING_BOX" generate reality-keypair >keypair
pub=$(awk '/PublicKey:/ {print $2}' keypair)
priv=$(awk '/PrivateKey:/ {print $2}' keypair)
uid=11111111-1111-1111-1111-111111111111
jq --arg uid "$uid" --arg pub "$pub" '
 .inbounds[0].type="socks" |
 .outbounds[0]={type:"vless",tag:"tunnel",server:"127.0.0.1",server_port:18443,
   uuid:$uid,flow:"xtls-rprx-vision",packet_encoding:"xudp",tls:{enabled:true,
   server_name:"localhost",utls:{enabled:true,fingerprint:"chrome"},
   reality:{enabled:true,public_key:$pub,short_id:"ab"}}}' \
 "$SOURCE/examples/client.json" >client.json
jq --arg uid "$uid" --arg priv "$priv" '
 .inbounds[0]={type:"vless",tag:"tunnel",listen:"127.0.0.1",listen_port:18443,
   users:[{uuid:$uid,flow:"xtls-rprx-vision"}],tls:{enabled:true,server_name:"localhost",
   reality:{enabled:true,private_key:$priv,short_id:["ab"],
   handshake:{server:"127.0.0.1",server_port:18444}}}}' "$SOURCE/examples/server.json" >server.json
```

Для каждой пары «протокол, параллелизм» запустите процессы заново, затем прогрев и три партии. Задайте `N=1` или `N=4`. Проверяйте в выводе curl HTTP 200 и число полученных байт 67108864. Счётчик `CLK_TCK` переводит тики CPU в секунды. Время партии измеряется снаружи группы команд curl.

```bash
"$SING_BOX" run -c server.json >server.log 2>&1 & server_pid=$!
"$CORE" run -c client.json >client.log 2>&1 & client_pid=$!
proxy=(--noproxy '' --socks5-hostname 127.0.0.1:1080 -fsS --max-time 60)
curl "${proxy[@]}" --retry 5 --retry-connrefused -o /dev/null http://127.0.0.1:18080/warm
getconf CLK_TCK
N=1
for run in 1 2 3; do
  awk '{print $14+$15}' "/proc/$client_pid/stat"
  TIMEFORMAT='wall seconds %R'
  time {
    pids=()
    for ((i=0;i<N;i++)); do
      curl "${proxy[@]}" -w '%{http_code} %{size_download} %{time_starttransfer} %{time_total}\n' \
        -o /dev/null http://127.0.0.1:18080/data & pids+=("$!")
    done
    for p in "${pids[@]}"; do wait "$p" || exit 1; done
  }
  awk '{print $14+$15}' "/proc/$client_pid/stat"
  awk '/VmHWM/' "/proc/$client_pid/status"
done
kill "$client_pid" "$server_pid"
wait "$client_pid" "$server_pid" 2>/dev/null || true
```

После последней серии закройте тестовые процессы и удалите временный каталог.

```bash
kill "$cover_pid" "$origin_pid"
wait "$cover_pid" "$origin_pid" 2>/dev/null || true
cd "$SOURCE"
rm -r -- "$work"
```

## Сравнение стеков TUN на Linux

10 декабря 2026 года на той же четырёхъядерной VM выполнен короткий тест двух реализаций TCP. HTTP-загрузка шла из curl через настоящий TUN `bench0`, нативный VLESS-клиент без TLS, официальный сервер sing-box 1.14.6 на loopback и BusyBox httpd. В новом сетевом пространстве имён были только loopback и тестовый TUN. Установлен MTU 1400, адрес `192.0.2.1/30`, один маршрут к `198.51.100.40/32`. Над синтетической нагрузкой не применялись искусственные потери, задержки или сжатие.

| Стек TUN | curl | Гбит/с (диапазон) | Время партии, с | CPU клиента, с | CPU, % одного vCPU | Пик RSS, МиБ | TTFB, мс |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| system | 1 | 1,73 (1,70–1,77) | 0,155 | 0,20 | 129 | 14,3 | 0,96 |
| system | 4 | 1,81 (1,80–1,85) | 0,594 | 0,78 | 133 | 15,1 | 2,55 |
| smoltcp | 1 | 2,62 (2,57–2,74) | 0,102 | 0,13 | 124 | 15,7 | 1,25 |
| smoltcp | 4 | 1,87 (1,85–1,91) | 0,574 | 0,70 | 121 | 18,3 | 2,14 |

Размер одной загрузки — 32 МиБ из tmpfs. Перед каждой строкой запускается новый клиент и скачивается 1 МиБ для прогрева. Учитываются три повторения на строку, медианы и счётчики рассчитаны тем же способом, что в таблице выше. SHA-256 release-бинарника клиента `eff6f027512ea4b286a74f547b197c9ec34f11a6b57660631b0c90951e13eec9`. Метрика CPU включает процесс `mvpn-core` с проксированием и обслуживанием TUN. Работа сетевого стека ОС вне времени этого процесса в ней не учитывается.

Для воспроизведения запустите в изолированном namespace `ip link set lo up`, используйте конфигурации client/server из `tests/linux_tun.py` с `--mtu 1400` и нужным `--stack`. В серверной конфигурации маршрут к `198.51.100.40/32` подменяет адрес назначения на `127.0.0.1`, сохраняя исходный TCP-порт. На `127.0.0.1:18080` запустите `busybox httpd`, как в предыдущем примере. При имени TUN `bench0` команды для маршрута и нагрузки имеют следующий вид.

```bash
ip route add 198.51.100.40/32 dev bench0
truncate -s 1M "$work/origin/warm"
truncate -s 32M "$work/origin/data"
curl -fsS --noproxy '*' -o /dev/null http://198.51.100.40:18080/warm
curl -fsS --noproxy '*' --max-time 60 -o /dev/null \
  -w '%{http_code} %{size_download} %{time_starttransfer} %{time_total}\n' \
  http://198.51.100.40:18080/data
```

Запускайте последнюю команду один или четыре раза одновременно, проверяя HTTP 200 и размер 33554432 байта каждого ответа. Снимайте счётчики `/proc/PID/stat` и `VmHWM` клиента вокруг партии, как в примере выше. Изолированную функциональную проверку с автоматическим созданием и удалением TUN можно повторить отдельно. [Проверка системного TCP](system-stack.md)
