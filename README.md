# mvpn-core

Нативное сетевое ядро на Rust. Приложение может встроить библиотеку в свой Tokio runtime или запустить самостоятельный CLI. Клиентскую и серверную роль задаёт один JSON с `inbounds`, `outbounds`, `dns` и `route`. Для сборки достаточно этого репозитория.

На Linux с оригинальным SagerNet sing-box проверены **VLESS + REALITY + Vision** с профилями Chrome 133 и Firefox 148 и **Hysteria2**. Для каждого протокола проверены TCP и UDP, обе роли нового ядра и две версии независимого peer. Версии сравнения — 1.14.6 и 1.15.0-alpha.15. [VLESS](doc/vless.md) · [Hysteria2](doc/hysteria2.md)

## Запуск

Нужны Rust 1.97.1, компилятор C/C++ и CMake. Cargo скачивает закреплённые версии зависимостей. Команды из корня репозитория запускают не требующий привилегий локальный HTTP/SOCKS5 proxy на порту 1080.

```bash
cargo build --release --locked --bin mvpn-core
target/release/mvpn-core check -c examples/local-proxy.json
target/release/mvpn-core run -c examples/local-proxy.json
```

Команда `format -c FILE` печатает весь отформатированный JSON в stdout, включая имеющиеся в нём реквизиты доступа. `check` проверяет типы, ссылки, параметры TLS и локальные PEM-файлы. Сокеты и FakeIP-хранилище открывает `run`.

### Локальная пара Hysteria2

Из корня репозитория подготовьте временный каталог. Следующие команды создают собственный CA и подписанный им сертификат для localhost. Первый терминал запускает сервер.

```bash
core="$PWD/target/release/mvpn-core"
work=$(mktemp -d)
cp examples/{client,server}.json "$work/"
cd "$work"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Loopback-CA \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost -keyout server.key -out server.csr
printf '%s\n' 'subjectAltName=DNS:localhost' 'extendedKeyUsage=serverAuth' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 1 -extfile server.ext -out server.pem
echo "$work"
"$core" run -c server.json
```

Во втором терминале перейдите в выведенный временный каталог и выполните `/путь/к/mvpn-core run -c client.json`. Клиент слушает `127.0.0.1:1080`, сервер — `127.0.0.1:18443/udp`. Для проверки можно запустить `python3 -m http.server 18080 --bind 127.0.0.1 --directory /путь/к/публичной/тестовой/папке` и выполнить:

```bash
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:18080/
```

### Встраивание

В Cargo.toml приложения добавьте `mvpn-core = { path = "../rust-box" }`. `Config::parse` и `Engine::start` используют тот же валидатор и те же транспорты, что и CLI. Приложение управляет runtime, логированием и временем жизни экземпляров. [Рабочий пример](examples/embed.rs)

```rust
use mvpn_core::{Config, Engine};

async fn run_service(json: &str) -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::start(Config::parse(json)?).await?;
    // Все слушатели готовы. Здесь приложение может пользоваться API ядра.
    tokio::signal::ctrl_c().await?;
    engine.shutdown().await;
    Ok(())
}
```

## Граница конфигурации

В репозитории есть собственная JSON Schema и дополнительные проверки зависимостей графа. Синтаксис — один JSON-файл без комментариев и повторяющихся имён полей. Относительные пути CLI отсчитываются от рабочего каталога. В библиотеке каталог задаёт `Config::parse_at`. Пустые или пропущенные теги подписываются индексом в соответствующем списке. Имена входов, выходов и DNS проверяются отдельно. Без настроенных выходов используется Direct, без `route.final` — первый выход. [Схема](doc/config.schema.json)

| Подсистема | Работающий объём |
| --- | --- |
| Локальные входы | SOCKS5 CONNECT и UDP ASSOCIATE, HTTP CONNECT и HTTP/1 forward proxy, mixed, пароль по списку пользователей. SOCKS5 outbound поддерживает TCP. |
| Правила | Первое совпавшее завершающее действие, вход, режим Rule/Direct, домен и суффикс, CIDR, сеть, порт, инверсия, reject. Действие resolve передаёт полученные адреса следующим правилам. |
| Выбор выхода | Selector, прерывание соединений по настройке. URLTest для конечных TCP-совместимых выходов делает HTTP(S) HEAD, учитывает интервал, допуск по задержке, простой и DNS каждой пробы. Rust API даёт результаты по выходам. |
| DNS | UDP, TCP, DoT, DoH, системное разрешение адресов, hijack TCP/UDP DNS, постоянный IPv4 FakeIP и обратная подстановка домена. [Точные условия](doc/dns.md) |
| TUN | smoltcp для TCP/UDP. На Linux проверены создание устройства, трафик, сохранение при reload и удаление. Поддержано ручное управление маршрутами с `auto_route: false`; CLI на Linux требует CAP_NET_ADMIN для создания устройства. На Windows используется Wintun с автоматическим именем. Поставка DLL и работа на реальном Windows-клиенте требуют отдельной проверки. |
| Горячее применение | `apply_revision` сравнивает ожидаемую ревизию. Прежние потоки сохраняют снимок своего маршрута. Изменение listeners, TUN, идентичности FakeIP-хранилища или уровня логирования требует перезапуска. В Unix CLI перечитывает файл по SIGHUP. |

Полный настольный профиль mVPN выходит за этот объём. Следующая работа включает системные DNS и автоматические маршруты с исключениями, правила по процессам, sniffing и SRS/GeoIP, три специальных BBR-профиля, корпоративный OpenConnect и внешний Zapret2. Интеграция с приложением — отдельный этап. [Матрица требований](doc/parity.md) · [Исходный документ](doc/native-vpn-core-codex-prompt.md)

## Проверки

```bash
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --release --locked --bin mvpn-core
python3 tests/check_consumer.py
```

Для межоперабельности нужен оригинальный исполняемый файл sing-box, Python 3.11+ и OpenSSL. Повторите команды для каждой версии. Тесты создают синтетические реквизиты и слушают только loopback. Тест TUN запускается в новом Linux network namespace.

```bash
export SING_BOX_BIN=/абсолютный/путь/к/sing-box
export MVPN_CORE_BIN="$PWD/target/release/mvpn-core"
python3 tests/vless_vision_interop.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
cargo test --locked -p mvpn-hysteria2 --test sing_box -- --ignored --test-threads=1
cargo test --locked -p mvpn-core --test dns_sing_box -- --ignored
sudo unshare --net python3 tests/linux_tun.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
```

Отдельно доступны [отчёт о проверке](doc/verification.md), [измерения loopback](doc/measurements.md), [архитектура и ограничения](doc/architecture.md) и [учёт лицензий](doc/licenses.md).
