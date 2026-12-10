# Проверка самостоятельного ядра

9 декабря 2026 года, Linux x86_64. Использовались два отдельных процесса и синтетические реквизиты. Клиентом по очереди выступали нативный CLI и оригинальный CLI sing-box из Linux amd64 релизов SagerNet. TCP, вложенный TLS и UDP проверялись обменом данными. SHA-256 итоговой проверенной release-сборки Linux `1e3c9bff2a20223c5762f5cdc8da2a68f3508bfce846cea6b8a7ae23e18fc332`.

| Оригинальный peer | SHA-256 исполняемого файла | Направления | Результат |
| --- | --- | --- | --- |
| 1.14.6 | `b25ff28e2c9e90e1d2f201736d156200f2d5cd22ce98578e40bdbb6c2cfc31d2` | native → sing-box и sing-box → native | VLESS + REALITY + Vision, TCP/XUDP, Chrome/Firefox и Hysteria2 TCP/UDP прошли. |
| 1.15.0-alpha.15 | `6ec8a5bcd9ef5d84ee849d4858fae5a37bf19d64bc47b53122ce1f6faf1fdb32` | native → sing-box и sing-box → native | Тот же набор прошёл. |

Отрицательные проверки охватывают ошибки VLESS UUID/short ID, отказ аутентификации Hysteria2, ошибку имени сертификата и недоверенный CA. Для каждого оригинального peer отдельно проверены DNS через TCP/UDP и реальный Linux TUN в изолированном namespace. Совмещённые CLI-примеры Hysteria2 проверены HTTP-загрузкой через входы SOCKS5 и HTTP proxy. Библиотека собрана и запущена из отдельного Cargo workspace с path dependency без root-level patches.

Успешно выполнены форматирование, Clippy со строгими предупреждениями, тесты workspace и отдельный запуск интеграционных тестов с каждым внешним peer. Сборки `-zapret-0.4` тех же двух версий дополнительно проверены по протоколам. [Результаты VLESS](vless.md) · [Результаты Hysteria2](hysteria2.md) · [Команды для тестового стенда](../README.md#проверки)

Значения CPU, RSS и пропускной способности сняты отдельно на идентифицированной по SHA-256 release-сборке в процессе разработки. [Методика измерений](measurements.md)

Область фактической проверки охватывает Linux. Для Windows выполнены `cargo check` и полная кросс-сборка release CLI для `x86_64-pc-windows-gnu`. Получен PE32+ x86-64 с SHA-256 `744683e9dbaa6c9ced3c85eff4e5b53bfc34e400817c34c04f362711a8a51efe`. Wintun, системный DNS и восстановление маршрутов в реальной Windows-сессии не проверялись.
