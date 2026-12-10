# Происхождение серверного транспорта

В `src/auth.rs`, `src/hello.rs`, `src/buf_reader.rs` и `src/certificate.rs` есть код из Shoes, распространяемый по MIT. Уведомление об авторских правах и условия сохранены в [LICENSE-shoes](LICENSE-shoes). Точная ревизия исходников — [5b70e19cd5319eaf32d9258045fc0faab3efdfc8](https://github.com/cfal/shoes/tree/5b70e19cd5319eaf32d9258045fc0faab3efdfc8).

| Файл здесь | Исходники относительно `src/` в Shoes | Изменения |
| --- | --- | --- |
| `src/auth.rs` | `reality/reality_auth.rs` | Оставлены операции сервера — X25519, HKDF и расшифрование session ID. Исключено клиентское шифрование. |
| `src/hello.rs` | `reality/reality_hello.rs` | Разбор данных ClientHello и проверка key share ServerHello. Тесты, зависевшие от полного Shoes, исключены. |
| `src/buf_reader.rs` | `buf_reader.rs` | Сохранены используемые операции ограниченного чтения. |
| `src/certificate.rs` | `reality/reality_certificate.rs`, `reality/reality_rustls_adapter.rs` | Серверная HMAC-сертификация ключа Ed25519 и подпись CertificateVerify. Исключены ML-DSA, клиентский verifier и логирование. |
| `src/lib.rs` | `reality/reality_server.rs`, `reality/reality_target_flight.rs`, `reality/reality_server_handler.rs` | Адаптированы выбор ключевой группы, аутентификация и подготовка полёта TLS. Управление сокетами, обработка SNI и fallback написаны для этого ядра. |

TLS 1.3, обработку handshake transcript, ServerHello и дополнение зашифрованных записей предоставляет отдельный [форк rustls](https://github.com/cfal/rustls/tree/f1a23c187330386e9e7f14a21dbae368034dc430), лицензии Apache-2.0 OR ISC OR MIT. Эта зависимость ограничена серверным REALITY. Клиентские соединения с обычной проверкой CA используют отдельный TLS-контекст.

В репозитории сохраняется исходная MIT-лицензия перечисленных заимствований. Новые файлы проекта лицензируются по MIT OR Apache-2.0.
