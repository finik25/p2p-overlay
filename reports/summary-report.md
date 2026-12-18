# Сводный отчёт о курсовой работе

Прототип реализует защищённую оверлейную сеть независимых процессов, распределённый поиск и репликацию в DHT Kademlia-lite, туннели и прикладную доставку. Архитектура изложена в [архитектуре](../ARCHITECTURE.md), формат и проверки — в [протоколе](../PROTOCOL.md), модель противника — в [модели угроз](threat-model.md). Методика, данные и ограничения приведены в [эксперименте](experiment.md).

Стенд использует полносвязный IP loopback одного хоста; схемы bootstrap не ограничивают физическую связность. Задержка и потери моделируются в транспорте и не являются экспериментом с IP loss. Измерения зависят от ОС, TLS и нагрузки; повторы на одном стенде не доказывают масштабируемость или анонимность. Решения по E7-5 и E7-6 остаются за преподавателем.

## Результаты проверки

Единый [прогон I10](../results/experiments/20261207T072828Z-I10-65e49eab/manifest.json) завершился со статусом `passed`: 43 задания и 8 графиков. В контрольных поисках A по каждой схеме прошли 150 из 150, после отказа хранителя запись найдена в 5 из 5 опытов, после отказа relay доставка восстановилась в 5 из 5. Медианы и условия — в [отчёте эксперимента](experiment.md). Полная регрессия: 240 тестов, 0 ошибок и пропусков; [JUnit](../results/i11-final-tests.xml).

Чистая установка и семь сценариев стенда проверены отдельно: [проверка I11](i11-validation.md).

## Обоснование инженерных решений и превышение базового уровня

- Вместо самописного AKE выбран промышленный взаимный TLS 1.3: hop-by-hop защищает соседние соединения, вложенный E2E поверх `MemoryBIO` защищает прикладные данные от ретрансляторов. Проверяются билет, ожидаемый NodeID и точный leaf; TLS 1.2 и 0-RTT не допускаются. Это сокращает риск ошибок в проектировании криптопротокола и соответствует границам [модели угроз](threat-model.md), но не доказывает анонимность или защиту от всех атак. [Протокол](../PROTOCOL.md).
- Дополнительное требование E7-4 реализовано сверх обязательного минимума: файлы до 64 МиБ, SHA-256 каждого блока и готового файла, квоты и восстановление при предусмотренных сбоях и повторах. Это не заявление о произвольном возобновлении любого прерванного обмена. [Контроль предельного размера](../results/i08-max-5f1ac50d/manifest.json), [методика](experiment.md).
- Выполнены два этапа аудита безопасности и гонок, I01–I06 и I07–I10. В захвате проверено отсутствие конкретного контрольного маркера открытого текста. В эксперименте на стендах из 15 процессов сохранены 4 370 строк измерений и состояний попыток. Для проверки на защите используется отдельный набор из пяти холодных запусков. [Тесты](../tests) · [Эксперимент](experiment.md) · [Данные защиты](defense-data/README.md)

## Цель и устройство

Цель — построить и исследовать защищённый оверлей с распределённым поиском. Объект исследования — одноранговая сеть; предмет — маршрутизация, хранение адресных записей, защищённая ретрансляция и восстановление после отказов.

Узел разделён на [транспорт](../src/overlay/transport), [протокол](../src/overlay/protocol), [DHT](../src/overlay/dht), [защиту](../src/overlay/security), [туннель](../src/overlay/tunnel) и [приложение](../src/overlay/app). TCP несёт ограниченные кадры; TLS 1.3 аутентифицирует соседей. Идентификатор связан с ключом, билет ограничивает допуск к прогону. DHT использует XOR и ограниченные k-bucket, итеративный параллельный lookup и проверяемые подписанные записи. Хранители реплицируют записи; владелец выполняет republish до истечения TTL. Детали алгоритмов, конфликтов и форматов определены в [архитектуре](../ARCHITECTURE.md) и [протоколе](../PROTOCOL.md).

Построение туннеля подтверждает цепочку различных ретрансляторов; поверх неё конечные узлы устанавливают отдельную защищённую сессию. После отказа активного ретранслятора строится новый маршрут. Hop TLS скрывает содержимое на линии, но не от промежуточного узла; сквозной TLS дополнительно защищает прикладные данные от ретрансляторов. Ни один из этих механизмов сам по себе не доказывает анонимность.

Раздельные графы underlay, bootstrap, DHT и туннелей и условия готовности описаны в [отчёте стенда](i07.md); серии, размеры выборок, измеренные значения и графики — в [отчёте эксперимента](experiment.md). Существующие unit-, integration- и negative-проверки находятся в [тестах](../tests).

## Сравнение структурированных сетей

Kademlia использует XOR-расстояние и buckets, а итеративный поиск запрашивает несколько контактов. Chord организует идентификаторы в кольцо и использует таблицу переходов; Pastry маршрутизирует с учётом общих префиксов идентификаторов. В проекте выбран Kademlia-lite: его ограниченные buckets и параллельный lookup непосредственно соответствуют проверяемым сценариям. Chord и Pastry здесь не реализованы и не измерялись, поэтому сравнений производительности нет.

## Источники

1. Maymounkov, Mazières. [Kademlia](https://pdos.csail.mit.edu/~petar/papers/maymounkov-kademlia-lncs.pdf).
2. Stoica и др. [Chord](https://pdos.csail.mit.edu/papers/chord:sigcomm01/chord_sigcomm.pdf).
3. Rowstron, Druschel. [Pastry](https://www.cs.rice.edu/~druschel/PAST/pastry.pdf).
4. [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html).
5. [RFC 8032: EdDSA](https://www.rfc-editor.org/rfc/rfc8032.html).
6. [RFC 5280: сертификаты X.509](https://www.rfc-editor.org/rfc/rfc5280.html).
7. [RFC 8949: CBOR](https://www.rfc-editor.org/rfc/rfc8949.html).
8. [RFC 9293: TCP](https://www.rfc-editor.org/rfc/rfc9293.html).
9. [RFC 6234: SHA](https://www.rfc-editor.org/rfc/rfc6234.html).
10. [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869.html).
11. [RFC 5116: AEAD](https://www.rfc-editor.org/rfc/rfc5116.html).
12. [Python ssl](https://docs.python.org/3.13/library/ssl.html).
13. [cryptography X.509](https://cryptography.io/en/46.0.6/x509/reference/).

## Матрица требований E1–E9

Матрица указывает опорные свидетельства по итерации и не заменяет проверку каждого критерия преподавателем. Для E7-5, E7-6 и приёмочных требований I11 необходимы дополнительные подтверждения.

| ID | Требование | Приоритет | Свидетельства |
|---|---|---|---|
| E1-1 | Проектное решение. | О | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E1-2 | Структура проекта и конфигурация. | О | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E1-3 | TCP-взаимодействие. | О | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E1-4 | Кадрирование. | О | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E1-5 | Потоковый декодер. | О | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E1-6 | Ограничения и корреляция RPC. | О | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E1-7 | Расширенная обработка ошибок. | Ж | [среда](i01-environment.md), [транспорт](../tests/integration/test_transport.py) |
| E2-1 | Устойчивая идентичность. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-2 | Связь ключа и `NodeID`. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-3 | XOR-метрика и k-bucket. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-4 | LRU-подобное обновление. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-5 | `PING` и `FIND_NODE`. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-6 | Итеративный lookup. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-7 | Bootstrap без центра. | О | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E2-8 | Две bootstrap-схемы. | Ж | [пилот](pilot.md), [поиск](../tests/integration/test_lookup.py) |
| E3-1 | Формат `NodeRecord`. | О | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E3-2 | Валидация записи. | О | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E3-3 | RPC `STORE`/`FIND_VALUE`. | О | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E3-4 | Репликация. | О | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E3-5 | Отказ хранителя. | О | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E3-6 | TTL и защита от отката. | О | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E3-7 | Обслуживание записей. | Ж | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml) |
| E4-1 | Модель угроз. | О | [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py) |
| E4-2 | Взаимная аутентификация. | О | [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py) |
| E4-3 | Конфиденциальность. | О | [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py); [сообщения](../tests/integration/test_messages.py), [манифест](../results/20261206T003539Z-messages-62fc81e8/manifest.json) |
| E4-4 | Целостность. | О | [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py) |
| E4-5 | Replay-защита. | О | [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py); [сообщения](../tests/integration/test_messages.py), [манифест](../results/20261206T003539Z-messages-62fc81e8/manifest.json) |
| E4-6 | Регрессия DHT. | О | [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py) |
| E4-7 | Расширенная проверка. | Ж | [записи](../tests/integration/test_records.py), [JUnit](../results/i03-tests.xml); [угрозы](threat-model.md), [безопасность](../tests/integration/test_security.py); [сообщения](../tests/integration/test_messages.py), [манифест](../results/20261206T003539Z-messages-62fc81e8/manifest.json) |
| E5-1 | Модель туннеля. | О | [туннель](../tests/integration/test_tunnel.py), [манифест](../results/20261206T001529Z-tunnel-749af888/manifest.json) |
| E5-2 | Построение туннеля. | О | [туннель](../tests/integration/test_tunnel.py), [манифест](../results/20261206T001529Z-tunnel-749af888/manifest.json) |
| E5-3 | Реальная ретрансляция. | О | [туннель](../tests/integration/test_tunnel.py), [манифест](../results/20261206T001529Z-tunnel-749af888/manifest.json) |
| E5-4 | End-to-end защита. | О | [сообщения](../tests/integration/test_messages.py), [манифест](../results/20261206T003539Z-messages-62fc81e8/manifest.json) |
| E5-5 | Прикладное сообщение. | О | [сообщения](../tests/integration/test_messages.py), [манифест](../results/20261206T003539Z-messages-62fc81e8/manifest.json) |
| E5-6 | Восстановление. | О | [туннель](../tests/integration/test_tunnel.py), [манифест](../results/20261206T001529Z-tunnel-749af888/manifest.json); [сообщения](../tests/integration/test_messages.py), [манифест](../results/20261206T003539Z-messages-62fc81e8/manifest.json) |
| E5-7 | Усложнённый маршрут. | Ж | [туннель](../tests/integration/test_tunnel.py), [манифест](../results/20261206T001529Z-tunnel-749af888/manifest.json) |
| E6-1 | Стенд выбранного масштаба. | О | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E6-2 | Bootstrap-схемы. | О | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E6-3 | Невырожденность. | О | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E6-4 | Серия lookup. | О | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E6-5 | Работа без bootstrap. | О | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E6-6 | Сценарии отказов. | О | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E6-7 | Дополнительные схемы. | Ж | [стенд](i07.md), [тест](../tests/integration/test_lab.py) |
| E7-1 | Регрессия основной системы. | О | [эксперимент](experiment.md), [файлы](../tests/integration/test_files.py); [модель](experiment.md), [тест](../tests/integration/test_impairment.py) |
| E7-2 | План расширения. | О | [эксперимент](experiment.md), [файлы](../tests/integration/test_files.py) |
| E7-3 | Воспроизводимость. | О | [эксперимент](experiment.md), [файлы](../tests/integration/test_files.py); [модель](experiment.md), [тест](../tests/integration/test_impairment.py) |
| E7-4 | Передача файлов. | Ж | [эксперимент](experiment.md), [файлы](../tests/integration/test_files.py) |
| E7-5 | Ограниченный underlay. | Ж | [стенд](i07.md), [тест](../tests/integration/test_lab.py); согласование не подтверждено |
| E7-6 | Управляемая деградация. | Ж | [модель](experiment.md), [тест](../tests/integration/test_impairment.py); согласование не подтверждено |
| E8-1 | План эксперимента. | О | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E8-2 | Метаданные прогона. | О | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E8-3 | Требуемые серии. | О | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E8-4 | Сырые данные. | О | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E8-5 | Статистическое описание. | О | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E8-6 | Интерпретация. | О | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E8-7 | Корректные квантили. | Ж | [эксперимент](experiment.md), [тест](../tests/integration/test_experiments.py) |
| E9-1 | Чистый запуск. | О | [руководство](../USERGUIDE.md), [README](../README.md); приёмка и репетиция требуют подтверждения |
| E9-2 | Комплект документации. | О | [руководство](../USERGUIDE.md), [README](../README.md); приёмка и репетиция требуют подтверждения |
| E9-3 | Тестовый комплект. | О | [тесты](../tests), [JUnit: 240 passed](../results/i11-final-tests.xml) |
| E9-4 | Прослеживаемость. | О | [руководство](../USERGUIDE.md), [README](../README.md); приёмка и репетиция требуют подтверждения |
| E9-5 | Пояснительная записка. | О | [руководство](../USERGUIDE.md), [README](../README.md); приёмка и репетиция требуют подтверждения |
| E9-6 | Презентация и доклад. | О | [руководство](../USERGUIDE.md), [README](../README.md); приёмка и репетиция требуют подтверждения |
| E9-7 | Автоматическая проверка. | Ж | [руководство](../USERGUIDE.md), [README](../README.md); приёмка и репетиция требуют подтверждения |
