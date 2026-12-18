# Восстановление после отказа relay

Пять независимых холодных стендов `star` по методике серии C из I10. На каждом — 15 процессов на TCP loopback одного Windows-хоста, `k=3`, `ALPHA=3`, `R=3`, три ретранслятора и штатный транспорт. После готовности контроллер удерживал ACK у получателя и останавливал второй активный relay. `recovery_ms` измеряется монотонным таймером от запуска остановки до получения конечного ACK по автоматически построенному пути. [Методика I10](../experiment.md) · [Сценарий инъекции](../../lab/scenarios.py)

**5/5 успешных восстановлений**, медиана 1 071,67 мс. Во время измерения на том же хосте шли регрессионные тесты. В каждой строке есть seed, остановленный NodeID и PID, исходный и новый `tunnel_id`, путь, `message_id`, номер попытки и статус подтверждения. `trial_id` указывает на манифест конкретного стенда с состояниями туннеля и условиями готовности. Манифест набора `20261217T210727Z-defense-relay-b5fdbb9a` фиксирует хэш исходников, профиля и JSONL. [JSONL](raw_metrics.jsonl) · [CSV](raw_metrics.csv) · [Манифест](manifest.json)

Из корня проекта в PowerShell.

```powershell
.\.venv\Scripts\python.exe -m lab.analytics reports/defense-data results/defense-rebuilt
Import-Csv results/defense-rebuilt/summary_stats.csv | Where-Object metric -in 'success','recovery_ms' | Format-Table metric,n,attempts,failures,median
```

Для `success` ожидаются `n=5`, `attempts=5`, `failures=0`. Файл `raw_metrics.jsonl` хранится с неизменными LF для проверки контрольной суммы после копирования.
