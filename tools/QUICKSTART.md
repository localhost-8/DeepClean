# QUICKSTART — быстрый старт DeepClean

## 1. Запуск

```
python DeepClean.py            # интерактивное меню
python DeepClean.py --smart    # полный автомат (79 модулей из 81)
```

Программа сама запросит повышение прав (UAC). Без прав администратора часть модулей пропускается.

## 2. Порядок первой очистки (рекомендуется)

1. **Снимок состояния**: `python tools/security_status.py` и `python tools/disk_overview.py`
2. **Анализ без изменений**: `python DeepClean.py --smart --dry-run` — покажет всё найденное
3. **Точка восстановления**: создастся автоматически перед очисткой уровня L2+ от администратора
4. **Очистка**: `python DeepClean.py --smart` (или пункт 1 в меню), подтвердите
5. **Контроль**: снова `security_status.py` — все пункты должны быть OK

## 3. Уровни

| Уровень | Что входит |
|---|---|
| L1 | temp, корзина, кэши браузеров/GPU/эскизов, WER — безопасно ежедневно |
| L2 | + журналы, телеметрия, следы (Recent/UserAssist), DISM, дедупликация, hosts, порты, ADS, хиджаки браузера, ошибки PATH/конфигураций |
| L3 | + Windows.old, UWP/bloatware, драйверы, Edge, персистентность, стилеры, маскарад, руткит-индикаторы, восстановление защиты |
| Smart | L1-L3 сразу, кроме теневых копий (M05) и Store (M38) — они сохраняются для откката |

## 4. Умные системы анализа (без изменений в системе)

```
python DeepClean.py --search all                        # умный поиск по всем 108 категориям
python DeepClean.py --search "кэши,дубликаты,пустые папки,старые логи"
python DeepClean.py --search browsers,games,messengers --out report.json
python DeepClean.py --net-analysis                      # сеть: вход/исход/порты/процессы/службы
python DeepClean.py --app-analysis                      # приложения: место/кэши/версии/подписи
python DeepClean.py --inventory                         # ОС/профили/учётки/драйверы/сертификаты
python DeepClean.py --full-scan                         # все 81 модуль по 10 секциям + рекомендации
python DeepClean.py --search-list                       # список категорий поиска
```

## 5. Частые команды

```
python tools/dc.py M58 M59 M60          # только hosts + порты + сеть (анализ)
python tools/dc.py security --clean     # все охранные модули с очисткой
python tools/dc.py junk                 # весь мусор
python tools/dc.py M77                  # браузеры: глубокая чистка кэшей (без паролей/закладок)
python DeepClean.py --exclude "C:\Games" --exclude "D:\VM"   # исключить пути из очистки
python DeepClean.py --disks C,D -l 2    # ограничить дисковые модули буквами
python tools/audit_ports.py             # кто слушает порты
python tools/hunt_persistence.py        # глубокая персистентность (IFEO/Winlogon/LSA)
python tools/export_findings.py all -o report.json
```

## 6. Если что-то пошло не так

- Карантин: `python tools/quarantine_manage.py --list`, восстановление: `--restore <ID>`
- Hosts: оригинал сохраняется в `%PROGRAMDATA%\DeepClean\hosts_backup_*`
- Точка восстановления: Панель управления → Восстановление
- Логи обновлений и настройки экспортируются перед изменениями

## 7. Регламент

Еженедельно: Smart. Ежедневно (по желанию): `python DeepClean.py --watch 60` — мониторинг шифровальщиков + чистка temp. См. SCHEDULE.md.
