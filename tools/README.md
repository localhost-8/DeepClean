# DeepClean Tools — 108 файлов: 97 инструментов Python, 6 руководств, 5 bat-сценариев

Автономные CLI-утилиты поверх ядра DeepClean. Каждый инструмент = один модуль или операция. Запуск: `python tools/<имя>.py [--clean] [--yes] [--dry-run]`.

## Универсальные

| Инструмент | Назначение |
|---|---|
| dc.py | Универсальный CLI: `python tools/dc.py M58 M59 --clean`, группы all/security/network/junk/deep/traces |
| smart_run.py | Smart-очистка одной командой (81 модуль из 83) |
| list_processes.py | Процессы: PID/RAM/CPU/потоки/приоритет |
| kill_process.py | Приостановить/убить процесс (защищённые не трогаются) |
| kill_lockers.py | Кто блокирует файл/каталог (Restart Manager) + снятие блокировки + удаление |
| system_load.py | Что нагружает систему: топ CPU/RAM, автозагрузка, тяжёлые кэши + рекомендации |
| smart_search.py | Умный поиск по категориям: `python tools/smart_search.py temp,caches,games,net` (+ `--out file.json`) |
| net_analysis.py | Умный анализ сети: входящие/исходящие/порты/процессы/службы (M79) |
| app_analysis.py | Умный анализ приложений: место/кэши/версии/подписи/похожие папки (M80) |
| app_audit.py | Умный аудит приложений: скрытность/привилегии/подделки/сеть + вердикт (M89, 3.8.0) |
| system_inventory.py | Инвентаризация: ОС/профили/учётки/драйверы/сертификаты (M81) |
| full_scan.py | Расширенное полное сканирование: все модули по секциям + рекомендации |
| suggest_deep.py | Сухой анализ L1-L3 + рекомендации более глубокой очистки |
| build_dist.py | Обфусцированная сборка под ВАШ Python: байт-код .pyc, однофайловый .pyz, манифест SHA-256 |
| build_portable.py | Портативная сборка (исходники в .pyz, работает на любом Python 3.10+) |
| build_protected.py / build_protected.bat | МАКСИМАЛЬНАЯ защита: Cython .pyd + Nuitka C + MSVC LTO → настоящий машинный exe без PyInstaller (+ опции VMProtect/--sign); см. BUILD_PROTECT.md |
| defender_quick_scan.py | Быстрая/полная проверка Windows Defender (MpCmdRun) |
| security_status.py | Сводка: UAC/SmartScreen/Defender/файрвол/исключения |
| dir_sizes.py | Топ-N подкаталогов по размеру |
| disk_overview.py | Диски: занятость в процентах |
| quarantine_manage.py | Карантин СТАРЫХ версий (до 3.3): список/восстановление/очистка; в 3.3+ карантин в RAM |
| export_findings.py | Скан → JSON-отчёт по любым модулям |
| verify_hashes.py | SHA-256 инвентаризация и сверка целостности |
| sign.py | Подпись сборки кода (корпоративный контур) |

## Модульные инструменты (83)

| Модуль | Инструмент | Название | Ур. | Права | Риск |
|---|---|---|---|---|---|
| M01 | clean_temp_user.py | Временные файлы пользователей | L1 | user | low |
| M02 | clean_temp_system.py | Системные временные файлы | L1 | admin | low |
| M03 | clean_recycle.py | Корзина всех дисков | L1 | user | low |
| M04 | clean_windows_old.py | Windows.old и файлы бэкапов | L3 | admin | high |
| M05 | clean_vss_shadows.py | Старые теневые копии (VSS) | L3 | admin | high |
| M06 | clean_delivery.py | Кэш оптимизации доставки (DO) | L1 | admin | low |
| M07 | clean_winsxs.py | WinSxS через DISM API | L2 | admin | medium |
| M08 | clean_patch_cache.py | Осиротевшие MSI/MSP патчи | L3 | admin | medium |
| M09 | clean_installer_temp.py | Остатки установщиков ({GUID}, Config.Msi) | L2 | admin | medium |
| M10 | clean_thumb_cache.py | Кэш эскизов и иконок | L1 | user | low |
| M11 | clean_wer.py | Отчёты об ошибках и дампы (WER) | L1 | user | low |
| M12 | scan_event_logs.py | Журналы событий (wevtutil) | L2 | admin | medium |
| M13 | clean_telemetry.py | Данные телеметрии (DiagTrack/CEIP) | L2 | admin | medium |
| M14 | clean_muicache.py | MuiCache (битные ссылки) | L1 | user | low |
| M15 | clean_userassist.py | UserAssist (ROT13) и BAM/DAM | L2 | admin | medium |
| M16 | clean_featureusage.py | FeatureUsage и BagMRU | L2 | user | medium |
| M17 | clean_recent.py | Recent и списки переходов | L1 | user | low |
| M18 | clean_pinned.py | Закреплённые ярлыки без цели | L2 | user | medium |
| M19 | clean_notifications.py | База уведомлений wpndatabase.db | L2 | user | medium |
| M20 | clean_browser_caches.py | Кэши браузеров и мусорные сегменты | L1 | user | low |
| M21 | clean_shader_caches.py | Кэши шейдеров GPU (NVIDIA/AMD/Intel) | L1 | user | low |
| M22 | scan_orphan_data.py | Осиротевшие данные приложений | L3 | user | high |
| M23 | clean_cryptnet.py | Кэш сертификатов CryptnetUrlCache | L2 | admin | low |
| M24 | clean_font_cache.py | Кэш шрифтов (FontCache) | L2 | admin | medium |
| M25 | flush_network.py | DNS/ARP/NetBIOS и маршруты | L1 | user | low |
| M26 | clean_dev_caches.py | Кэши разработчика (pip/npm/NuGet/Docker/Go/…) | L2 | user | medium |
| M27 | clean_updater_leftovers.py | Остатки обновлений программ (updater/*.old/*.bak) | L2 | user | medium |
| M28 | clean_pup.py | ПУП и следы вирусов → карантин | L3 | admin | high |
| M29 | audit_tasks.py | Аудит планировщика задач (скрытые) | L2 | admin | medium |
| M30 | audit_wmi.py | WMI-подписки (__EventFilter и пр.) | L2 | admin | medium |
| M31 | scan_orphan_profiles.py | Осиротевшие профили (без учётных записей) | L3 | admin | high |
| M32 | audit_autorun.py | Аудит автозагрузки (Run/Startup) | L2 | user | medium |
| M33 | scan_services_residue.py | Следы служб (битые/ПУП) | L3 | admin | medium |
| M34 | compress_cold_dirs.py | LZX-сжатие холодных каталогов | L3 | admin | medium |
| M35 | compact_os.py | CompactOS | L3 | admin | medium |
| M36 | remove_uwp.py | UWP/bloatware (Appx) | L3 | admin | high |
| M37 | remove_provisioned.py | Provisioned Appx (DISM) | L3 | admin | high |
| M38 | remove_store.py | Microsoft Store (опционально) | L3 | admin | high |
| M39 | uninstall_inventory.py | Умный деинсталлятор (инвентаризация) | L2 | user | low |
| M40 | prune_old_versions.py | Обрезка старых версий (app-x.y.z) | L3 | user | medium |
| M41 | dedupe_webview2.py | Дубли WebView2 рантайма | L3 | admin | medium |
| M42 | dedupe_drivers.py | Дубли драйверов (pnputil) | L3 | admin | medium |
| M43 | find_duplicates.py | Дедупликация (хэш + схожесть) | L2 | user | medium |
| M44 | clean_zombies.py | Память и процессы-зомби | L2 | user | medium |
| M45 | run_diagnostics.py | Диагностика (драйверы/фризы/диски) | L1 | user | low |
| M46 | remove_edge.py | Edge и веб-мусор: полное удаление | L3 | admin | high |
| M47 | clean_extensions.py | Расширения и хэш-кэши браузеров | L2 | user | medium |
| M48 | find_large_files.py | Крупные файлы и битые ярлыки | L2 | user | medium |
| M49 | scan_heavy_programs.py | Тяжёлые программы (место/RAM/CPU) | L2 | user | low |
| M50 | clean_bgmodes.py | Фоновые режимы и обновляторы | L2 | user | medium |
| M51 | clean_ghost_devices.py | Устройства-призраки и неизвестные | L3 | admin | medium |
| M52 | protect_system.py | Защита: hosts/файрвол/политики/сеть | L2 | admin | medium |
| M53 | clean_hash_traces.py | Хэш-следы (Prefetch/Amcache/истории) | L2 | admin | medium |
| M54 | clean_oem.py | OEM и сторонний мусор (только система) | L3 | admin | high |
| M55 | clean_guests.py | Гостевые учётки и следы | L2 | admin | medium |
| M56 | guard_watch.py | Гвардия: шифровальщики и стилеры | L1 | user | medium |
| M57 | deep_junk.py | Глубокий поиск мусора (расширения, пустые) | L2 | user | medium |
| M58 | clean_hosts.py | Hosts: глубокая очистка и защита | L2 | admin | high |
| M59 | audit_ports.py | Открытые порты и соединения (нативно) | L2 | user | medium |
| M60 | repair_network.py | Сетевой стек: прокси, LSP, DNS | L2 | admin | medium |
| M61 | hunt_persistence.py | Персистентность: IFEO/Winlogon/LSA/Netsh | L3 | admin | high |
| M62 | hunt_droppers.py | Дропперы: Active Setup/COM/скрипты | L3 | admin | high |
| M63 | hunt_time_bombs.py | Логические бомбы и дорманты | L3 | user | medium |
| M64 | hunt_stealers.py | Стилеры: артефакты эксфильтрации | L3 | admin | high |
| M65 | hunt_masquerade.py | Маскарад и дроп-зоны (svchost вне системы) | L3 | admin | high |
| M66 | scan_rootkit_indicators.py | Индикаторы руткитов (отчёт) | L3 | admin | high |
| M67 | clean_ads.py | Альтернативные потоки NTFS (ADS) | L2 | user | medium |
| M68 | fix_browser_hijack.py | Хиджаки браузера и политик | L2 | user | medium |
| M69 | repair_defense.py | Восстановление защиты (Defender/UAC/службы) | L3 | admin | high |
| M70 | clean_error_logs.py | Журналы ошибок и следы сбоев | L2 | admin | low |
| M71 | clean_tech_junk.py | Технологический мусор (CPO/RMS/…/LOOT, 50+ кэшей) | L2 | user | medium |
| M72 | clean_legacy_versions.py | Устаревшие версии (Java/Python/NVIDIA, Package Cache) | L3 | admin | medium |
| M73 | scan_file_contents.py | Скан содержимого файлов (эксплойты/инфекции) | L3 | user | high |
| M74 | clean_hidden_junk.py | Скрытые раздутые каталоги (ProgramData/профили) | L3 | admin | high |
| M75 | system_load.py | Что нагружает систему + рекомендации | L1 | user | low |
| M76 | audit_cve.py | Аудит CVE/CWE и умное закрытие дыр | L2 | admin | medium |
| M77 | clean_browser_caches.py | Браузеры: глубокая чистка кэшей без потери данных | L1 | user | low |
| M78 | — (встроен) | Ошибки конфигурации: PATH/App Paths/деинсталляторы | L2 | user | medium |
| M79 | net_analysis.py | Умный анализ сети: соединения/порты/процессы | L2 | user | medium |
| M80 | app_analysis.py | Умный анализ приложений: место/кэши/версии/подписи | L2 | user | low |
| M81 | system_inventory.py | Инвентаризация: ОС/профили/драйверы/сертификаты/учётки | L1 | user | low |
| M89 | app_audit.py | Умный аудит приложений: скрытность/привилегии/подделки/сеть + вердикт 0-100 (3.8.0) | L2 | user | medium |

## Руководства

| Файл | Содержание |
|---|---|
| QUICKSTART.md | Быстрый старт: 5 минут до чистой системы |
| SECURITY_GUIDE.md | Полный аудит безопасности по шагам |
| MALWARE_RESPONSE.md | Ответ на заражение: стилеры/трояны/шифровальщики |
| NETWORK_GUIDE.md | Hosts, открытые порты, прокси, DNS |
| SCHEDULE.md | Расписание автозачистки через Планировщик задач |

## Пакетные файлы

| Файл | Действие |
|---|---|
| run_smart.bat | Smart-очистка от администратора |
| run_tests.bat | Прогон юнит-тестов |
| defender_quick_scan.bat | Быстрая проверка Defender |
| purge_quarantine.bat | Очистка карантина |
| schedule_weekly.bat | Установка еженедельной задачи в Планировщик |

## Безопасность

Защищённые процессы/службы (Defender, csrss, svchost и др.) никогда не завершаются. Удаление — окончательное, критичные операции создают точку восстановления. Перед массовой очисткой: `python tools/dc.py all --dry-run`.

## Обфускация и целостность (корпоративный контур)

`python tools/build_dist.py [--zip]` собирает защищённую поставку: исходники компилируются в байт-код
(.pyc, без .py), однофайловый `DeepClean.pyz` с встроенным манифестом SHA-256, плюс манифест всего
дерева. Проверка на машине: `python DeepClean.pyz --verify-integrity` (код 3 = файл подменён).
Флаг `--force-procs` (DeepClean.py и инструменты) завершает процессы, блокирующие удаление,
кроме защищённых (Defender/system), и удаляет файлы внутри каталога, если сам каталог не даётся.

## Максимальная защита: машинный код (Cython + Nuitka + LTO)

`tools\build_protected.bat` (или `python tools\build_protected.py`) — полностью автоматический
конвейер: тесты → стайдинг → Cython (.pyd, MSVC /O2 /GL /LTCG, исходники удаляются) →
Nuitka (--standalone --msvc=latest --lto=yes, без распаковки в %TEMP%) → опционально
VMProtect (--vmp) и подпись кода (--sign) → манифест SHA-256 + ZIP. PyInstaller не
используется. Полное руководство: `tools/BUILD_PROTECT.md`.

Остатки удалённых программ (M84): `python DeepClean.py --orphans` — детект каталогов
ProgramData/AppData/Program Files без установленного продукта, следов реестра,
призрачных записей Uninstall и мёртвых ярлыков; с `--yes` — полное авто-удаление
всего сразу; в меню — Диагностика → 8.
