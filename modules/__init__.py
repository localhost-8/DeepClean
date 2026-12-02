"""Реестр модулей DeepClean: 100 сканеров/очистителей L1-L3 (v3.8.15).

Каждый модуль — словарь с полями: id (M01-M100), key, name, уровень 1-3,
admin (нужны ли права), риск (low/medium/high), opt_in (только с явного
--allow-highrisk), scan(app) -> list[Finding] и опциональный clean.

v3.8.15 — ВСЕОХВАТНЫЙ КОНТУР: M96 (всеохватный сканер каждого файла
и формата), M97 (универсальный поиск), M98 (скрытые угрозы и
уязвимости), M99 (крупные папки проектов), M100 (выгрузка следов ПО).

v3.8.11 — СКАНИРОВАНИЕ НА ВСЕХ УРОВНЯХ: M95 (сверка всего диска), M52
и M58 (защита hosts/файрвол/политики) переведены на УРОВЕНЬ 1 — полный
охват уже на L1, глубина растёт с уровнем (L3 сверяет диск с глубоким
хэшем SHA-256). Прежний пункт меню 5 «Защита и мониторинг» убран —
защита встроена в каждый уровень (protection_brief в автопилоте).
"""

from modules import (adsscan, appanalysis, appaudit, appunload, apps, archscan, asyncprobe, bgmodes, bhijack, bigfolders, bootshield,
                     browsers, caches, contentscan, crossos, cveaudit, deepjunk, diskmod, diskverify, droppers,
                     dropzones, envcheck, errlogs, evasion, forensics, ghosts, guard, guests, hibernate, hiddenjunk,
                     junk_files, legacy, monitor, netanalysis, netports, netrepair, oem, omniscan, onlinethreat, orphans,
                     persist, procctl, protect, rootind, securfix, security, selfhosts, selftrace, stealers,
                     storage, sysinventory, sysload, system, techjunk, threatsig, threatscope, timebombs, traces,
                     univsearch, vmhosts, webtools)

MODULES = [
    {'id': 'M01', 'key': 'M01', 'name': 'Временные файлы пользователей', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': junk_files.scan_temp_user, 'clean': None},
    {'id': 'M02', 'key': 'M02', 'name': 'Системные временные файлы', 'level': 1, 'admin': True,
     'risk': 'low', 'opt_in': False, 'scan': junk_files.scan_temp_system, 'clean': None},
    {'id': 'M03', 'key': 'M03', 'name': 'Корзина всех дисков', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': junk_files.scan_recycle_bin, 'clean': junk_files.clean_recycle_bin},
    {'id': 'M04', 'key': 'M04', 'name': 'Windows.old и файлы бэкапов', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': junk_files.scan_windows_old, 'clean': None},
    {'id': 'M05', 'key': 'M05', 'name': 'Старые теневые копии (VSS)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': True, 'scan': junk_files.scan_vss_shadows, 'clean': None},
    {'id': 'M06', 'key': 'M06', 'name': 'Кэш оптимизации доставки (DO)', 'level': 1, 'admin': True,
     'risk': 'low', 'opt_in': False, 'scan': junk_files.scan_delivery_optimization, 'clean': None},
    {'id': 'M07', 'key': 'M07', 'name': 'WinSxS через DISM API', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': system.scan_winsxs, 'clean': system.clean_winsxs},
    {'id': 'M08', 'key': 'M08', 'name': 'Осиротевшие MSI/MSP патчи', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': junk_files.scan_patch_cache, 'clean': None},
    {'id': 'M09', 'key': 'M09', 'name': 'Остатки установщиков ({GUID}, Config.Msi)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': junk_files.scan_installer_temp, 'clean': None},
    {'id': 'M10', 'key': 'M10', 'name': 'Кэш эскизов и иконок', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': junk_files.scan_thumb_icon_cache, 'clean': None},
    {'id': 'M11', 'key': 'M11', 'name': 'Отчёты об ошибках и дампы (WER)', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': junk_files.scan_wer_dumps, 'clean': None},
    {'id': 'M12', 'key': 'M12', 'name': 'Журналы событий (wevtutil)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': system.scan_event_logs, 'clean': None},
    {'id': 'M13', 'key': 'M13', 'name': 'Данные телеметрии (DiagTrack/CEIP)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': system.scan_telemetry, 'clean': system.clean_telemetry},
    {'id': 'M14', 'key': 'M14', 'name': 'MuiCache (битные ссылки)', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': traces.scan_muicache, 'clean': None},
    {'id': 'M15', 'key': 'M15', 'name': 'UserAssist (ROT13) и BAM/DAM', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': traces.scan_userassist_bam, 'clean': None},
    {'id': 'M16', 'key': 'M16', 'name': 'FeatureUsage и BagMRU', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': traces.scan_featureusage, 'clean': None},
    {'id': 'M17', 'key': 'M17', 'name': 'Recent и списки переходов', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': traces.scan_recent_jumplinks, 'clean': None},
    {'id': 'M18', 'key': 'M18', 'name': 'Закреплённые ярлыки без цели', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': traces.scan_pinned_orphans, 'clean': None},
    {'id': 'M19', 'key': 'M19', 'name': 'База уведомлений wpndatabase.db', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': traces.scan_notifications_db,
     'clean': traces.clean_notifications},
    {'id': 'M20', 'key': 'M20', 'name': 'Мусорные сегменты AppData (веб-кэши, Crashpad)', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': caches.scan_junk_segments, 'clean': None},
    {'id': 'M21', 'key': 'M21', 'name': 'Кэши шейдеров GPU (NVIDIA/AMD/Intel)', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': caches.scan_shader_caches, 'clean': None},
    {'id': 'M22', 'key': 'M22', 'name': 'Осиротевшие данные приложений', 'level': 3, 'admin': False,
     'risk': 'high', 'opt_in': False, 'scan': caches.scan_orphan_data, 'clean': None},
    {'id': 'M23', 'key': 'M23', 'name': 'Кэш сертификатов CryptnetUrlCache', 'level': 2, 'admin': True,
     'risk': 'low', 'opt_in': False, 'scan': system.scan_certificate_cache, 'clean': None},
    {'id': 'M24', 'key': 'M24', 'name': 'Кэш шрифтов (FontCache)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': system.scan_font_cache, 'clean': system.clean_font_cache},
    {'id': 'M25', 'key': 'M25', 'name': 'DNS/ARP/NetBIOS и маршруты', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': system.scan_network_flush, 'clean': None},
    {'id': 'M26', 'key': 'M26', 'name': 'Кэши разработчика (pip/npm/NuGet/Docker/Go/…)', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': caches.scan_dev_caches, 'clean': None},
    {'id': 'M27', 'key': 'M27', 'name': 'Остатки обновлений программ (updater/*.old/*.bak)', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': caches.scan_updater_leftovers, 'clean': None},
    {'id': 'M28', 'key': 'M28', 'name': 'ПУП и следы вирусов → карантин', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': security.scan_pup, 'clean': security.clean_pup},
    {'id': 'M29', 'key': 'M29', 'name': 'Аудит планировщика задач (скрытые)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': security.scan_task_audit, 'clean': None},
    {'id': 'M30', 'key': 'M30', 'name': 'WMI-подписки (__EventFilter и пр.)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': security.scan_wmi_subs, 'clean': None},
    {'id': 'M31', 'key': 'M31', 'name': 'Осиротевшие профили (без учётных записей)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': security.scan_orphan_profiles, 'clean': None},
    {'id': 'M32', 'key': 'M32', 'name': 'Аудит автозагрузки (Run/Startup)', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': security.scan_autorun, 'clean': None},
    {'id': 'M33', 'key': 'M33', 'name': 'Следы служб (битые/ПУП)', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': security.scan_services_residue, 'clean': None},
    {'id': 'M34', 'key': 'M34', 'name': 'LZX-сжатие холодных каталогов', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': storage.scan_compression, 'clean': None},
    {'id': 'M35', 'key': 'M35', 'name': 'CompactOS', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': True, 'scan': storage.scan_compactos, 'clean': storage.clean_compactos},
    {'id': 'M36', 'key': 'M36', 'name': 'UWP/bloatware (Appx)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': apps.scan_uwp, 'clean': apps.clean_uwp},
    {'id': 'M37', 'key': 'M37', 'name': 'Provisioned Appx (DISM)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': apps.scan_provisioned, 'clean': apps.clean_provisioned},
    {'id': 'M38', 'key': 'M38', 'name': 'Microsoft Store (опционально)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': True, 'scan': apps.scan_store, 'clean': apps.clean_store},
    {'id': 'M39', 'key': 'M39', 'name': 'Умный деинсталлятор (инвентаризация)', 'level': 2, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': apps.scan_smart_uninstaller, 'clean': None},
    {'id': 'M40', 'key': 'M40', 'name': 'Обрезка старых версий (app-x.y.z)', 'level': 3, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': apps.scan_version_pruning, 'clean': None},
    {'id': 'M41', 'key': 'M41', 'name': 'Дубли WebView2 рантайма', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': apps.scan_webview2, 'clean': None},
    {'id': 'M42', 'key': 'M42', 'name': 'Дубли драйверов (pnputil)', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': storage.scan_driver_store, 'clean': None},
    {'id': 'M43', 'key': 'M43', 'name': 'Дедупликация (хэш + схожесть)', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': storage.scan_dedup, 'clean': None},
    {'id': 'M44', 'key': 'M44', 'name': 'Память и процессы-зомби', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': system.scan_memory_zombies, 'clean': system.clean_memory_zombies},
    {'id': 'M45', 'key': 'M45', 'name': 'Диагностика (драйверы/фризы/диски)', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': system.scan_diagnostics, 'clean': None},
    {'id': 'M46', 'key': 'M46', 'name': 'Edge и веб-мусор: полное удаление', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': webtools.scan_edge_removal, 'clean': webtools.clean_edge_removal},
    {'id': 'M47', 'key': 'M47', 'name': 'Расширения и хэш-кэши браузеров', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': webtools.scan_browser_extensions,
     'clean': webtools.clean_browser_extensions},
    {'id': 'M48', 'key': 'M48', 'name': 'Крупные файлы и битые ярлыки', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': diskmod.scan_large_and_shortcuts, 'clean': None},
    {'id': 'M49', 'key': 'M49', 'name': 'Тяжёлые программы (место/RAM/CPU)', 'level': 2, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': procctl.scan_heavy_programs, 'clean': None},
    {'id': 'M50', 'key': 'M50', 'name': 'Фоновые режимы и обновляторы', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': bgmodes.scan_background_modes,
     'clean': bgmodes.clean_background_modes},
    {'id': 'M51', 'key': 'M51', 'name': 'Устройства-призраки и неизвестные', 'level': 3, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': ghosts.scan_ghost_devices, 'clean': ghosts.clean_ghost_devices},
    {'id': 'M52', 'key': 'M52', 'name': 'Защита: hosts/файрвол/политики/сеть', 'level': 1, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': protect.scan_protection, 'clean': protect.clean_protection},
    {'id': 'M53', 'key': 'M53', 'name': 'Хэш-следы (Prefetch/Amcache/истории)', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': forensics.scan_hash_traces, 'clean': None},
    {'id': 'M54', 'key': 'M54', 'name': 'OEM и сторонний мусор (только система)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': True, 'scan': oem.scan_oem, 'clean': oem.clean_oem},
    {'id': 'M55', 'key': 'M55', 'name': 'Гостевые учётки и следы', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': guests.scan_guests, 'clean': guests.clean_guests},
    {'id': 'M56', 'key': 'M56', 'name': 'Гвардия: шифровальщики и стилеры', 'level': 1, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': guard.scan_guard, 'clean': guard.clean_guard},
    {'id': 'M57', 'key': 'M57', 'name': 'Глубокий поиск мусора (расширения, пустые)', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': deepjunk.scan_deep_junk, 'clean': None},
    {'id': 'M58', 'key': 'M58', 'name': 'Hosts: глубокая очистка и защита', 'level': 1, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': selfhosts.scan_hosts_deep, 'clean': selfhosts.clean_hosts_deep},
    {'id': 'M59', 'key': 'M59', 'name': 'Открытые порты и соединения (нативно)', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': netports.scan_open_ports, 'clean': netports.clean_open_ports},
    {'id': 'M60', 'key': 'M60', 'name': 'Сетевой стек: прокси, LSP, DNS', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': netrepair.scan_net_repair, 'clean': netrepair.clean_net_repair},
    {'id': 'M61', 'key': 'M61', 'name': 'Персистентность: IFEO/Winlogon/LSA/Netsh', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': persist.scan_persistence, 'clean': persist.clean_persistence},
    {'id': 'M62', 'key': 'M62', 'name': 'Дропперы: Active Setup/COM/скрипты', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': droppers.scan_droppers, 'clean': droppers.clean_droppers},
    {'id': 'M63', 'key': 'M63', 'name': 'Логические бомбы и дорманты', 'level': 3, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': timebombs.scan_time_bombs, 'clean': None},
    {'id': 'M64', 'key': 'M64', 'name': 'Стилеры: артефакты эксфильтрации', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': stealers.scan_stealer_artifacts,
     'clean': stealers.clean_stealer_artifacts},
    {'id': 'M65', 'key': 'M65', 'name': 'Маскарад и дроп-зоны (svchost вне системы)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': dropzones.scan_masquerade, 'clean': None},
    {'id': 'M66', 'key': 'M66', 'name': 'Индикаторы руткитов (отчёт)', 'level': 3, 'admin': True,
     'risk': 'high', 'opt_in': False, 'scan': rootind.scan_rootkit_indicators, 'clean': None},
    {'id': 'M67', 'key': 'M67', 'name': 'Альтернативные потоки NTFS (ADS)', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': adsscan.scan_ads, 'clean': adsscan.clean_ads},
    {'id': 'M68', 'key': 'M68', 'name': 'Хиджаки браузера и политик', 'level': 2, 'admin': False,
     'risk': 'medium', 'opt_in': False, 'scan': bhijack.scan_browser_hijack,
     'clean': bhijack.clean_browser_hijack},
    {'id': 'M69', 'key': 'M69', 'name': 'Восстановление защиты (Defender/UAC/службы)', 'level': 3,
     'admin': True, 'risk': 'high', 'opt_in': False, 'scan': securfix.scan_defense_repair,
     'clean': securfix.clean_defense_repair},
    {'id': 'M70', 'key': 'M70', 'name': 'Журналы ошибок и следы сбоев', 'level': 2, 'admin': True,
     'risk': 'low', 'opt_in': False, 'scan': errlogs.scan_error_logs, 'clean': None},
    {'id': 'M71', 'key': 'M71', 'name': 'Технологический мусор (CPO/RMS/…/LOOT, 50+ кэшей)', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': techjunk.scan_tech_junk, 'clean': None},
    {'id': 'M72', 'key': 'M72', 'name': 'Устаревшие версии (Java/Python/NVIDIA, Package Cache)', 'level': 3,
     'admin': True, 'risk': 'medium', 'opt_in': False, 'scan': legacy.scan_legacy_versions, 'clean': None},
    {'id': 'M73', 'key': 'M73', 'name': 'Скан содержимого файлов (эксплойты/инфекции)', 'level': 3,
     'admin': False, 'risk': 'high', 'opt_in': False, 'scan': contentscan.scan_file_contents,
     'clean': None},
    {'id': 'M74', 'key': 'M74', 'name': 'Скрытые раздутые каталоги (ProgramData/профили)', 'level': 3,
     'admin': True, 'risk': 'high', 'opt_in': False, 'scan': hiddenjunk.scan_hidden_junk, 'clean': None},
    {'id': 'M75', 'key': 'M75', 'name': 'Что нагружает систему + рекомендации', 'level': 1, 'admin': False,
     'risk': 'low', 'opt_in': False, 'scan': sysload.scan_system_load, 'clean': None},
    {'id': 'M76', 'key': 'M76', 'name': 'Аудит CVE/CWE и умное закрытие дыр', 'level': 2, 'admin': True,
     'risk': 'medium', 'opt_in': False, 'scan': cveaudit.scan_cve_audit,
     'clean': cveaudit.clean_cve_audit},
    {'id': 'M77', 'key': 'M77', 'name': 'Браузеры: глубокая чистка кэшей без потери данных', 'level': 1,
     'admin': False, 'risk': 'low', 'opt_in': False, 'scan': browsers.scan_browsers, 'clean': None},
    {'id': 'M78', 'key': 'M78', 'name': 'Ошибки конфигурации: PATH/App Paths/деинсталляторы', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': envcheck.scan_env_errors,
     'clean': envcheck.clean_env_errors},
    {'id': 'M79', 'key': 'M79', 'name': 'Умный анализ сети: соединения/порты/процессы', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': netanalysis.scan_net_analysis,
     'clean': None},
    {'id': 'M80', 'key': 'M80', 'name': 'Умный анализ приложений: место/кэши/версии/подписи', 'level': 2,
     'admin': False, 'risk': 'low', 'opt_in': False, 'scan': appanalysis.scan_app_analysis,
     'clean': None},
    {'id': 'M81', 'key': 'M81', 'name': 'Инвентаризация: ОС/профили/драйверы/сертификаты/учётки', 'level': 1,
     'admin': False, 'risk': 'low', 'opt_in': False, 'scan': sysinventory.scan_inventory,
     'clean': None},
    {'id': 'M82', 'key': 'M82', 'name': 'Нулевой след: собственные артефакты (файлы/реестр/задачи)',
     'level': 1, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': selftrace.scan_self_trace, 'clean': None},
    {'id': 'M83', 'key': 'M83', 'name': 'Архивы: дубликаты/мусор/вложенные внутри (zip/tar)', 'level': 2,
     'admin': False, 'risk': 'low', 'opt_in': False, 'scan': archscan.scan_archives, 'clean': None},
    {'id': 'M84', 'key': 'M84', 'name': 'Остатки удалённых программ (каталоги/реестр/ярлыки)', 'level': 3,
     'admin': True, 'risk': 'high', 'opt_in': False, 'scan': orphans.scan_orphan_residue,
     'clean': None},
    {'id': 'M85', 'key': 'M85', 'name': 'Гибернация: hiberfil.sys (powercfg /h, восстановление)',
     'level': 2, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': hibernate.scan_hibernate, 'clean': hibernate.clean_hibernate},
    {'id': 'M86', 'key': 'M86', 'name': 'Онлайн-базы угроз: малварь + CVE (всё в RAM)', 'level': 2,
     'admin': False, 'risk': 'medium', 'opt_in': False, 'scan': onlinethreat.scan_online_threat,
     'clean': None},
    {'id': 'M87', 'key': 'M87', 'name': 'Виртуальные машины: артефакты VMware/VBox/Hyper-V/WSL/Docker',
     'level': 2, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': vmhosts.scan_vm_artifacts, 'clean': vmhosts.clean_vm_artifacts},
    {'id': 'M88', 'key': 'M88', 'name': 'Монитор: csrss/критичные процессы, винлокеры, hosts, службы',
     'level': 1, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': monitor.scan_monitor, 'clean': monitor.clean_monitor},
    {'id': 'M89', 'key': 'M89',
     'name': 'Умный аудит приложений: скрытность/привилегии/подделки/сеть (вердикт)',
     'level': 2, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': appaudit.scan_appaudit, 'clean': None},
    {'id': 'M90', 'key': 'M90',
     'name': 'Сигнатуры угроз: RAT/стилеры/лоадеры/вымогатели/клипперы',
     'level': 2, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': threatsig.scan_threat_signatures, 'clean': None},
    {'id': 'M91', 'key': 'M91',
     'name': 'Обход защит: AMSI/ETW, BYOVD, LOLBins, ClickFix, C2',
     'level': 2, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': evasion.scan_evasion, 'clean': None},
    {'id': 'M92', 'key': 'M92',
     'name': 'Буткиты/руткиты: Secure Boot, BCD, EFI, fileless, службы',
     'level': 3, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': bootshield.scan_boot_shield, 'clean': None},
    {'id': 'M93', 'key': 'M93',
     'name': 'Кросс-ОС остатки: WSL/Linux/macOS/VM-образы/чужие тома',
     'level': 2, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': crossos.scan_cross_os, 'clean': None},
    {'id': 'M94', 'key': 'M94',
     'name': 'Асинхронный пробив: MalwareBazaar/ThreatFox (файлы+связи)',
     'level': 2, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': asyncprobe.scan_async_probe, 'clean': None},
    {'id': 'M95', 'key': 'M95',
     'name': 'Сверка всего диска: снимок + новые/изменённые/пропавшие (уровни L1+)',
     'level': 1, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': diskverify.scan_disk_verify, 'clean': None},
    {'id': 'M96', 'key': 'M96',
     'name': 'Всеохватный сканер: каждый файл, каждый формат, дубликаты',
     'level': 2, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': omniscan.scan_omni, 'clean': None},
    {'id': 'M97', 'key': 'M97',
     'name': 'Универсальный поиск: имя/содержимое/внутри архивов',
     'level': 2, 'admin': False, 'risk': 'low', 'opt_in': False,
     'scan': univsearch.scan_univsearch, 'clean': None},
    {'id': 'M98', 'key': 'M98',
     'name': 'Скрытые угрозы и уязвимости: маскировки/сидлоады/службы',
     'level': 3, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': threatscope.scan_threatscope, 'clean': None},
    {'id': 'M99', 'key': 'M99',
     'name': 'Крупные папки проектов: кэши/артефакты безопасно, git не трогаем',
     'level': 3, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': bigfolders.scan_bigfolders, 'clean': None},
    {'id': 'M100', 'key': 'M100',
     'name': 'Выгрузка следов ПО: каталоги/записи после деинсталляции',
     'level': 3, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': appunload.scan_appunload, 'clean': None},
]

REGISTRY = {m['key']: m for m in MODULES}


def all_modules():
    """Вернуть копию полного реестра модулей.

    Копия списка защищает глобальный реестр от случайных мутаций
    вызывающим кодом; порядок модулей соответствует их ID (M01-M92).
    """
    return list(MODULES)


def get_mod(key):
    """Получить модуль по ключу (например 'M01') или None.

    Точечный доступ используется точечным запуском --modules и
    автопилотом; ключ регистронезависим неявно — ждём канонический вид.
    """
    return REGISTRY.get(key)


def by_level(level, allow_highrisk=False):
    """Отобрать модули уровня: level и ниже, opt-in — только по явному флагу.

    Это основа планирования автопилота: L1 — быстрый безопасный набор,
    L2 добавляет журналы/телеметрию/анализ, L3 — максимум. Opt-in модули
    (теневые копии, Store) не попадают в набор без --allow-highrisk.
    """
    out = []
    for m in MODULES:
        if m['level'] > level:
            continue
        if m['opt_in'] and not allow_highrisk:
            continue
        out.append(m)
    return out


def by_keys(keys):
    """Отобрать модули по списку ключей; неизвестные молча пропускаются.

    Используется --modules; вызывающий код сам сообщает пользователю
    о ключах, которые не нашлись в реестре.
    """
    return [REGISTRY[k] for k in keys if k in REGISTRY]


def admin_available(app):
    """Проверить, есть ли у приложения права администратора.

    Хелпер для модулей, которым нужно тихо понять, доступен ли
    админ-контур (без повторного вызова elevate.is_admin).
    """
    return app.admin
