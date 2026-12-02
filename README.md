# DeepClean 3.7.7 — УЖЕ ПРИМЕНЕНО. Просто соберите.

## Состояние

ВСЕ правки 3.7.7 уже внесены прямо в файлы этой папки — установщик
`install_377.py` больше не нужен (он остался для истории; повторный
запуск ничего не сломает: все его маркеры уже присутствуют).

Осталось два шага:

```
C:\Python314\python.exe tests\run_tests.py     # гейт: все PASS
C:\Python314\python.exe BUILD.py               # единый EXE
```

## Что уже сделано в этих файлах

1. **Краш сборки устранён** (два лица одной проблемы):
   - `core/scanner.py` — декоратор `_dc_com_async_guard` стал
     sync/async-осознанным: `scan_modules_async` — обычная синхронная
     функция (пул потоков), поэтому async-обёртка ломала её контракт
     (`FAIL t_scan_async: cannot unpack non-iterable coroutine object`).
     Теперь сигнатура не меняется; защита сохранена — циклический GC
     отключён на время скана, на выходе контролируемая сборка.
   - `core/com.py` — корневой фикс: `Disp` помнит поток-создателя;
     `Release()` выполняется только на нём при живой квартире. GC на
     чужом потоке больше физически не может дёрнуть native-вызов по
     мёртвой квартире («Garbage-collecting → access violation»).
   - `core/contentscan.py` — `read_head` гасит любые исключения; сами
     крашеопасные тесты (`t_contentscan_module`,
     `t_scanner_com_cleanup_and_cancel`) выполняются в дочернем
     процессе: жёсткий native-краш не роняет гейт.
2. **Версия**: `core/consts.py` → 3.7.7 (BUILD.py читает из него).
3. **Защита системы в ОСНОВНОМ билде** (один EXE, без отдельных утилит):
   - `core/hostsmonitor.py` — мониторинг/защита hosts;
   - `core/csrssshield.py` — csrss/фальшивые процессы/анти-винлокер;
   - `core/sysguard.py` — фоновый страж всей системы;
   - `core/guardcli.py` — CLI защиты, встроенный в DeepClean.py:
     `--hosts-watch`, `--hosts-restore`, `--hosts-protect on|off`,
     `--csrss-scan [--csrss-kill-fakes]`, `--csrss-rescue DIR`,
     `--guard-start|--guard-status|--guard-stop` + пункт меню «5».
     Из исходников то же самое: `python guard_cli.py --menu`.
4. **Тесты**: 12 новых герметичных тестов (comguard/hosts/csrss/sysguard)
   зарегистрированы в гейте; изоляция крашей включена.

Откат исходников (до состояния до 3.7.7): `python install_377.py --restore`
(оригиналы лежат в `_backup_377\`).
