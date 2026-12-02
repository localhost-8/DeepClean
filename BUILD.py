"""BUILD.py — единый конвейер сборки DeepClean из главной папки проекта.

Запускается из корня (рядом с DeepClean.py) и делает ВСЁ одним вызовом:
проверяет окружение, гоняет тесты, компилирует проект в машинный код,
шифрует файлы данных, ВЕРИФИЦИРУЕТ сборку, упаковывает продукт в ZIP и
подчищает за собой все временные следы (в т.ч. в %TEMP%).

  ЭТАП 0  ПРЕДПРОВЕРКА   Windows, Python 3.10+, авто-установка
                          Nuitka/Cython/zstandard/ordered-set; MSVC не
                          обязателен (MinGW64 качается сам, весь код
                          компилируется в машинный код в любом случае).
  ЭТАП 0a САМОЛЕЧЕНИЕ    идемпотентные точечные патчи известных краш-багов
                          прошлых версий (RmStartSession 33 wchar в
                          locks.py; отложенные Release в com.py; обратный
                          слэш в f-string appaudit.py; арность прототипа
                          GetNamedSecurityInfoW в acl.py — 3.8.3) — до
                          тестов. Фиксы сети/подписей 3.8.3 лечатся
                          только ПОЛНОЙ копией дерева (см. ЭТАП 0b).
  ЭТАП 0a+ НОВЫЕ ФАЙЛЫ  v3.8.8: встроенные модули рантайма (hwbind,
                          antitamper, crossos M93, asyncprobe M94) пишутся
                          идемпотентно + патчи рантайма 3.8.8 (пауза,
                          guards, dont_write_bytecode, return 3) + блок
                          тестов 3.8.8 дописывается в run_tests.py.
                          v3.8.9: antitamper/hwbind ЗАМЕНЯЮТСЯ на v2
                          (ложный отказ первого запуска устранён),
                          пишутся firstrun (привязка первого запуска
                          «внутри себя») и selfdeploy (само-установщик
                          --install-usb/--install-to/--selfcheck) + блок
                          тестов 3.8.9.
                          v3.8.10: antitamper-3 (нормализация bad-корней —
                          ложное ОТРИЦАНИЕ на Windows устранено: 2 теста
                          анти-тампера больше не падают) и НОВЫЙ M95
                          diskverify — сверка всего диска (зашифрованный
                          снимок AES-256-GCM + отчёт изменений) и полный
                          снимок данных машины (--sysdata, локально) +
                          блок тестов 3.8.10 (итого 260).
                          v3.8.11: fullcheck — ПОЛНАЯ ПРОВЕРКА
                          ВСЕГО при отказе UAC (права/привязка к
                          устройству/целостность/среда/диски/
                          модули — вместо «ограниченного набора
                          модулей»; --full-check — вручную, отчёт
                          зашифрованный), пункт меню 5 убран
                          (защита встроена в уровни L1/L2/L3 —
                          protection_brief), M95/M52/M58 — уровень 1
                          (сверка всего диска и защита на ВСЕХ
                          уровнях; L3 — глубокий хэш), расширенные
                          зависимости L1 (+M67/M83) + блок тестов
                          3.8.11 (итого 270).
                          v3.8.12: ГЕРМЕТИЧНОСТЬ ДЕТЕКТОРА ВМ —
                          selfguard.detect_vm получает подменяемые
                          key_exists/file_probe (ключ Hyper-V,
                          службы vmic*, драйверы, пути ПО
                          виртуализации): тест t_selfguard_vm_extended
                          не зависит от машины прогона (провал
                          «чистая машина» на Hyper-V-госте устранён).
                          v3.8.13: ТИХИЙ ЗАПУСК + УМНЫЕ ДУБЛИКАТЫ —
                          весь апгрейд 3.8.13 перенесён ИЗ отдельного
                          установщика СЮДА: один BUILD.py, без лишних
                          файлов. selflog — скрытый лог самосборки
                          (стартовая зона молчит, лог ВСЕГДА стирается);
                          pathindex — умные адреса/индексы/классы корней;
                          diskan — умные дубликаты (одноимённые папки в
                          разных корнях Windows — НЕ дубликат) + краткие
                          тексты без скобок; меню/LEVELS — кратко без
                          скобок, пункт 1 объявляет ПОЛНЫЙ ОХВАТ и сверку
                          M95; fullcheck — стартовая проверка обёрнута в
                          скрытый лог (якорь on_elevation_refused — фикс
                          3.8.13-r2) + блок из 19 тестов (итого 289).
                          v3.8.16: УМНЫЙ ВЫБОР (мультивыбор «4,5»/
                          «4-8»/«x 4,5-7»/«все» и приближённый ввод —
                          опечатки, русская/латинская раскладка, слова;
                          точные «==» заменены «in» с допуском), УМНЫЙ
                          БРАУЗЕР вместо dir (категории, подсветка,
                          автопилот-решение), пакетное удаление, ПОЛНЫЙ
                          GUI (пять вкладок) + блок тестов 3.8.16;
                          v3.8.15: ВСЕОХВАТНЫЙ КОНТУР (сканер каждого
                          файла и формата, универсальный поиск, скрытые
                          угрозы, крупные папки, выгрузка ПО) + доктор
                          продукта + tk-inter в GUI-сборке;
                          v3.8.14: GUI + МАНИФЕСТ В ПАМЯТИ + САМОВОССТАНОВЛЕНИЕ
                          — модули core/gui.py (tkinter — окно: уровни,
                          модули, журнал, фоновый поток движка),
                          core/manifest_memory.py (подписанный трейлер
                          HMAC-SHA256 в хвосте exe: хэши всех файлов
                          дистрибутива + «чистое» тело exe; подменённый
                          дисковый SHA256SUMS.json восстанавливается из
                          памяти; нарушение — код 89), core/selfheal.py
                          (шифрованные копии exe В РАЗНЫХ МЕСТАХ профиля,
                          ключ — отпечаток машины; самовосстановление
                          exe; --remove-self), core/parallel.py (пул
                          воркеров: параллельная сверка хэшей, фоновые
                          прогоны GUI) + блок тестов 3.8.14.
  ЭТАП 0a+ СИНТАКСИС     весь проект обязан компилироваться ТЕКУЩИМ
                          интерпретатором (на Windows это Python 3.10):
                          синтаксис 3.11+/3.12+ (PEP 701) ловится с честным
                          «файл:строка» ДО тестов, а не «сбой без сводки».
  ЭТАП 0b ТЕСТЫ          338 логических тестов (tests/run_tests.py; 3.8.8-r2
                          +тест dist-аудита рантайм-.pyd), БЕЗ пропусков —
                          герметичный гейт: сканы идут по
                          подменённой системе, битая логика не пакуется.
  ЭТАП 1  ОЧИСТКА        прежние артефакты: build_stage/, build_nuitka/,
                          dist_protected/, __pycache__, .c/.pyd-остатки,
                          следы Nuitka в %TEMP% (onefile_*, nuitka_*).
  ЭТАП 2  СТАЙДИНГ       копия рантайма (DeepClean.py + core/ + modules/)
                          в build_stage — tools/, tests/, native/, BUILD.py
                          в защищённый exe НЕ входят.
  ЭТАП 3  CYTHON         v3.8.8: по умолчанию ВЫКЛЮЧЕН — отдельные .pyd
                          в дистрибутиве были «легко достающимися файлами»;
                          теперь ВЕСЬ код компилируется Nuitka ВНУТРЬ exe
                          (ни .py, ни .pyc, ни .pyd — проверяет dist-аудит
                          ЭТАПА 8); --with-cython — старая схема (opt-in).
  ЭТАП 3a DEFENDER-ЩИТ   свежий exe — «клинер Windows» (правит ACL,
                          службы, файрвол, hosts) — Defender эвристически
                          признаёт его PUP и съедает _nuitka_temp.exe
                          прямо при линковке (WinError 225 → Errno 22,
                          Nuitka падает, сборка бракуется). ДО Nuitka в
                          Defender добавляются исключения для папок
                          сборки (Add-MpPreference; без прав администратора —
                          одно окно UAC, успех подтверждается маркером от
                          elevated-процесса).
  ЭТАП 4  NUITKA         вход DeepClean.py → C → DeepClean.exe
                          (--standalone, --msvc=latest, --lto=yes;
                          БЕЗ распаковки в %TEMP% при запуске);
                          СКРЫТНОСТЬ (v3.8.8): метаданные exe НЕ
                          разглашают компанию/продукт (--no-stealth —
                          вернуть полные); 32-битные сборки — только с
                          --allow-32bit (по умолчанию продукт 64-бит);
                          favicon.ico вшивается в exe как его иконка
                          (--windows-icon-from-ico) и едет в дистрибутив;
                          до 2 попыток: если антивирус всё же съел
                          промежуточный exe — щит переустанавливается и
                          компиляция повторяется с чистого листа.
  ЭТАП 5  ШИФРОВАНИЕ     секрет контейнера (--payload-secret random или
                          значение) вшивается в стайдинг ДО компиляции — и
                          ТОЛЬКО ЗАШИФРОВАННОЙ обёрткой (случайная соль +
                          маска XOR-PBKDF2): открытого текста ключа в exe
                          нет; затем deepclean_data.dat — контейнер данных
                          продукта (AES-256-GCM/PBKDF2, core/crypter.py):
                          v3.8.14 — КОНТЕЙНЕР В КОНТЕЙНЕРЕ (два независимых
                          слоя AES-256-GCM: внешний шифрует внутренний;
                          --flat-container — прежняя однослойная схема);
                          README и иконка продукта шифруются В КОНТЕЙНЕР —
                          открытых файлов данных в дистрибутиве нет;
                          exe читает всё только в RAM (zero-trace).
  ЭТАП 5b HWBIND         v3.8.9 — ТРИ РЕЖИМА: adaptive (по умолчанию) —
                          exe НЕ привязан к машине сборки: ПЕРВЫЙ настоящий
                          запуск закрепляет машину клиента ВНУТРИ самого
                          DeepClean.exe (firstrun, отдельного файла нет);
                          build (--hwbind-build) — прежнее поведение 3.8.8
                          (отпечаток машины сборки обёрткой соль+маска);
                          off (--no-hwbind). Флешка: --install-usb вшивает
                          привязку к ТОМУ флешки в установленную копию
                          (установщик едет внутри самого продукта).
  ЭТАП 6  VMPROTECT      опционально (--vmp): виртуализация/анти-отладка.
  ЭТАП 7  ПОДПИСЬ        опционально (--sign): signtool SHA-256+timestamp.
  ЭТАП 8  ВЕРИФИКАЦИЯ    продукт проверяется целиком: exe на месте,
                          контейнер расшифровывается ТЕМ ЖЕ секретом, которым
                          зашифрован (в т.ч. случайным из --payload-secret
                          random — v3.8.4), манифест SHA-256 сверяется ПОЛНОСТЬЮ,
                          состав дистрибутива полный; ДИСТ-АУДИТ (v3.8.8): в
                          продукте нет .py/.pyc/__pycache__ и НАШИХ .pyd
                          (читаемого кода); рантайм-.pyd CPython/зависимостей
                          (_asyncio.pyd и т.п.) и python3xx.dll — НЕ наш код
                          (v3.8.8-r2: раньше аудит браковал на них сборку);
                          --smoke запускает `DeepClean.exe --version` и требует
                          код 0 (v3.8.9: --version — диагностический прогон,
                          привязку первого запуска НЕ «сжигает»).
  ЭТАП 9  ФИНАЛ          SHA256SUMS.json (манифест самопроверки exe) +
                          ZIP-пакет dist_protected/DeepClean_<ver>_protected.zip;
                          v3.8.14: ПЕРЕД манифестом/ZIP в хвост exe
                          вшивается ПОДПИСАННЫЙ трейлер манифеста в памяти
                          (HMAC-SHA256; хэши всех файлов дистрибутива +
                          «чистое» тело exe; повторная финализация
                          идемпотентна — старый трейлер вырезается);
                          README и иконка к этому моменту уже зашифрованы в
                          контейнер (открытых переносов из исходников нет);
                          плюс обновление манифеста ИСХОДНИКОВ в главной
                          папке (чтобы --verify-integrity не ложно срабатывал
                          после правок кода).
  ЭТАП 10 УБОРКА         build_stage/, build_nuitka/, следы в %TEMP%
                          (onefile_*/nuitka_*/deepclean*/dc_*/pip-* старше
                          2 часов — v3.8.8) — после сборки в системе не
                          остаётся рабочих артефактов (сборку можно
                          запускать много раз).

ЗАПУСК (в главной папке, где лежит DeepClean.py):
  python BUILD.py                 полный конвейер (все этапы)
  python BUILD.py --plan          проверка проекта БЕЗ сборки (работает
                                  на любой ОС — структура, импорты, тесты)
  python BUILD.py --smoke         + проверка готового exe запуском
  python BUILD.py --onefile       один exe-файл (распаковка в TEMP!)
  python BUILD.py --no-hwbind     сборка БЕЗ аппаратной привязки
  python BUILD.py --hwbind-build  привязка к МАШИНЕ СБОРКИ (как в 3.8.8;
                                  по умолчанию adaptive: первый запуск
                                  закрепляет машину клиента внутри exe)
  python BUILD.py --no-stealth    полные метаданные exe (компания/продукт)
  python BUILD.py --with-cython   старая схема .pyd (по умолчанию всё в exe)
  python BUILD.py --allow-32bit   разрешить 32-битный exe (по умолчанию нет)
  python BUILD.py --payload-secret random   уникальный секрет контейнера
  python BUILD.py --vmp <VMProtect_Con.exe> --sign <отпечаток>
  python BUILD.py --clean-only    только убрать артефакты сборки
  python BUILD.py --skip-tests / --keep-stage / --no-cython / --mingw
  python BUILD.py --flat-container   прежний ОДНОслойный контейнер (по
                                     умолчанию — контейнер в контейнере)
  python BUILD.py --no-build-bind    без привязки дерева сборки к машине
  python BUILD.py --rebind-build     закрепить это дерево за ЭТОЙ машиной
                                     (после переноса/замены железа)

Привязка дерева сборки (v3.8.14, по умолчанию ВКЛ): первый запуск BUILD.py
на машине закрепляет за ней ПРАВО собирать этот проект (локальный файл
build_machine.key, отпечаток hwbind + HMAC-жетон; в манифест исходников
и дистрибутив не входит). Перенос дерева на другую машину — честный отказ
до явного --rebind-build. Это защита от копирования проекта, а не от
злоумышленника с правами на файлы (он может удалить ключ — об этом
честно сказано). Продукт ПОСЛЕ сборки по-прежнему закрепляется сам
(hwbind adaptive: первый запуск на машине клиента).

Совместимость: tools/build_protected.py и .bat остались рабочими
обёртками — они просто вызывают этот конвейер (всё связанное со сборкой
перенесено в главную папку, как и просил пользователь).
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
import zlib

ROOT = os.path.dirname(os.path.abspath(__file__))
RUNTIME_DIRS = ('core', 'modules')
RUNTIME_FILES = ('DeepClean.py', 'requirements.txt', 'favicon.ico')
STAGE = os.path.join(ROOT, 'build_stage')
BUILD_DIR = os.path.join(ROOT, 'build_nuitka')
DIST = os.path.join(ROOT, 'dist_protected')
PAYLOAD_NAME = 'deepclean_data.dat'
ICON_NAME = 'favicon.ico'
LOG_PATH = os.path.join(ROOT, 'build_log.txt')

_LOG_FH = None
_PY_EXE = None
_PAUSED = [False]
# Эффективный секрет контейнера данных текущей сборки (v3.8.4): готовится
# prepare_secret() ДО компиляции (успевает вшиться в exe), используется
# build_payload() при шифровании и verify_product() при проверке — раньше
# верификация не знала случайный секрет и браковала собственную сборку.
_PAYLOAD_SECRET = {'value': ''}

try:
    sys.path.insert(0, ROOT)
    from core.consts import VERSION
except Exception:
    VERSION = '3.8.16'


def utf8_stdio():
    """Перевести stdout/stderr на UTF-8 (защита вывода через пайпы).

    На русской Windows при редиректе/захвате вывода поток кодируется в
    cp1251 — символы «═»/«→» из лога конвейера роняли скрипт с
    UnicodeEncodeError. UTF-8 + errors='replace' делают вывод
    детерминированным в консоли, в файле и в пайпе.
    """
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError, OSError):
            pass


def say(msg):
    """Напечатать строку этапа сборки с префиксом-меткой и записать в журнал.

    Единообразный вывод всех этапов — лог конвейера легко читается;
    flush=True не теряет строки при сбое посреди этапа. Всё печатается
    одновременно в консоль (или IDLE) и в build_log.txt — окно сборки
    больше ничего не «проглатывает» и не может исчезнуть бесследно.
    """
    line = f'[build] {msg}'
    print(line, flush=True)
    log_write(line)


def say_raw(msg):
    """Напечатать строку ВЫВОДА дочерней команды (без префикса) в лог/консоль."""
    if msg:
        print(msg, flush=True)
        log_write(msg)


def log_write(line):
    """Дописать строку в журнал build_log.txt (тихо при недоступности)."""
    if _LOG_FH is not None:
        try:
            _LOG_FH.write(line + '\n')
        except (OSError, ValueError):
            pass


def open_log():
    """Открыть журнал сборки build_log.txt (перезапись на каждый запуск)."""
    global _LOG_FH
    try:
        _LOG_FH = open(LOG_PATH, 'w', encoding='utf-8', buffering=1)
    except OSError:
        _LOG_FH = None


def close_log():
    """Закрыть журнал сборки (дозаписать всё на диск)."""
    global _LOG_FH
    if _LOG_FH is not None:
        try:
            _LOG_FH.close()
        except (OSError, ValueError):
            pass
        _LOG_FH = None


def child_python():
    """Вернуть python.exe для дочерних процессов (никогда pythonw без консоли).

    Если конвейер запущен через pythonw (двойной клик/IDLE), дочерним
    командам нужен полноценный python.exe — иначе их вывод теряется.
    Ищет python.exe рядом с интерпретатором, затем в PATH.
    """
    global _PY_EXE
    if _PY_EXE:
        return _PY_EXE
    exe = sys.executable
    if os.name == 'nt' and exe.lower().endswith('pythonw.exe'):
        cand = os.path.join(os.path.dirname(exe), 'python.exe')
        if os.path.isfile(cand):
            exe = cand
        else:
            exe = shutil.which('python') or shutil.which('py') or exe
    _PY_EXE = exe
    return exe


def relaunch_with_console():
    """Перезапустить себя в новой консоли, если стартовали через pythonw.

    Причина «сборщик закрывается и пропадает»: build.py ассоциирован с
    pythonw.exe — окно консоли не создаётся вообще, весь вывод уходит в
    никуда. Здесь процесс перезапускается через python.exe с флагом
    CREATE_NEW_CONSOLE и передаёт код завершения дальше. В IDLE
    перезапуск не нужен (вывод виден в самой оболочке).
    """
    if os.name != 'nt' or os.environ.get('DC_BUILD_CHILD') == '1':
        return
    if 'idlelib' in sys.modules:
        return
    if not sys.executable.lower().endswith('pythonw.exe'):
        return
    py = child_python()
    if not py or py.lower().endswith('pythonw.exe'):
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                0, 'Сборка DeepClean запущена без консоли (pythonw).\n'
                   'Полный журнал сборки: ' + LOG_PATH,
                'DeepClean — сборка', 0x40)
        except Exception:
            print('Запущено без консоли: журнал пишется в ' + LOG_PATH, flush=True)
        return
    env = dict(os.environ, DC_BUILD_CHILD='1')
    flags = getattr(subprocess, 'CREATE_NEW_CONSOLE', 0x00000010)
    code = subprocess.call([py, os.path.abspath(__file__)] + sys.argv[1:],
                           env=env, creationflags=flags)
    sys.exit(code)


def final_pause():
    """Пауза перед закрытием окна: сборщик больше не исчезает молча.

    Работает при двойном клике и из cmd/IDLE; в служебных запусках без
    интерактивного stdin (пайпы, планировщик, pythonw) тихо пропускается.
    """
    if _PAUSED[0] or os.name != 'nt':
        return
    _PAUSED[0] = True
    try:
        if sys.stdin is None:
            return
        if not sys.stdin.isatty() and 'idlelib' not in sys.modules:
            return
        input('\n[build] Нажмите Enter для выхода...')
    except (EOFError, RuntimeError, OSError):
        print(f'[build] Журнал сборки сохранён: {LOG_PATH}', flush=True)


def die(msg, code=1):
    """Завершить сборку с понятной ошибкой и подсказкой.

    Печатает причину в stderr и в журнал; окно не закрывается молча —
    паузу ставит обёртка main() в finally. Вызывается только при
    неисправимых проблемах окружения или верификации.
    """
    text = f'\n[ОШИБКА СБОРКИ] {msg}'
    print(text, file=sys.stderr, flush=True)
    log_write(text)
    sys.exit(code)


def run(cmd, cwd=None, check=True):
    """Выполнить внешнюю команду, показать её вывод ПОСТРОЧНО и вернуть (код, строки).

    Вывод дочернего процесса захватывается и тут же печатается: он виден
    в консоли, в IDLE и пишется в build_log.txt даже при запуске через
    pythonw (раньше вывод тестов/Nuitka терялся целиком). При check=True
    ненулевой код завершает сборку с хвостом последних строк.
    """
    printable = ' '.join(str(c) for c in cmd)
    say(f'$ {printable}' + (f'  (cwd={cwd})' if cwd else ''))
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding='utf-8', errors='replace', bufsize=1)
    except FileNotFoundError as e:
        die(f'не найден исполняемый файл: {e}')
    lines = []
    with proc:
        try:
            for raw in proc.stdout:
                line = raw.rstrip('\r\n')
                lines.append(line)
                say_raw(line)
        except OSError:
            pass
    code = proc.wait()
    if check and code != 0:
        tail = '\n'.join(lines[-12:])
        die(f'команда вернула код {code}: {printable}'
            + (f'\nПоследние строки вывода:\n{tail}' if tail else ''))
    return code, lines


# ─── ЭТАП 0: предпроверка окружения ────────────────────────────────────────

def have_msvc():
    """Проверить наличие MSVC (cl.exe в PATH или VC-инструменты через vswhere).

    Возвращает True, если компилятор доступен для Cython .pyd и
    Nuitka --msvc=latest; иначе конвейер предложит MinGW.
    """
    if shutil.which('cl'):
        return True
    vswhere = os.path.join(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'),
                           'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    if os.path.isfile(vswhere):
        try:
            p = subprocess.run([vswhere, '-latest', '-products', '*', '-requires',
                                'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
                                '-property', 'installationPath'], capture_output=True, text=True,
                               timeout=30)
            return bool((p.stdout or '').strip())
        except Exception:
            return False
    return False


def importlib_ok(mod):
    """Проверить наличие модуля без импорта (find_spec)."""
    try:
        import importlib.util
        return importlib.util.find_spec(mod) is not None
    except Exception:
        return False


def heal_sources():
    """Этап 0a: самолечение исходников — известные краш-баги прошлых версий.

    Идемпотентно (v3.8.1): на уже исправленных файлах констатирует
    «уже исправлено», на старых — применяет точечные текстовые патчи.
    Лечатся известные причины access violation / SyntaxError в гейте тестов:
      1. core/locks.py — буфер RmStartSession 33 wchar (CCH_RM_SESSION_KEY+1):
         буфер len(key)+2 переполнял кучу native-кода;
      2. core/com.py — механизм отложенных Release (Disp._owner + очередь
         владельца + drain в uninit_thread): Release из чужого потока
         больше не теряется и не зовётся в мёртвую квартиру.
      3. core/appaudit.py — обратный слэш внутри {...}-выражения f-string
         (v3.8.0/3.8.1): Python 3.12+ такое компилирует (PEP 701), а на
         Windows (Python 3.10) импорт падал SyntaxError ДО первого теста;
      4. modules/bootshield.py — verbatim-пути (префикс \\\\?\\) в
         os.path.relpath (3.8.7): walk идёт по long_path, старт — обычный
         путь; ntpath считает их разными монтированиями и падает
         ValueError прямо в t_bootshield_module на настоящей Windows.
    Если файл правлен вручную и патч не ложится — честное предупреждение
    (провал всё равно поймают тесты ЭТАПА 0b).
    """
    com_release_v381 = '''        if not getattr(self, 'ptr', 0):
            return
        cur = threading.get_ident()
        if cur == getattr(self, '_owner', None) and _com_alive():
            try:
                vt = ctypes.cast(self.ptr, _disp_vt)
                vt.contents.Release(self.ptr)
                global _RELEASED
                _RELEASED += 1
            except Exception:
                _note_leak()
            finally:
                self.ptr = 0
            _drain_deferred(cur)
            return
        _defer_release(getattr(self, '_owner', None), self.ptr)
        self.ptr = 0
'''
    com_tail_v381 = '''# --- DeepClean 3.8.1: диагностика и отложенные Release COM-слоя -------------

_RELEASED = 0
_LEAKED = 0
_DEFERRED = {}
_DEFERRED_LOCK = threading.Lock()


def _note_leak():
    """Зафиксировать осознанную утечку (Release не удалось выполнить)."""
    global _LEAKED
    _LEAKED += 1


def _defer_release(owner_tid, ptr):
    """Поставить Release указателя в очередь его потока-владельца (3.8.1)."""
    if not owner_tid or not ptr:
        return
    with _DEFERRED_LOCK:
        _DEFERRED.setdefault(owner_tid, []).append(int(ptr))


def _drain_deferred(tid):
    """Выполнить отложенные Release очереди потока tid (в живой квартире)."""
    with _DEFERRED_LOCK:
        queued = _DEFERRED.pop(tid, None) or []
    if not queued or not NT:
        return
    for ptr in queued:
        try:
            vt = ctypes.cast(ptr, _disp_vt)
            vt.contents.Release(ptr)
            global _RELEASED
            _RELEASED += 1
        except Exception:
            _note_leak()


def _deferred_pending():
    """Сколько Release ещё ждут свои потоки-владельцы (диагностика/тесты)."""
    with _DEFERRED_LOCK:
        return sum(len(v) for v in _DEFERRED.values())


def stats():
    """Диагностика COM-слоя: release/leak/отложенные (тесты 3.8.0+)."""
    return {'released': _RELEASED, 'leaked': _LEAKED, 'deferred_pending': _deferred_pending()}
'''
    # вариант 1 — com.py 3.8.0 (уже с gc/stats); вариант 2 — com.py 3.7.7/3.7.8
    com_variants = [
        [("    __slots__ = ('ptr', '_home')\n", "    __slots__ = ('ptr', '_owner')\n"),
         ('        self._home = threading.get_ident()\n', '        self._owner = threading.get_ident()\n'),
         ('''        if getattr(self, 'ptr', 0):
            if (getattr(self, '_home', None) != threading.get_ident()
                    or not _com_alive()):
                self.ptr = 0
                _note_leak()
                return
            try:
                vt = ctypes.cast(self.ptr, _disp_vt)
                vt.contents.Release(self.ptr)
                global _RELEASED
                _RELEASED += 1
            except Exception:
                pass
            self.ptr = 0
''', com_release_v381),
         ('''    if not NT or not getattr(_tls, 'inited', 0):
        return
    try:
        gc.collect()
    except Exception:
        pass
    _tls.inited = 0
''',
          '''    if not NT:
        _drain_deferred(threading.get_ident())
        return
    if not getattr(_tls, 'inited', 0):
        return
    try:
        gc.collect()
    except Exception:
        pass
    _drain_deferred(threading.get_ident())
    _tls.inited = 0
'''),
         ('''_RELEASED = 0
_LEAKED = 0
''',
          '''_RELEASED = 0
_LEAKED = 0
_DEFERRED = {}
_DEFERRED_LOCK = threading.Lock()
'''),
         ('''def stats():
    """Диагностика COM-слоя: счётчики release/leak (для тестов 3.8.0)."""
    return {'released': _RELEASED, 'leaked': _LEAKED, 'deferred_pending': 0}
''',
          '''def _defer_release(owner_tid, ptr):
    """Поставить Release указателя в очередь его потока-владельца (3.8.1)."""
    if not owner_tid or not ptr:
        return
    with _DEFERRED_LOCK:
        _DEFERRED.setdefault(owner_tid, []).append(int(ptr))


def _drain_deferred(tid):
    """Выполнить отложенные Release очереди потока tid (в живой квартире)."""
    with _DEFERRED_LOCK:
        queued = _DEFERRED.pop(tid, None) or []
    if not queued or not NT:
        return
    for ptr in queued:
        try:
            vt = ctypes.cast(ptr, _disp_vt)
            vt.contents.Release(ptr)
            global _RELEASED
            _RELEASED += 1
        except Exception:
            _note_leak()


def _deferred_pending():
    """Сколько Release ещё ждут свои потоки-владельцы (диагностика/тесты)."""
    with _DEFERRED_LOCK:
        return sum(len(v) for v in _DEFERRED.values())


def stats():
    """Диагностика COM-слоя: release/leak/отложенные (тесты 3.8.0+)."""
    return {'released': _RELEASED, 'leaked': _LEAKED, 'deferred_pending': _deferred_pending()}
''')],
        [("    __slots__ = ('ptr', '_home')\n", "    __slots__ = ('ptr', '_owner')\n"),
         ('        self._home = threading.get_ident()\n', '        self._owner = threading.get_ident()\n'),
         ('import ctypes\nimport os\nimport threading\n',
          'import ctypes\nimport gc\nimport os\nimport threading\n'),
         ('''        if getattr(self, 'ptr', 0):
            if (getattr(self, '_home', None) != threading.get_ident()
                    or not _com_alive()):
                self.ptr = 0
                return
            try:
                vt = ctypes.cast(self.ptr, _disp_vt)
                vt.contents.Release(self.ptr)
            except Exception:
                pass
            self.ptr = 0
''', com_release_v381),
         ('''    if not NT or not getattr(_tls, 'inited', 0):
        return
    _tls.inited = 0
    try:
        _CoUninitialize()
    except Exception:
        pass
''',
          '''    if not NT:
        _drain_deferred(threading.get_ident())
        return
    if not getattr(_tls, 'inited', 0):
        return
    try:
        gc.collect()
    except Exception:
        pass
    _drain_deferred(threading.get_ident())
    _tls.inited = 0
    try:
        _CoUninitialize()
    except Exception:
        pass
''')],
    ]
    # v3.8.6: корневой фикс ABI vtable в core/com.py — указатель интерфейса
    # указывает на ОБЪЕКТ, а первый член объекта — указатель на vtable.
    # Старый код читал слоты прямо из тела объекта: на настоящих COM-объектах
    # (Task Scheduler) это дикие вызовы — «Windows fatal exception: access
    # violation» и вечный пустой результат аудита планировщика.
    com_vtbl_v386 = [[('''class ComError(Exception):
    """Исключение при сбоях COM-операций (Invoke, QI, создание объекта).

    Текст содержит имя операции и HRESULT в шестнадцатеричном виде.
    """
    pass
''', '''class ComError(Exception):
    """Исключение при сбоях COM-операций (Invoke, QI, создание объекта).

    Текст содержит имя операции и HRESULT в шестнадцатеричном виде.
    """
    pass


def _vtbl(ptr, vt_type=None):
    """Вернуть таблицу виртуальных функций COM-интерфейса (vtable) по ABI.

    КОРНЕВОЙ ФИКС ACCESS VIOLATION (v3.8.6): ABI COM двуслоен — указатель
    интерфейса указывает на объект, а ПЕРВЫЙ ЧЛЕН объекта — указатель на
    vtable. Раньше код трактовал сам указатель интерфейса как адрес
    vtable и читал слоты QueryInterface/AddRef/Release/GetIDsOfNames/
    Invoke прямо из тела объекта: для настоящих COM-объектов (Task
    Scheduler и любые прокси локальных серверов) это дикие вызовы чужой
    памяти — «Windows fatal exception: access violation» в логе тестов,
    а реальный аудит планировщика всегда заканчивался ComError и пустым
    результатом. Теперь: *ptr → vtable, из неё — слоты. Нулевые
    указатели дают ComError (вместо дикого вызова).
    """
    if not ptr:
        raise ComError('null interface pointer')
    vt_type = vt_type if vt_type is not None else _disp_vt
    vp = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
    if not vp:
        raise ComError('null vtable pointer')
    return ctypes.cast(vp, vt_type)
'''),
                      ('''        out = c_void_p()
        vt = ctypes.cast(p, _disp_vt)
        rc = vt.contents.QueryInterface(p, byref(iid), byref(out))
''', '''        out = c_void_p()
        vt = _vtbl(p)
        rc = vt.contents.QueryInterface(p, byref(iid), byref(out))
'''),
                      ('''        ep = out.value
        evt = ctypes.cast(ep, _enum_vt)
''', '''        ep = out.value
        evt = _vtbl(ep, _enum_vt)
'''),
                      ('''            try:
                vt = ctypes.cast(self.ptr, _disp_vt)
                vt.contents.Release(self.ptr)
''', '''            try:
                vt = _vtbl(self.ptr)
                vt.contents.Release(self.ptr)
'''),
                      ('''    for ptr in queued:
        try:
            vt = ctypes.cast(ptr, _disp_vt)
            vt.contents.Release(ptr)
''', '''    for ptr in queued:
        try:
            vt = _vtbl(ptr)
            vt.contents.Release(ptr)
'''),
                      ('''        v.v.pdispVal = val.ptr
        vt = ctypes.cast(val.ptr, _disp_vt)
''', '''        v.v.pdispVal = val.ptr
        vt = _vtbl(val.ptr)
'''),
                      ('''        if t == VT_DISPATCH:
            vt = ctypes.cast(p, _disp_vt)
            vt.contents.AddRef(p)
''', '''        if t == VT_DISPATCH:
            vt = _vtbl(p)
            vt.contents.AddRef(p)
'''),
                      ('''    vt = ctypes.cast(ptr, _disp_vt)
    names = (c_wchar_p * 1)(name)
''', '''    vt = _vtbl(ptr)
    names = (c_wchar_p * 1)(name)
'''),
                      ('''    vt = ctypes.cast(ptr, _disp_vt)
    did = dispid if dispid is not None else _get_ids(ptr, name)
''', '''    vt = _vtbl(ptr)
    did = dispid if dispid is not None else _get_ids(ptr, name)
'''),
                      ('''                    if arr[i].vt == VT_DISPATCH:
                        ctypes.cast(p, _disp_vt).contents.Release(p)
''', '''                    if arr[i].vt == VT_DISPATCH:
                        _vtbl(p).contents.Release(p)
''')]]
    heals = [
        ('core/locks.py', ['create_unicode_buffer(33)'],
         [[('    buf = ctypes.create_unicode_buffer(len(key) + 2)\n    buf.value = key\n',
            '    # v3.8.1: RmStartSession требует буфер CCH_RM_SESSION_KEY+1 = 33 wchar\n'
            '    # (возвращает в него ключ сессии GUID); len(key)+2 переполнял кучу.\n'
            '    buf = ctypes.create_unicode_buffer(33)\n    buf.value = key\n')]]),
        ('core/com.py', ['_defer_release', '_DEFERRED'], com_variants),
        ('core/com.py', ['_vtbl('], com_vtbl_v386),
        ('core/appaudit.py', ['hay = f"{reports_name} {tail} {root}".lower()'],
         [[(r'''    hay = f"{reports_name} {os.path.basename(str(root).rstrip('\\\\/'))} {root}".lower()
''',
            r'''    # v3.8.2: подстрока для basename вынесена из f-string: обратный слэш
    # внутри {...}-выражения f-string нелегален в Python 3.10 (PEP 701 —
    # только с 3.12), импорт падал SyntaxError ещё до запуска тестов.
    tail = os.path.basename(str(root).rstrip('\\/'))
    hay = f"{reports_name} {tail} {root}".lower()
''')]]),
        ('core/acl.py', ['GetNamedSecurityInfoW имеет РОВНО 8 параметров'],
         [[('''        _adv.GetNamedSecurityInfoW.restype = c_ulong
        _adv.GetNamedSecurityInfoW.argtypes = [c_wchar_p, c_int, c_int, POINTER(c_void_p),
                                                POINTER(c_void_p), POINTER(c_void_p),
                                                POINTER(c_void_p), POINTER(c_void_p),
                                                POINTER(c_void_p)]
''', '''        # v3.8.3: GetNamedSecurityInfoW имеет РОВНО 8 параметров (объект, тип,
        # инфо, владелец*, группа*, DACL*, SACL*, дескриптор*) — раньше
        # прототип описывал девятый указатель, и на настоящей Windows вызов с
        # честными 8 аргументами падал TypeError «takes 9 arguments (8 given)».
        _adv.GetNamedSecurityInfoW.restype = c_ulong
        _adv.GetNamedSecurityInfoW.argtypes = [c_wchar_p, c_int, c_int, POINTER(c_void_p),
                                                POINTER(c_void_p), POINTER(c_void_p),
                                                POINTER(c_void_p), POINTER(c_void_p)]
''')]]),
        ('core/acl.py', ['_adv.ConvertStringSidToSidW'],
         [[('''        _krn.ConvertStringSidToSidW.restype = ctypes.c_int
        _krn.ConvertStringSidToSidW.argtypes = [c_wchar_p, POINTER(c_void_p)]
''', '''        # v3.8.4: ConvertStringSidToSidW экспортируется advapi32.dll, а НЕ
        # kernel32 — вызов через kernel32 бросал AttributeError «function not
        # found», и deny_execute падал вместо честного отказа (None).
        _adv.ConvertStringSidToSidW.restype = ctypes.c_int
        _adv.ConvertStringSidToSidW.argtypes = [c_wchar_p, POINTER(c_void_p)]
'''),
           ('''    if not _krn.ConvertStringSidToSidW('S-1-1-0', ctypes.byref(p_sid)) or not p_sid.value:
        return None
''', '''    if not _adv.ConvertStringSidToSidW('S-1-1-0', ctypes.byref(p_sid)) or not p_sid.value:
        return None
''')]]),
        ('modules/adsscan.py', ['FindFirstStreamW.argtypes'],
         [[('''NT = winapi.NT


class FIND_STREAM_DATA(ctypes.Structure):
''', '''NT = winapi.NT

if NT:
    # v3.8.4: явные прототипы FindFirstStreamW/FindNextStreamW — без них
    # ctypes передавал HANDLE как 32-битный int, на x64 старшие биты
    # аргумента были мусором, и FindNextStreamW из рабочих потоков ронял
    # процесс access violation («Windows fatal exception» в логе тестов).
    _k = winapi.kernel32
    _k.FindFirstStreamW.restype = ctypes.c_void_p
    _k.FindFirstStreamW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint,
                                    ctypes.c_void_p, ctypes.c_uint]
    _k.FindNextStreamW.restype = ctypes.c_int
    _k.FindNextStreamW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]


class FIND_STREAM_DATA(ctypes.Structure):
'''),
           ('''        h = k.FindFirstStreamW(fs.long_path(path), 0, ctypes.byref(data), 0)
        if h == -1 or h == 0xFFFFFFFFFFFFFFFF:
            return out
''', '''        h = k.FindFirstStreamW(fs.long_path(path), 0, ctypes.byref(data), 0)
        if not h or h == 0xFFFFFFFFFFFFFFFF:
            return out
''')]]),
        ('core/tasksched.py', ["visible.add(t.get('Path'))"],
         [[('''        try:
            visible = {id(t) for t in folder.call('GetTasks', 0).iter()}
        except com.ComError:
            visible = set()
''', '''        # v3.8.6: скрытость определяется по ПУТИ задачи (Path — уникальный
        # ключ). Раньше сравнивали id(t) обёрток из двух РАЗНЫХ переборов
        # GetTasks(0)/GetTasks(1) — это всегда разные объекты, и с починенным
        # COM-слоем (vtable ABI) ВСЕ задачи попали бы в «скрытые».
        try:
            visible = set()
            for t in folder.call('GetTasks', 0).iter():
                try:
                    visible.add(t.get('Path'))
                except com.ComError:
                    pass
        except com.ComError:
            visible = set()
'''),
           ('''            if id(t) not in visible:
''', '''            if rec['path'] != '?' and rec['path'] not in visible:
''')]]),
        ('modules/vmhosts.py', ["errors='replace'"],
         [[('''        p = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'], capture_output=True,
                           text=True, timeout=timeout)
        low = (p.stdout or '').lower()
        return any(name in low for name in VM_HOST_PROCESSES)
''', '''        # v3.8.6: ТОЧНОЕ совпадение имени образа (первое поле CSV tasklist),
        # а не подстрока во всём выводе; errors='replace' — не-ASCII имена
        # процессов не роняют скан UnicodeDecodeError.
        p = subprocess.run(['tasklist', '/FO', 'CSV', '/NH'], capture_output=True,
                           text=True, errors='replace', timeout=timeout)
        names = set()
        for line in (p.stdout or '').splitlines():
            line = line.strip()
            if not line.startswith('"'):
                continue
            names.add(line.split('","', 1)[0].strip('"').lower())
        return any(name in names for name in VM_HOST_PROCESSES)
''')]]),
        # 3.8.7: t_bootshield_module падал ТОЛЬКО на настоящей Windows —
        # os.walk идёт по verbatim-путям fs.long_path («\\\\?\\C:\\...»), а
        # старт efi — обычный путь: ntpath.relpath трактует это как РАЗНЫЕ
        # монтирования → ValueError «path is on mount '\\\\?\\C:', start on
        # mount 'C:'». Обе стороны приводятся к одной (обычной) форме.
        ('modules/bootshield.py', ['_plain_path('],
         [[(r'''def _check_efi(out, app, m):
    """Домен 5: нестандартные загрузочные .efi в EFI-разделе."""
    env = app.expander.build()['env']
    drive = (env.get('SYSTEMDRIVE') or 'C:').rstrip('\\') or 'C:'
    efi = os.path.join(drive + os.sep, 'EFI')
    if not os.path.isdir(fs.long_path(efi)):
        return
    found = 0
    try:
        for dirpath, dirs, files in os.walk(fs.long_path(efi)):
            dirs[:] = dirs[:64]
            depth = os.path.relpath(dirpath, efi).count(os.sep)
''', r'''def _plain_path(p):
    """Убрать verbatim-префикс пути: обе стороны relpath — в одной форме.

    Фикс 3.8.7 (t_bootshield_module): os.walk идёт по fs.long_path (пути
    вида «\\\\?\\C:\\...»), а старт efi — обычный «C:\\...»: ntpath.relpath
    считает их РАЗНЫМИ монтированиями и на настоящей Windows падает
    ValueError «path is on mount '\\\\?\\C:', start on mount 'C:'».
    UNC-форма «\\\\?\\UNC\\server» приводится к «\\\\server». На
    не-Windows префиксов нет — путь возвращается как есть.
    """
    s = str(p)
    if s.startswith('\\\\?\\UNC\\'):
        return '\\\\' + s[8:]
    if s.startswith('\\\\?\\'):
        return s[4:]
    return s


def _check_efi(out, app, m):
    """Домен 5: нестандартные загрузочные .efi в EFI-разделе."""
    env = app.expander.build()['env']
    drive = (env.get('SYSTEMDRIVE') or 'C:').rstrip('\\') or 'C:'
    efi = os.path.join(drive + os.sep, 'EFI')
    efi_long = fs.long_path(efi)
    if not os.path.isdir(efi_long):
        return
    found = 0
    try:
        for dirpath, dirs, files in os.walk(efi_long):
            dirs[:] = dirs[:64]
            depth = os.path.relpath(_plain_path(dirpath), _plain_path(efi)).count(os.sep)
''')]]),
        # v3.8.8 (M26: свои __pycache__ исключаются на скане)
        ('modules/caches.py', ['v3.8.8: собственные __pycache__'],
         [[(r'''            from core.consts import PYCACHE_NAMES
            if name not in PYCACHE_NAMES:
                continue
''', r'''            from core.consts import PYCACHE_NAMES
            if name not in PYCACHE_NAMES:
                continue
            # v3.8.8: собственные __pycache__ проекта не предлагаются к
            # удалению — раньше движок отклонял их как self-protected, и в
            # сводке оставалась «ошибок: 1»; теперь на этапе скана они
            # исключаются (и не создаются вовсе: sys.dont_write_bytecode).
            from core import selfguard
            if selfguard.is_self_path(p):
                continue
''')]]),
        # v3.8.8 (реестр: докстринг 92→94)
        ('modules/__init__.py', ['94 сканера/очистителя', '95 сканеров/очистителей'],
         [[(r'''Реестр модулей DeepClean: 92 сканера/очистителя L1-L3.''', r'''Реестр модулей DeepClean: 94 сканера/очистителя L1-L3.'''),
(r'''Каждый модуль — словарь с полями: id (M01-M92), key, name, уровень 1-3,''', r'''Каждый модуль — словарь с полями: id (M01-M94), key, name, уровень 1-3,''')]]),
        # v3.8.8 (реестр: +M93 crossos, +M94 asyncprobe)
        ('modules/__init__.py', ['crossos.scan_cross_os'],
         [[(r'''from modules import (adsscan, appanalysis, appaudit, apps, archscan, bgmodes, bhijack, bootshield, browsers, caches,
                     contentscan, cveaudit, deepjunk, diskmod, droppers, dropzones, envcheck, errlogs,
                     evasion, forensics, ghosts, guard, guests, hibernate, hiddenjunk, junk_files, legacy,
                     monitor, netanalysis, netports, netrepair, oem, onlinethreat, orphans, persist,
                     procctl, protect, rootind, securfix, security, selfhosts, selftrace, stealers,
                     storage, sysinventory, sysload, system, techjunk, threatsig, timebombs, traces, vmhosts,
                     webtools)''', r'''from modules import (adsscan, appanalysis, appaudit, apps, archscan, asyncprobe, bgmodes, bhijack, bootshield,
                     browsers, caches, contentscan, crossos, cveaudit, deepjunk, diskmod, droppers, dropzones,
                     envcheck, errlogs, evasion, forensics, ghosts, guard, guests, hibernate, hiddenjunk,
                     junk_files, legacy, monitor, netanalysis, netports, netrepair, oem, onlinethreat, orphans,
                     persist, procctl, protect, rootind, securfix, security, selfhosts, selftrace, stealers,
                     storage, sysinventory, sysload, system, techjunk, threatsig, timebombs, traces, vmhosts,
                     webtools)'''),
(r'''    {'id': 'M92', 'key': 'M92',
     'name': 'Буткиты/руткиты: Secure Boot, BCD, EFI, fileless, службы',
     'level': 3, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': bootshield.scan_boot_shield, 'clean': None},
]''', r'''    {'id': 'M92', 'key': 'M92',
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
]''')]]),
        # v3.8.8 (секции полного скана: +M93 мусор, +M94 безопасность)
        ('core/fullscan.py', ["'M82', 'M93'))"],
         [[(r'''Запускает модули M01-M87 и M90-M92 (монитор M88 и аудит приложений M89 —''', r'''Запускает модули M01-M87 и M90-M94 (монитор M88 и аудит приложений M89 —'''),
(r'''    ('Безопасность и угрозы', ('M28', 'M29', 'M30', 'M32', 'M52', 'M56', 'M61', 'M62', 'M63',
                               'M64', 'M65', 'M66', 'M67', 'M69', 'M73', 'M76', 'M86',
                               'M90', 'M91', 'M92')),''', r'''    ('Безопасность и угрозы', ('M28', 'M29', 'M30', 'M32', 'M52', 'M56', 'M61', 'M62', 'M63',
                               'M64', 'M65', 'M66', 'M67', 'M69', 'M73', 'M76', 'M86',
                               'M90', 'M91', 'M92', 'M94')),'''),
(r'''                       'M19', 'M27', 'M53', 'M57', 'M70', 'M82')),''', r'''                       'M19', 'M27', 'M53', 'M57', 'M70', 'M82', 'M93')),''')]]),
        # v3.8.8 (версия проекта 3.8.8)
        ('core/consts.py', ["VERSION = '3.8.8'", "VERSION = '3.8.9'", "VERSION = '3.8.10'",
                 "VERSION = '3.8.11'", "VERSION = '3.8.12'"],
         [[(r"""VERSION = '3.8.7'""", r"""VERSION = '3.8.8'""")]]),
        # v3.8.8 (заголовок: сводка 3.8.8)
        ('DeepClean.py', ['(v3.8.8: аппаратная привязка сборки hwbind',
                  '; v3.8.8: аппаратная привязка сборки hwbind'],
         [[(r'''(v3.8.7: защитный комплекс ИБ — сигнатуры 120 семейств угроз (RAT/стилеры/лоадеры/вымогатели/клипперы/майнеры/руткиты/C2), обход защит (AMSI/ETW/BYOVD/LOLBins/ClickFix/C2), буткиты/руткиты (Secure Boot/BCD/EFI/fileless); v3.8.6:''', r'''(v3.8.8: аппаратная привязка сборки hwbind — защита от копирования и переноса, работает только на физическом носителе/машине сборки; анти-тампер antitamper — DLL-инъекции/отладчики/переписывание; M93 кросс-ОС остатки: WSL/Linux-native/чужие тома/VM-образы/macOS; M94 асинхронный сетевой пробив: MalwareBazaar+ThreatFox (файлы и связи, всё в RAM); пауза после работы; sys.dont_write_bytecode; v3.8.7: защитный комплекс ИБ — сигнатуры 120 семейств угроз (RAT/стилеры/лоадеры/вымогатели/клипперы/майнеры/руткиты/C2), обход защит (AMSI/ETW/BYOVD/LOLBins/ClickFix/C2), буткиты/руткиты (Secure Boot/BCD/EFI/fileless); v3.8.6:''')]]),
        # v3.8.8 (changelog 3.8.8)
        ('DeepClean.py', ['Что нового в v3.8.8 (защита сборки и кросс-платформенность)'],
         [[(r'''Что нового в v3.8.7 (защитный комплекс ИБ — детектирующие сканеры M90-M92):''', r'''Что нового в v3.8.8 (защита сборки и кросс-платформенность):
- HWBIND — АППАРАТНАЯ ПРИВИЗКА (core/hwbind.py): собранный exe работает
  ТОЛЬКО на машине/носителе, для которой собран (MachineGuid + серийный
  номер тома + CPU + MAC, обёртка XOR-PBKDF2 — открытого текста в exe
  нет); копия/перенос на другую машину → отказ (код 87), контейнер
  данных остаётся закрытым;
- АНТИ-ТАМПЕР (core/antitamper.py): DLL-инъекции из user-каталогов,
  отладчики и переписывание файлов продукта блокируют запуск (код 88;
  полная сила — в собранном exe);
- M93 КРОСС-ОС ОСТАТКИ: WSL (реестр Lxss, ext4.vhdx, кэши внутри
  дистрибутивов), Linux-native мусор при работе в Linux, чужие тома
  (ext4/btrfs/xfs/swap), VM-образы (.vmdk/.vhd/.vhdx/.vdi/.qcow2/.ova),
  мусор macOS (.DS_Store/AppleDouble) — умная чистка по типу остатка;
- M94 АСИНХРОННЫЙ ПРОБИВ (ThreadPoolExecutor, всё в RAM): исполняемые
  файлы точек запуска/TEMP/загрузок — MalwareBazaar; активные внешние
  соединения (netstat) — ThreatFox; без ключей и регистрации;
- ПАУЗА ПОСЛЕ РАБОТЫ: результат можно посмотреть до закрытия окна
  (--no-pause или DEEPCLEAN_NO_PAUSE — отключить);
- sys.dont_write_bytecode: собственные __pycache__ больше не создаются
  (в кэше не остаётся читаемого байткода версий старых интерпретаторов).

Что нового в v3.8.7 (защитный комплекс ИБ — детектирующие сканеры M90-M92):''')]]),
        # v3.8.8 (запрет записи собственного байткода)
        ('DeepClean.py', ['sys.dont_write_bytecode = True'],
         [[(r'''import argparse
import json
import os
import re
import sys
import time
''', r'''import argparse
import json
import os
import re
import sys
import time

# v3.8.8: НИКАКИХ __pycache__ — собственный байткод не пишется ни для
# какой версии интерпретатора (в кэше не остаётся читаемых .pyc, включая
# остатки от старых Python 3.10/3.12, которые раньше находил M26).
sys.dont_write_bytecode = True
''')]]),
        # v3.8.8 (CLI-флаг --no-pause)
        ('DeepClean.py', ["--no-pause', action='store_true',"],
         [[(r'''    p.add_argument('--silent', action='store_true', help='без интерактивных вопросов (для расписания)')
''', r'''    p.add_argument('--silent', action='store_true', help='без интерактивных вопросов (для расписания)')
    p.add_argument('--no-pause', action='store_true',
                   help='без паузы после завершения работы (окно закрывается сразу)')
''')]]),
        # v3.8.8 (стартовые щиты hwbind + antitamper)
        ('DeepClean.py', ['hwbind.guard()'],
         [[(r'''    try:
        from core import selfguard
        selfguard.guard_runtime()
    except SystemExit:
        raise
    except Exception:
        pass  # щит не должен мешать запуску (например, в стендовых окружениях)
''', r'''    try:
        from core import selfguard
        selfguard.guard_runtime()
    except SystemExit:
        raise
    except Exception:
        pass  # щит не должен мешать запуску (например, в стендовых окружениях)
    # v3.8.8: АППАРАТНАЯ ПРИВИЗКА (hwbind) — «только физический носитель»:
    # собранный exe отказывается работать на чужой машине (копия/перенос).
    # В исходниках привязки нет (HWBIND_* вшивает только BUILD.py в стайдинг).
    try:
        from core import hwbind
        hwbind.guard()
    except SystemExit:
        raise
    except Exception:
        pass  # привязка не должна мешать режиму разработки
    # v3.8.8: АНТИ-ТАМПЕР — DLL-инъекции из user-каталогов и отладчики
    # блокируют запуск собранного exe (код 88); в исходниках — молчит.
    try:
        from core import antitamper
        antitamper.guard()
    except SystemExit:
        raise
    except Exception:
        pass  # анти-тампер не должен мешать режиму разработки
''')]]),
        # v3.8.8 (нарушение целостности блокирует запуск)
        ('DeepClean.py', ['v3.8.8: переписанный код больше НЕ исполняется'],
         [[(r'''                for p in problems[:10]:
                    print('  · ' + p)
                #return 3
''', r'''                for p in problems[:10]:
                    print('  · ' + p)
                # v3.8.8: переписанный код больше НЕ исполняется — отказ
                # (код 3) до любых операций; --allow-modified — осознанный
                # обход на свой риск.
                return 3
''')]]),
        # v3.8.8 (пауза после работы + SystemExit-код)
        ('DeepClean.py', ['def _pause_after_work('],
         [[(r'''if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\nПрервано пользователем.')
        sys.exit(130)
    except Exception as e:
        # Последний рубеж (v3.5): вместо трейсбека и «вылета» — понятное
        # сообщение. Программа завершается аккуратно, RAM-состояние стирает
        # atexit-скраб (zero-trace).
        print(f'\nНепредвиденная ошибка (изолирована): {type(e).__name__}: {e}')
        print('Программа завершилась аккуратно; повторите запуск — данные на диске не пострадали.')
        sys.exit(1)
''', r'''def _pause_after_work():
    """Пауза после работы (v3.8.8): результат можно посмотреть до закрытия.

    Срабатывает ТОЛЬКО в интерактивной консоли (stdin — терминал): после
    завершения очистки/анализа окно не закрывается молча, сводка остаётся
    на экране, пока пользователь не нажмёт Enter. В расписаниях/пайпах
    (не-терминал) и при --no-pause / DEEPCLEAN_NO_PAUSE паузы нет —
    таймеры и автозапуски не зависают.
    """
    try:
        if os.environ.get('DEEPCLEAN_NO_PAUSE'):
            return
        if '--no-pause' in (sys.argv or []):
            return
        if sys.stdin and sys.stdin.isatty():
            input('\nПауза: нажмите Enter, чтобы закрыть окно... ')
    except Exception:
        pass  # пауза не должна ломать неинтерактивные режимы


if __name__ == '__main__':
    try:
        _code = main()
    except SystemExit as _e:
        _code = _e.code if isinstance(_e.code, int) else (0 if _e.code is None else 1)
        _pause_after_work()
        sys.exit(_code)
    except KeyboardInterrupt:
        print('\nПрервано пользователем.')
        _pause_after_work()
        sys.exit(130)
    except Exception as e:
        # Последний рубеж (v3.5): вместо трейсбека и «вылета» — понятное
        # сообщение. Программа завершается аккуратно, RAM-состояние стирает
        # atexit-скраб (zero-trace).
        print(f'\nНепредвиденная ошибка (изолирована): {type(e).__name__}: {e}')
        print('Программа завершилась аккуратно; повторите запуск — данные на диске не пострадали.')
        _pause_after_work()
        sys.exit(1)
    _pause_after_work()
    sys.exit(_code)
''')]]),
        # v3.8.8 (таблица арности: +анти-тампер прототипы)
        ('tests/run_tests.py', ["'Module32FirstW': 2"],
         [[(r'''        'CreateToolhelp32Snapshot': 2, 'Process32FirstW': 2, 'Process32NextW': 2,
''', r'''        'CreateToolhelp32Snapshot': 2, 'Process32FirstW': 2, 'Process32NextW': 2,
        # v3.8.8: анти-тампер — собственные модули процесса и отладчики
        'Module32FirstW': 2, 'Module32NextW': 2, 'CheckRemoteDebuggerPresent': 2,
''')]]),
        # v3.8.8 (тест версии 3.8.8)
        ('tests/run_tests.py', ['def t_version_388():', 'def t_version_389()',
                         'def t_version_3810():', 'def t_version_3811():',
                         'def t_version_3812():'],
         [[(r'''def t_version_387():''', r'''def t_version_388():'''),
(r'''    """Версия 3.8.7 в константе и заголовке программы."""''', r'''    """Версия 3.8.8 в константе и заголовке программы (v3.8.8)."""'''),
(r"""    assert VERSION == '3.8.7', VERSION
    import DeepClean as DC
    assert '3.8.7' in (DC.__doc__ or ''), 'в docstring DeepClean нет 3.8.7'""", r"""    assert VERSION == '3.8.8', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.8' in doc, 'в docstring DeepClean нет 3.8.8'
    assert 'hwbind' in doc and 'antitamper' in doc and 'M93' in doc and 'M94' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.8'""")]]),
        # v3.8.8 (гейт реестра: 92→94)
        ('tests/run_tests.py', ['Всего 94 модуля с уникальными id',
                         'Всего 95 модулей с уникальными id'],
         [[(r'''    Всего 92 модуля с уникальными id, у каждого callable-поле scan,''', r'''    Всего 94 модуля с уникальными id, у каждого callable-поле scan,'''),
(r'''    модули M71-M92 доступны через get_mod (3.8.7: +M90-M92 — сигнатуры
    угроз, обход защит, буткиты/руткиты).''', r'''    модули M71-M94 доступны через get_mod (3.8.8: +M93 кросс-ОС остатки,
    +M94 асинхронный пробив по открытым базам).'''),
(r'''    assert len(MODULES) == 92
    assert len({m['id'] for m in MODULES}) == 92''', r'''    assert len(MODULES) == 94
    assert len({m['id'] for m in MODULES}) == 94'''),
(r'''    for key in ('M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78', 'M79', 'M80', 'M81',
                'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92'):
        assert get_mod(key), key''', r'''    for key in ('M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78', 'M79', 'M80', 'M81',
                'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                'M93', 'M94'):
        assert get_mod(key), key''')]]),
        # v3.8.8 (нумерация модулей M01-M94)
        ('tests/run_tests.py', ['M01-M94 без пропусков', 'M01-M95 без пропусков'],
         [[(r'''    """Проверка непрерывной нумерации модулей: M01-M92.''', r'''    """Проверка непрерывной нумерации модулей: M01-M94.'''),
(r'''    callable; модули M79-M92 зарегистрированы (3.8.7: +M90-M92).''', r'''    callable; модули M79-M94 зарегистрированы (3.8.8: +M93/M94).'''),
(r"""    assert keys == ['M%02d' % i for i in range(1, 93)], 'нумерация модулей должна быть M01-M92 без пропусков'""", r"""    assert keys == ['M%02d' % i for i in range(1, 95)], 'нумерация модулей должна быть M01-M94 без пропусков'"""),
(r'''    for key in ('M79', 'M80', 'M81', 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88',
                'M89', 'M90', 'M91', 'M92'):
        assert key in {m['key'] for m in MODULES}''', r'''    for key in ('M79', 'M80', 'M81', 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88',
                'M89', 'M90', 'M91', 'M92', 'M93', 'M94'):
        assert key in {m['key'] for m in MODULES}''')]]),
        # v3.8.8 (состав smart-прогона 92/94)
        ('tests/run_tests.py', ['Из 94 модулей в smart входят 92',
                         'Из 95 модулей в smart входят 93'],
         [[(r'''    Из 92 модулей в smart входят 90: исключены opt-in M05 и M38, но
    включены M46-M92, включая анализаторы M51-M53, гибернацию M85,
    онлайн-базы угроз M86, виртуальные машины M87, аудит приложений M89
    и защитный комплекс M90-M92 (сигнатуры, обход защит, буткиты).''', r'''    Из 94 модулей в smart входят 92: исключены opt-in M05 и M38, но
    включены M46-M94, включая анализаторы M51-M53, гибернацию M85,
    онлайн-базы угроз M86, виртуальные машины M87, аудит приложений M89,
    защитный комплекс M90-M92 и новинки 3.8.8: кросс-ОС остатки M93,
    асинхронный пробив M94.'''),
(r'''    assert len(MODULES) == 92
    assert len(mods) == 90''', r'''    assert len(MODULES) == 94
    assert len(mods) == 92'''),
(r'''                 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92'):
        assert must in keys, must''', r'''                 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                 'M93', 'M94'):
        assert must in keys, must''')]]),
        # v3.8.8 (покрытие секций +M93/M94)
        ('tests/run_tests.py', ['M01-M87 и M90-M94 по одному разу',
                         'M01-M87 и M90-M95 по одному разу'],
         [[(r'''    Секции покрывают модули M01-M87 и M90-M92 ровно по одному разу
    (монитор M88 и аудит приложений M89 — интерактивные, не входят);''', r'''    Секции покрывают модули M01-M87 и M90-M94 ровно по одному разу
    (монитор M88 и аудит приложений M89 — интерактивные, не входят);'''),
(r"""    assert sorted(covered) == ['M%02d' % i for i in range(1, 88)] + ['M90', 'M91', 'M92'], \
        'секции должны покрывать M01-M87 и M90-M92 по одному разу'""", r"""    assert sorted(covered) == ['M%02d' % i for i in range(1, 88)] + ['M90', 'M91', 'M92', 'M93', 'M94'], \
        'секции должны покрывать M01-M87 и M90-M94 по одному разу'"""),
(r'''    for key in ('M90', 'M91', 'M92'):
        assert fullscan.section_of(key) == 'Безопасность и угрозы', key''', r"""    for key in ('M90', 'M91', 'M92', 'M94'):
        assert fullscan.section_of(key) == 'Безопасность и угрозы', key
    assert fullscan.section_of('M93') == 'Мусор и следы', 'M93'""")]]),
        # v3.8.8 (герметичный тест сборки: продукт без .pyd)
        ('tests/run_tests.py', ['python313.dll', 'dist-аудит'],
         [[(r'''        # Имитация результата Nuitka: «exe» + два «машинных модуля».
        dist_dir = os.path.join(bp.DIST, 'DeepClean')
        os.makedirs(os.path.join(dist_dir, 'core'), exist_ok=True)
        exe = os.path.join(dist_dir, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(b'MZ' + os.urandom(600000))
        with open(os.path.join(dist_dir, 'core', 'brain.pyd'), 'wb') as fh:
            fh.write(b'MZ' + os.urandom(64))
''', r'''        # Имитация результата Nuitka (v3.8.8): exe + рантайм CPython;
        # .pyd в продукте БОЛЬШЕ НЕТ (dist-аудит верификации их бракует —
        # «легко достающиеся файлы» устранены, весь код — в exe).
        dist_dir = os.path.join(bp.DIST, 'DeepClean')
        os.makedirs(dist_dir, exist_ok=True)
        exe = os.path.join(dist_dir, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(b'MZ' + os.urandom(600000))
        with open(os.path.join(dist_dir, 'python313.dll'), 'wb') as fh:
            fh.write(b'MZ' + os.urandom(64))
'''),
(r'''        assert 'DeepClean.exe' in keys and 'core/brain.pyd' in keys, keys''', r'''        assert 'DeepClean.exe' in keys and 'python313.dll' in keys, keys''')]]),
        # v3.8.8 (герметичный тест сборки: суб-проверка dist-аудита)
        ('tests/run_tests.py', ['dist-аудит не заметил .pyd'],
         [[(r'''        # Подмена контейнера обязана ловиться верификацией продукта.
        blob = bytearray(io.open(payload_file, 'rb').read())''', r'''        # v3.8.8 dist-аudit: .pyd без --with-cython бракует сборку — читаемых
        # файлов кода в продукте не бывает; python313.dll (рантайм CPython)
        # при этом браком НЕ является (это не наш код).
        os.makedirs(os.path.join(dist_dir, 'core'), exist_ok=True)
        with open(os.path.join(dist_dir, 'core', 'brain.pyd'), 'wb') as fh:
            fh.write(b'MZ' + os.urandom(64))
        try:
            bp.verify_product(_R(), dist_dir, exe)
            raise AssertionError('dist-аудит не заметил .pyd в дистрибутиве')
        except SystemExit:
            pass  # брак .pyd — ожидаемое поведение верификации
        os.remove(os.path.join(dist_dir, 'core', 'brain.pyd'))
        # Подмена контейнера обязана ловиться верификацией продукта.
        blob = bytearray(io.open(payload_file, 'rb').read())''')]]),
        # v3.8.8 (категории поиска: crossos + openbases)
        ('core/search.py', ["'slug': 'crossos'"],
         [[(r'''    {'slug': 'archives', 'title': 'Архивы изнутри (дубликаты/мусор/вложенные)',
     'mods': ('M83',),
     'aliases': ('архивы', 'archives', 'zip', 'внутри-архивов')},
)''', r'''    {'slug': 'archives', 'title': 'Архивы изнутри (дубликаты/мусор/вложенные)',
     'mods': ('M83',),
     'aliases': ('архивы', 'archives', 'zip', 'внутри-архивов')},
    # v3.8.8: кросс-ОС остатки и асинхронный пробив по открытым базам
    {'slug': 'crossos', 'title': 'Кросс-ОС остатки: WSL/Linux/macOS/VM-образы',
     'mods': ('M93',),
     'aliases': ('кросс-ос', 'crossos', 'wsl', 'линукс', 'linux', 'macos', 'vm',
                 'образы-вм', 'чужие-тома', 'диск wsl')},
    {'slug': 'openbases', 'title': 'Пробив по открытым базам (MalwareBazaar/ThreatFox)',
     'mods': ('M94', 'M86'),
     'aliases': ('открытые-базы', 'пробив', 'malwarebazaar', 'threatfox',
                 'сетевая-проверка', 'пробив-файлов')},
)''')]]),
        # v3.8.9 (версия проекта 3.8.9)
        ('core/consts.py', ["VERSION = '3.8.9'", "VERSION = '3.8.10'", "VERSION = '3.8.11'", "VERSION = '3.8.12'"],
         [[(r"""VERSION = '3.8.8'""", r"""VERSION = '3.8.9'""")]]),
        # v3.8.9 (заголовок: первый запуск + само-установщик)
        ('DeepClean.py', ['(v3.8.9: первый запуск',
                  '; v3.8.9: первый запуск'],
         [[(r'''(v3.8.8: аппаратная привязка сборки hwbind — защита''',
            r'''(v3.8.9: первый запуск firstrun — адаптивная привязка ВНУТРИ самого exe: продукт закрепляется на ПЕРВОЙ машине настоящего запуска (или томе флешки через --install-usb), отдельного файла-лицензии нет; анти-тампер 2 — собственный дистрибутив больше НЕ бракуется на первом запуске (все свои корни, все формы путей, onefile-распаковка, рантайм-имена CPython/MSVC); selfdeploy — сборщик-установщик ВНУТРИ продукта: --install-usb/--install-to/--selfcheck/--show-binding, установка целиком на флешку с привязкой к тому и защитой от перезаписи — builder.py на клиенте больше не нужен; v3.8.8: аппаратная привязка сборки hwbind — защита''')]]),
        # v3.8.9 (changelog 3.8.9)
        ('DeepClean.py', ['Что нового в v3.8.9 (первый запуск и само-установщик)'],
         [[(r'''Что нового в v3.8.8 (защита сборки и кросс-платформенность):''',
            r'''Что нового в v3.8.9 (первый запуск и само-установщик):
- ПЕРВЫЙ ЗАПУСК (core/firstrun.py): адаптивная привязка — exe больше не
  привязан к машине сборки; первый настоящий запуск закрепляет машину
  клиента ВНУТРИ самого DeepClean.exe (блоб в хвосте exe, обёртка
  соль+маска, отдельного файла-лицензии нет и «достать» нечего);
  диагностические прогоны привязку не сжигают; повторные запуски сверяют
  машину и отказывают на чужой (код 87);
- АНТИ-ТАМПЕР 2: ложный отказ первого запуска устранён — собственный
  дистрибутив (DeepClean.exe, python310.dll, python3.dll,
  VCRUNTIME140.dll) больше никогда не бракуется как «инъекция»;
- САМО-УСТАНОВЩИК (core/selfdeploy.py, сборщик внутри продукта):
  --install-usb — установка целиком на флешку с привязкой к серийному
  номеру тома (работает с любой машины, но только с этой флешки) и
  защитой файлов от перезаписи; --install-to — установка в папку;
  --selfcheck — многопоточная самопроверка продукта; --show-binding —
  состояние привязки; визуализация прогресса, сверка SHA-256 в
  несколько потоков;
- HWBIND: режимы adaptive (по умолчанию) / build (--hwbind-build,
  прежнее поведение 3.8.8) / off (--no-hwbind).

Что нового в v3.8.8 (защита сборки и кросс-платформенность):''')]]),
        # v3.8.9 (CLI-флаги само-установщика)
        ('DeepClean.py', ["'--install-usb', nargs='?'"],
         [[(r'''    p.add_argument('--no-pause', action='store_true',
                   help='без паузы после завершения работы (окно закрывается сразу)')
''',
            r'''    p.add_argument('--no-pause', action='store_true',
                   help='без паузы после завершения работы (окно закрывается сразу)')
    # v3.8.9: само-установщик — сборщик ВНУТРИ продукта (core/selfdeploy.py)
    p.add_argument('--install-usb', nargs='?', const='?', metavar='X:',
                   help='установить продукт целиком на флешку (привязка к тому '
                        'флешки, защита файлов от перезаписи)')
    p.add_argument('--install-to', metavar='ПУТЬ',
                   help='установить продукт в папку (первый запуск закрепит '
                        'копию на машине клиента)')
    p.add_argument('--selfcheck', action='store_true',
                   help='многопоточная самопроверка продукта (манифест/привязка/контейнер)')
    p.add_argument('--show-binding', action='store_true',
                   help='показать состояние привязки продукта (первый запуск)')
''')]]),
        # v3.8.9 (маршрутизация само-установщика + крюк первого запуска)
        ('DeepClean.py', ['firstrun.ensure_first_run()'],
         [[(r'''    # v3.8.8: АППАРАТНАЯ ПРИВИЗКА (hwbind) — «только физический носитель»:
    # собранный exe отказывается работать на чужой машине (копия/перенос).
    # В исходниках привязки нет (HWBIND_* вшивает только BUILD.py в стайдинг).
    try:
        from core import hwbind
        hwbind.guard()
    except SystemExit:
        raise
    except Exception:
        pass  # привязка не должна мешать режиму разработки
    # v3.8.8: АНТИ-ТАМПЕР — DLL-инъекции из user-каталогов и отладчики
    # блокируют запуск собранного exe (код 88); в исходниках — молчит.
''',
            r'''    # v3.8.9: САМО-УСТАНОВЩИК — сборщик ВНУТРИ продукта: разворачивает
    # продукт на флешку/в папку прямо из exe (builder.py на клиенте не
    # нужен). Маршрутизируется ДО привязок: развёртывание законно на
    # любой машине (это не работа с данными).
    if (getattr(args, 'install_usb', None) is not None
            or getattr(args, 'install_to', None)
            or getattr(args, 'selfcheck', False)
            or getattr(args, 'show_binding', False)):
        from core import selfdeploy
        return selfdeploy.cli(args)
    # v3.8.8: АППАРАТНАЯ ПРИВИЗКА (hwbind) — «только физический носитель»:
    # собранный exe отказывается работать на чужой машине (копия/перенос).
    # В исходниках привязки нет (HWBIND_* вшивает только BUILD.py в стайдинг).
    try:
        from core import hwbind
        hwbind.guard()
    except SystemExit:
        raise
    except Exception:
        pass  # привязка не должна мешать режиму разработки
    # v3.8.9: ПЕРВЫЙ ЗАПУСК (firstrun) — адаптивная привязка «внутри себя»:
    # в адаптивной сборке первый настоящий запуск закрепляет машину
    # клиента ВНУТРИ самого DeepClean.exe (диагностические прогоны
    # привязку не создают и не проверяют).
    try:
        from core import firstrun
        firstrun.ensure_first_run()
    except SystemExit:
        raise
    except Exception:
        pass  # привязка первого запуска не должна мешать работе
    # v3.8.8: АНТИ-ТАМПЕР — DLL-инъекции из user-каталогов и отладчики
    # блокируют запуск собранного exe (код 88); в исходниках — молчит.
''')]]),
        # v3.8.9 (тест версии 3.8.9)
        ('tests/run_tests.py', ['def t_version_389():', 'def t_version_3810():',
                 'def t_version_3811():', 'def t_version_3812():'],
         [[(r'''def t_version_388():''', r'''def t_version_389():'''),
(r'''    """Версия 3.8.8 в константе и заголовке программы (v3.8.8)."""''',
 r'''    """Версия 3.8.9 в константе и заголовке программы (v3.8.9)."""'''),
(r"""    assert VERSION == '3.8.8', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.8' in doc, 'в docstring DeepClean нет 3.8.8'
    assert 'hwbind' in doc and 'antitamper' in doc and 'M93' in doc and 'M94' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.8'""",
 r"""    assert VERSION == '3.8.9', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.9' in doc, 'в docstring DeepClean нет 3.8.9'
    assert 'firstrun' in doc and 'selfdeploy' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.9'""")]]),
        # v3.8.9 (таблица арности: +канонизация путей/защита флешки)
        ('tests/run_tests.py', ["'GetLongPathNameW': 3"],
         [[(r'''        'Module32FirstW': 2, 'Module32NextW': 2, 'CheckRemoteDebuggerPresent': 2,
''',
            r'''        'Module32FirstW': 2, 'Module32NextW': 2, 'CheckRemoteDebuggerPresent': 2,
        # v3.8.9: первый запуск — канонизация путей и защита флешки
        'GetLongPathNameW': 3, 'GetModuleFileNameW': 3, 'SetFileAttributesW': 2,
''')]]),
        # v3.8.10 (версия проекта 3.8.10)
        ('core/consts.py', ["VERSION = '3.8.10'", "VERSION = '3.8.11'", "VERSION = '3.8.12'"],
         [[(r"""VERSION = '3.8.9'""", r"""VERSION = '3.8.10'""")]]),
        # v3.8.10 (заголовок: сверка всего диска + снимок данных)
        ('DeepClean.py', ['(v3.8.10: сверка всего диска', '(v3.8.11:',
                  '; v3.8.10: сверка всего диска'],
         [[(r'''(v3.8.9: первый запуск firstrun — адаптивная привязка ВНУТРИ самого exe:''', r'''(v3.8.10: сверка всего диска diskverify M95 — зашифрованный снимок всего диска (AES-256-GCM) и сверка изменений «новые/изменённые/пропавшие» (--disk-verify; глубокий режим SHA-256 — --disk-deep), полный снимок данных машины --sysdata — строго локально, без сети; v3.8.9: первый запуск firstrun — адаптивная привязка ВНУТРИ самого exe:''')]]),
        # v3.8.10 (changelog 3.8.10)
        ('DeepClean.py', ['Что нового в v3.8.10 (сверка всего диска и полный снимок данных)'],
         [[(r'''Что нового в v3.8.9 (первый запуск и само-установщик):''', r'''Что нового в v3.8.10 (сверка всего диска и полный снимок данных):
- M95 СВЕРКА ВСЕГО ДИСКА (modules/diskverify.py): --disk-verify делает
  зашифрованный снимок всего диска (deepclean_disk.dat, AES-256-GCM —
  путь/размер/mtime каждого файла; --disk-deep добавляет SHA-256) и
  сверяет текущее состояние со снимком: новые/изменённые/пропавшие
  файлы (массовые изменения = вымогатель/вторжение); всё локально;
- ПОЛНЫЙ СНИМОК ДАННЫХ: --sysdata — ОС, хост, процессор, память,
  диски, версия и привязка продукта (печать; данные не покидают
  компьютер); --data-file — зашифрованный файл снимка;
- АНТИ-ТАМПЕР-3: bad-корни нормализуются перед сравнением — на
  Windows (normcase опускает регистр) чужая DLL из user-каталога
  больше не ускользает (ложное отрицание v3.8.9 устранено).

Что нового в v3.8.9 (первый запуск и само-установщик):''')]]),
        # v3.8.10 (CLI-флаги сверки диска и снимка данных)
        ('DeepClean.py', ["--disk-verify', action='store_true',"],
         [[(r'''    p.add_argument('--show-binding', action='store_true',
                   help='показать состояние привязки продукта (первый запуск)')
''', r'''    p.add_argument('--show-binding', action='store_true',
                   help='показать состояние привязки продукта (первый запуск)')
    # v3.8.10: сверка всего диска и полный снимок данных (modules/diskverify.py)
    p.add_argument('--disk-verify', action='store_true',
                   help='сверка всего диска: зашифрованный снимок (deepclean_disk.dat) и отчёт изменений (новые/изменённые/пропавшие файлы)')
    p.add_argument('--disk-deep', action='store_true',
                   help='глубокая сверка: SHA-256 каждого файла до 256 МБ (медленно)')
    p.add_argument('--data-file', metavar='FILE',
                   help='путь файла данных для --disk-verify/--sysdata (по умолчанию deepclean_disk.dat рядом с программой)')
    p.add_argument('--sysdata', action='store_true',
                   help='полный снимок данных машины (ОС, процессор, память, диски) — строго локально, без сети')
''')]]),
        # v3.8.10 (маршрутизация сверки диска и снимка данных)
        ('DeepClean.py', ['return diskverify.cli(args)'],
         [[(r'''    if args.load:
        app = AppCore(silent=True, progress=None)
        app.begin_run('load')
''', r'''    # v3.8.10: СВЕРКА ВСЕГО ДИСКА + ПОЛНЫЙ СНИМОК ДАННЫХ (modules/
    # diskverify.py, M95): анализаторы без изменений — ДО повышения
    # прав; всё строго локально (в модуле нет ни одного сетевого вызова).
    if getattr(args, 'disk_verify', False) or getattr(args, 'sysdata', False):
        from modules import diskverify
        return diskverify.cli(args)
    if args.load:
        app = AppCore(silent=True, progress=None)
        app.begin_run('load')
''')]]),
        # v3.8.10 (реестр: докстринг 94→95)
        ('modules/__init__.py', ['95 сканеров/очистителей'],
         [[(r'''Реестр модулей DeepClean: 94 сканера/очистителя L1-L3.''', r'''Реестр модулей DeepClean: 95 сканеров/очистителей L1-L3.'''),
(r'''Каждый модуль — словарь с полями: id (M01-M94), key, name, уровень 1-3,''', r'''Каждый модуль — словарь с полями: id (M01-M95), key, name, уровень 1-3,''')]]),
        # v3.8.10 (реестр: +M95 diskverify)
        ('modules/__init__.py', ['diskverify.scan_disk_verify'],
         [[(r'''from modules import (adsscan, appanalysis, appaudit, apps, archscan, asyncprobe, bgmodes, bhijack, bootshield,
                     browsers, caches, contentscan, crossos, cveaudit, deepjunk, diskmod, droppers, dropzones,
                     envcheck, errlogs, evasion, forensics, ghosts, guard, guests, hibernate, hiddenjunk,
                     junk_files, legacy, monitor, netanalysis, netports, netrepair, oem, onlinethreat, orphans,
                     persist, procctl, protect, rootind, securfix, security, selfhosts, selftrace, stealers,
                     storage, sysinventory, sysload, system, techjunk, threatsig, timebombs, traces, vmhosts,
                     webtools)''', r'''from modules import (adsscan, appanalysis, appaudit, apps, archscan, asyncprobe, bgmodes, bhijack, bootshield,
                     browsers, caches, contentscan, crossos, cveaudit, deepjunk, diskmod, diskverify, droppers,
                     dropzones, envcheck, errlogs, evasion, forensics, ghosts, guard, guests, hibernate, hiddenjunk,
                     junk_files, legacy, monitor, netanalysis, netports, netrepair, oem, onlinethreat, orphans,
                     persist, procctl, protect, rootind, securfix, security, selfhosts, selftrace, stealers,
                     storage, sysinventory, sysload, system, techjunk, threatsig, timebombs, traces, vmhosts,
                     webtools)'''),
(r'''    {'id': 'M94', 'key': 'M94',
     'name': 'Асинхронный пробив: MalwareBazaar/ThreatFox (файлы+связи)',
     'level': 2, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': asyncprobe.scan_async_probe, 'clean': None},
]''', r'''    {'id': 'M94', 'key': 'M94',
     'name': 'Асинхронный пробив: MalwareBazaar/ThreatFox (файлы+связи)',
     'level': 2, 'admin': False, 'risk': 'high', 'opt_in': False,
     'scan': asyncprobe.scan_async_probe, 'clean': None},
    {'id': 'M95', 'key': 'M95',
     'name': 'Сверка всего диска: снимок+изменения (полный снимок данных)',
     'level': 2, 'admin': False, 'risk': 'medium', 'opt_in': False,
     'scan': diskverify.scan_disk_verify, 'clean': None},
]''')]]),
        # v3.8.10 (секции полного скана: +M95 сверка диска)
        ('core/fullscan.py', ["'M92', 'M94', 'M95'))"],
         [[(r'''    ('Безопасность и угрозы', ('M28', 'M29', 'M30', 'M32', 'M52', 'M56', 'M61', 'M62', 'M63',
                               'M64', 'M65', 'M66', 'M67', 'M69', 'M73', 'M76', 'M86',
                               'M90', 'M91', 'M92', 'M94')),''', r'''    ('Безопасность и угрозы', ('M28', 'M29', 'M30', 'M32', 'M52', 'M56', 'M61', 'M62', 'M63',
                               'M64', 'M65', 'M66', 'M67', 'M69', 'M73', 'M76', 'M86',
                               'M90', 'M91', 'M92', 'M94', 'M95')),''')]]),
        # v3.8.10 (манифест целостности: снимок диска не хэшируется)
        ('core/integrity.py', ["fn == 'deepclean_disk.dat'"],
         [[(r'''            if fn == MANIFEST or fn == 'build_log.txt' or fn.endswith(('.log', '.db', '.zip', '.pyz')):''', r'''            if fn == MANIFEST or fn == 'build_log.txt' or fn == 'deepclean_disk.dat' or fn.endswith(('.log', '.db', '.zip', '.pyz')):''')]]),
        # v3.8.10 (тест версии 3.8.10)
        ('tests/run_tests.py', ['def t_version_3810():', 'def t_version_3811():',
                 'def t_version_3812():'],
         [[(r'''def t_version_389():''', r'''def t_version_3810():'''),
(r'''    """Версия 3.8.9 в константе и заголовке программы (v3.8.9)."""''', r'''    """Версия 3.8.10 в константе и заголовке программы (v3.8.10)."""'''),
(r"""    assert VERSION == '3.8.9', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.9' in doc, 'в docstring DeepClean нет 3.8.9'
    assert 'firstrun' in doc and 'selfdeploy' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.9'""", r"""    assert VERSION == '3.8.10', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.10' in doc, 'в docstring DeepClean нет 3.8.10'
    assert 'diskverify' in doc and 'сверка всего диска' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.10'""")]]),
        # v3.8.10 (реестр в тестах: 94→95, +M95)
        ('tests/run_tests.py', ['Всего 95 модулей с уникальными id'],
         [[(r'''    Всего 94 модуля с уникальными id, у каждого callable-поле scan,''', r'''    Всего 95 модулей с уникальными id, у каждого callable-поле scan,'''),
(r'''    assert len(MODULES) == 94
    assert len({m['id'] for m in MODULES}) == 94''', r'''    assert len(MODULES) == 95
    assert len({m['id'] for m in MODULES}) == 95'''),
(r'''    for key in ('M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78', 'M79', 'M80', 'M81',
                'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                'M93', 'M94'):''', r'''    for key in ('M71', 'M72', 'M73', 'M74', 'M75', 'M76', 'M77', 'M78', 'M79', 'M80', 'M81',
                'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                'M93', 'M94', 'M95'):''')]]),
        # v3.8.10 (smart-прогон: 94→95, +M95)
        ('tests/run_tests.py', ['Из 95 модулей в smart входят 93'],
         [[(r'''    Из 94 модулей в smart входят 92: исключены opt-in M05 и M38, но''', r'''    Из 95 модулей в smart входят 93: исключены opt-in M05 и M38, но'''),
(r'''    assert len(MODULES) == 94
    assert len(mods) == 92''', r'''    assert len(MODULES) == 95
    assert len(mods) == 93'''),
(r'''                 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                 'M93', 'M94'):''', r'''                 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88', 'M89', 'M90', 'M91', 'M92',
                 'M93', 'M94', 'M95'):''')]]),
        # v3.8.10 (нумерация реестра: M01-M95)
        ('tests/run_tests.py', ['M01-M95 без пропусков'],
         [[(r'''    """Проверка непрерывной нумерации модулей: M01-M94.''', r'''    """Проверка непрерывной нумерации модулей: M01-M95.'''),
(r"""    assert keys == ['M%02d' % i for i in range(1, 95)], 'нумерация модулей должна быть M01-M94 без пропусков'""", r"""    assert keys == ['M%02d' % i for i in range(1, 96)], 'нумерация модулей должна быть M01-M95 без пропусков'"""),
(r'''    for key in ('M79', 'M80', 'M81', 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88',
                'M89', 'M90', 'M91', 'M92', 'M93', 'M94'):''', r'''    for key in ('M79', 'M80', 'M81', 'M82', 'M83', 'M84', 'M85', 'M86', 'M87', 'M88',
                'M89', 'M90', 'M91', 'M92', 'M93', 'M94', 'M95'):''')]]),
        # v3.8.10 (секции полного скана: +M95)
        ('tests/run_tests.py', ['M90-M95 ровно по одному разу'],
         [[(r'''    Секции покрывают модули M01-M87 и M90-M94 ровно по одному разу''', r'''    Секции покрывают модули M01-M87 и M90-M95 ровно по одному разу'''),
(r"""    assert sorted(covered) == ['M%02d' % i for i in range(1, 88)] + ['M90', 'M91', 'M92', 'M93', 'M94'], \
        'секции должны покрывать M01-M87 и M90-M94 по одному разу'""", r"""    assert sorted(covered) == ['M%02d' % i for i in range(1, 88)] + ['M90', 'M91', 'M92', 'M93', 'M94', 'M95'], \
        'секции должны покрывать M01-M87 и M90-M95 по одному разу'"""),
(r'''    for key in ('M90', 'M91', 'M92', 'M94'):
        assert fullscan.section_of(key) == 'Безопасность и угрозы', key''', r'''    for key in ('M90', 'M91', 'M92', 'M94', 'M95'):
        assert fullscan.section_of(key) == 'Безопасность и угрозы', key''')]]),

        # v3.8.11: полная проверка + сканирование на всех уровнях
        ('DeepClean.py', ['(v3.8.11:', '; v3.8.11:'],
         [[(r'''"""DeepClean — глубокая очистка Windows (v3.8.10: сверка всего диска diskverify M95 — зашифрованный снимок всего диска (AES-256-GCM) и сверка изменений «новые/изменённые/пропавшие» (--disk-verify; глубокий режим SHA-256 — --disk-deep), полный снимок данных машины --sysdata — строго локально, без сети''', r'''"""DeepClean — глубокая очистка Windows (v3.8.11: полная проверка всего fullcheck — вместо сообщения об отказе UAC программа сама проверяет доступность прав администратора (тип маркера доступа + политика UAC, без показа запроса) и делает полную проверку всего, включая привязку к устройству, целостность, среду (виртуализация/песочница/RDP/SSH), диски и модули; --full-check — вручную, --data-file — отчёт только зашифрованным (AES-256-GCM); пункт меню 5 «Защита и мониторинг» УБРАН — защита встроена в уровни L1/L2/L3 (protection_brief в автопилоте); сканирование на всех уровнях: M95 сверка всего диска + M52/M58 защита — уровень 1, L3 сверяет с глубоким хэшем SHA-256; расширенные зависимости L1: +M67 (ADS) и M83 (архивы); первый запуск на носителе «только чтение» продолжается молча; v3.8.10: сверка всего диска diskverify M95 — зашифрованный снимок всего диска (AES-256-GCM) и сверка изменений «новые/изменённые/пропавшие» (--disk-verify; глубокий режим SHA-256 — --disk-deep), полный снимок данных машины --sysdata — строго локально, без сети''')]]),
        ('DeepClean.py', ['Что нового в v3.8.11 (полная проверка и сканирование на всех уровнях):'],
         [[(r'''Что нового в v3.8.10 (сверка всего диска и полный снимок данных):''', r'''Что нового в v3.8.11 (полная проверка и сканирование на всех уровнях):
- ПОЛНАЯ ПРОВЕРКА ВСЕГО (core/fullcheck.py): сообщение «Повышение прав
  отклонено — продолжаю в режиме пользователя (ограниченный набор
  модулей)» УБРАНО — программа сама проверяет, можно ли получить права
  администратора (тип маркера доступа TokenElevationType + политика
  UAC EnableLUA, БЕЗ показа запроса), и делает ПОЛНУЮ ПРОВЕРКУ ВСЕГО:
  права, ПРИВЯЗКА К УСТРОЙСТВУ (firstrun/hwbind — сходится ли сверка),
  целостность продукта (SHA256SUMS.json), среда (виртуализация
  Hyper-V/VBox/VMware/QEMU + MAC-префиксы, песочница, отладчик,
  удалённый сеанс RDP/SSH), корни дисков и реальные модули;
  --full-check — вручную; --data-file — отчёт ТОЛЬКО зашифрованным
  (AES-256-GCM, тот же контейнер, что у снимков диска);
- ПУНКТ МЕНЮ 5 «ЗАЩИТА И МОНИТОРИНГ» УБРАН: hosts/csrss/винлокеры/
  фоновый страж встроены в КАЖДЫЙ уровень L1/L2/L3 (protection_brief —
  сводка защиты внутри автопилота; команды остаются флагами CLI);
- СКАНИРОВАНИЕ НА ВСЕХ УРОВНЯХ: M95 (сверка всего диска) и M52/M58
  (защита) переведены на уровень 1 — работают на L1/L2/L3; на L3
  сверка идёт с глубоким хэшем SHA-256; расширенные зависимости L1:
  +M67 (альтернативные потоки NTFS) и M83 (архивы); пункт меню 1 —
  ПОЛНЫЙ ОХВАТ: очистка + сверка всего диска + защита + умный поиск;
- ПЕРВЫЙ ЗАПУСК на носителе «только чтение» — работа продолжается
  МОЛЧА (сообщение про --install-usb убрано из вывода).

Что нового в v3.8.10 (сверка всего диска и полный снимок данных):''')]]),
        ('DeepClean.py', ["'--full-check', action='store_true'"],
         [[(r'''    p.add_argument('--sysdata', action='store_true',
                   help='полный снимок данных машины (ОС, процессор, память, диски) — строго локально, без сети')
''', r'''    p.add_argument('--sysdata', action='store_true',
                   help='полный снимок данных машины (ОС, процессор, память, диски) — строго локально, без сети')
    p.add_argument('--full-check', action='store_true',
                   help='полная проверка всего: права, привязка к устройству, целостность, среда (виртуализация/RDP), диски, модули; с --data-file отчёт сохраняется зашифрованным (AES-256-GCM)')
''')]]),
        ('DeepClean.py', ['return fullcheck.cli(args)'],
         [[(r'''    if getattr(args, 'disk_verify', False) or getattr(args, 'sysdata', False):
        from modules import diskverify
        return diskverify.cli(args)
''', r'''    if getattr(args, 'disk_verify', False) or getattr(args, 'sysdata', False):
        from modules import diskverify
        return diskverify.cli(args)
    # v3.8.11: ПОЛНАЯ ПРОВЕРКА ВСЕГО (core/fullcheck.py) — права,
    # привязка к устройству, целостность, среда, диски, модули;
    # без изменений системы; отчёт — зашифрованно (--data-file).
    if getattr(args, 'full_check', False):
        from core import fullcheck
        return fullcheck.cli(args)
''')]]),
        ('DeepClean.py', ['fullcheck.on_elevation_refused(args)'],
         [[(r'''    if not args.elevated and not args.no_elevate and not elevate.is_admin():
        ok = elevate.restart_elevated()
        if ok:
            print('Запрошено повышение прав (UAC). Перезапуск от администратора...')
            return 0
        print('Повышение прав отклонено — продолжаю в режиме пользователя (ограниченный набор модулей).')
''', r'''    if not args.elevated and not args.no_elevate and not elevate.is_admin():
        ok = elevate.restart_elevated()
        if ok:
            print('Запрошено повышение прав (UAC). Перезапуск от администратора...')
            return 0
        # v3.8.11: отказ/недоступность UAC — НЕ «ограниченный набор
        # модулей», а самостоятельная проверка доступности прав +
        # ПОЛНАЯ ПРОВЕРКА ВСЕГО (права, привязка к устройству,
        # целостность, среда, диски, модули); сообщение-деградация
        # убрано по требованию пользователя.
        try:
            from core import fullcheck
            fullcheck.on_elevation_refused(args)
        except Exception:
            pass  # полная проверка не должна мешать запуску
''')]]),
        ('DeepClean.py', ['1) L1 — ПОЛНЫЙ ОХВАТ'],
         [[
(r'''    """Интерактивное меню: только уровни L1/L2/L3 и диагностика.

    Всё, что раньше было отдельными пунктами (smart, эксперт, dry-run,
    настройки, карантин, нагрузка, поиск, анализаторы, полное сканирование,
    нулевой след), перенесено внутрь работы уровней и выполняется
    автоматически. Пользователь выбирает уровень — автопилот делает всё.

    v3.5 — устойчивость: любой сбой пункта (исключение) изолируется, меню
    продолжает работать; программа не завершает себя из-за ошибки.
    """''', r'''    """Интерактивное меню: уровни L1/L2/L3 и диагностика (v3.8.11).

    Всё, что раньше было отдельными пунктами (smart, эксперт, dry-run,
    настройки, карантин, нагрузка, поиск, анализаторы, полное
    сканирование, нулевой след), перенесено внутрь работы уровней и
    выполняется автоматически. Пользователь выбирает уровень — автопилот
    делает всё. v3.8.11: пункт 5 «Защита и мониторинг» УБРАН — hosts/
    csrss/винлокеры/страж встроены в каждый уровень (protection_brief);
    пункт 1 (L1) — ПОЛНЫЙ ОХВАТ: очистка + сверка всего диска (M95) +
    защита (M52/M58) + умный поиск + расширенные зависимости (M67/M83).

    v3.5 — устойчивость: любой сбой пункта (исключение) изолируется, меню
    продолжает работать; программа не завершает себя из-за ошибки.
    """'''),
 (r'''        print('  1) L1 — быстрая очистка (кэши, temp, корзина + гвардия и анализаторы)')
        print('  2) L2 — глубокая очистка (+ журналы, телеметрия, следы, сеть, гибернация, онлайн-угрозы, ВМ)')
        print('  3) L3 — максимальная очистка (+ Windows.old, UWP, драйверы, CVE, скрытое, персистентность)')
        print('  4) Диагностика — обзор дисков с ТОПОМ ПАПОК, браузер, поиск, процессы, остатки удалённых программ')
        print('  5) Защита и мониторинг — hosts, csrss/винлокеры, фоновый страж (M88)')''', r'''        print('  1) L1 — ПОЛНЫЙ ОХВАТ: очистка + сверка всего диска (M95) + защита/мониторинг (M52/M58) + умный поиск')
        print('  2) L2 — глубокая очистка (+ журналы, телеметрия, следы, сеть, гибернация, онлайн-угрозы, ВМ)')
        print('  3) L3 — максимальная очистка (+ Windows.old, UWP, драйверы, CVE, скрытое, персистентность; сверка с глубоким хэшем)')
        print('  4) Диагностика — обзор дисков с ТОПОМ ПАПОК, браузер, поиск, процессы, остатки удалённых программ')''')]]),
        ('DeepClean.py', ['Нет такого пункта: доступен полный охват'],
         [[(r'''        if choice == '5':
            # ЗАЩИТА И МОНИТОРИНГ (v3.7.7): hosts, csrss/политики/винлокеры,
            # фоновый страж. Меню живёт в core/guardcli.py; любой сбой
            # изолируется — главное меню продолжает работу.
            try:
                from core.guardcli import guard_menu
                guard_menu()
            except KeyboardInterrupt:
                print('\nЗащита: возврат в главное меню.')
            except Exception as e:
                print(f'\nСбой пункта защиты (изолирован): {type(e).__name__}: {e}')
            continue''', r'''        print('Нет такого пункта: доступен полный охват (1), глубокая (2) '
              'и максимальная (3) очистка, диагностика (4), выход (0).')''')]]),
        ('DeepClean.py', ['def protection_brief('],
         [[
(r'''    if skipped:
        print('Пропущены модули, требующие администратора: ' + ', '.join(m['id'] for m in skipped))
    return out


def run(app, mods, args):''', r'''    if skipped:
        print('Пропущены модули, требующие администратора: ' + ', '.join(m['id'] for m in skipped))
    return out


def protection_brief(app, level=None, hosts_status=None, csrss_scan=None,
                      guard_status=None):
    """Сводка защиты и мониторинга внутри уровня (только чтение, v3.8.11).

    Прежний пункт меню 5 «Защита и мониторинг» (hosts, csrss/винлокеры,
    фоновый страж) встроен в КАЖДЫЙ уровень L1/L2/L3: краткий статус без
    изменений системы (жёсткая защита не переключается, фальшивые
    процессы не завершаются — только сводка). Детальная чистка — за
    модулями M52/M58/M88 (уровень 1: защита на всех уровнях); команды
    управления остаются флагами CLI (--hosts-protect и др.).
    hosts_status/csrss_scan/guard_status — контракт герметичных тестов
    (по умолчанию — реальные реализации, только чтение).
    """
    level = int(level or 0)
    if hosts_status is None:
        def hosts_status():
            from core.hostsmonitor import HostsMonitor
            return HostsMonitor(mode='threat').status()
    if csrss_scan is None:
        def csrss_scan():
            from core.csrssshield import CsrssShield
            return CsrssShield().scan_once(terminate_fakes=False,
                                           auto_revert=False)
    if guard_status is None:
        def guard_status():
            from core.sysguard import status as _st
            return _st()
    out = {'level': level, 'hosts': '', 'csrss': '', 'guard': ''}
    try:
        st = hosts_status() or {}
        out['hosts'] = ('снимок есть' if st.get('baseline') else 'снимка нет') \
            + ('; жёсткая защита вкл' if st.get('hard_protected') else '')
    except Exception as e:
        out['hosts'] = f'недоступно ({type(e).__name__})'
    try:
        rep = csrss_scan() or {}
        if str(rep.get('verdict', '')) == 'clean':
            out['csrss'] = 'чисто'
        else:
            fakes = len(((rep.get('processes') or {}).get('fake')) or [])
            out['csrss'] = f'внимание (фальшивых процессов: {fakes})'
    except Exception as e:
        out['csrss'] = f'недоступно ({type(e).__name__})'
    try:
        gs = guard_status() or {}
        out['guard'] = ('работает, pid ' + str(gs.get('pid'))) \
            if gs.get('running') else 'остановлен'
    except Exception as e:
        out['guard'] = f'недоступно ({type(e).__name__})'
    print(f'Защита и мониторинг (встроено в L{level or "?"}): '
          f'hosts — {out["hosts"]}; csrss/винлокеры — {out["csrss"]}; '
          f'фоновый страж — {out["guard"]}')
    return out


def run(app, mods, args):'''),
 (r'''    mods = guard_admin_modules(app, brain.plan())
    app.begin_run(f'L{level}')''', r'''    # v3.8.11: ЗАЩИТА И МОНИТОРИНГ ВНУТРИ КАЖДОГО УРОВНЯ (пункт меню 5
    # убран: hosts/csrss/винлокеры/страж встроены в L1/L2/L3).
    try:
        protection_brief(app, level)
    except Exception:
        pass  # защита не должна мешать прогону уровня
    mods = guard_admin_modules(app, brain.plan())
    app.begin_run(f'L{level}')''')]]),
        ('core/consts.py', ["VERSION = '3.8.11'", "VERSION = '3.8.12'"],
         [[(r"""VERSION = '3.8.10'""", r"""VERSION = '3.8.11'""")]]),
        ('core/consts.py', ['L1 (полный охват)'],
         [[(r'''LEVELS = {1: 'L1 (безопасная)', 2: 'L2 (стандартная)', 3: 'L3 (глубокая)'}''', r'''LEVELS = {1: 'L1 (полный охват)', 2: 'L2 (стандартная)', 3: 'L3 (глубокая)'}''')]]),
        ('core/brain.py', ["'M67', 'M83'"],
         [[(r'''# Бонусы уровня — то, что модель добавляет сверх стандартного набора.
LEVEL_BONUS = {1: ('M83',), 2: (), 3: ()}''', r'''# Бонусы уровня — то, что модель добавляет сверх стандартного набора.
# v3.8.11: РАСШИРЕННЫЕ ЗАВИСИМОСТИ L1 — полноценное сканирование полного
# охвата уже на первом уровне: +M67 (альтернативные потоки NTFS — тайники
# скрытых данных) и +M83 (архивы: дубликаты/мусор/вложенные внутри).
LEVEL_BONUS = {1: ('M67', 'M83'), 2: (), 3: ()}''')]]),
        ('tests/run_tests.py', ['def t_version_3811():', 'def t_version_3812():'],
         [[(r'''def t_version_3810():
    """Версия 3.8.10 в константе и заголовке программы (v3.8.10)."""
    from core.consts import VERSION

    assert VERSION == '3.8.10', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.10' in doc, 'в docstring DeepClean нет 3.8.10'
    assert 'diskverify' in doc and 'сверка всего диска' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.10''' + "'", r'''def t_version_3811():
    """Версия 3.8.11 в константе и заголовке программы (v3.8.11)."""
    from core.consts import VERSION

    assert VERSION == '3.8.11', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.11' in doc, 'в docstring DeepClean нет 3.8.11'
    assert 'fullcheck' in doc and 'ПОЛНЫЙ ОХВАТ' in doc and 'protection_brief' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.11''' + "'")]]),

        # v3.8.12: герметичная анти-виртуализация (детектор ВМ)
        ('DeepClean.py', ['(v3.8.12:'],
         [[(r'''"""DeepClean — глубокая очистка Windows (v3.8.11: полная проверка всего fullcheck''', r'''"""DeepClean — глубокая очистка Windows (v3.8.12: герметичная анти-виртуализация — детектор ВМ не зависит от машины: ВСЕ источники (ключ Hyper-V, службы vmic*, гостевые драйверы, пути ПО виртуализации, MAC, процессор, прошивка) подменяемы (key_exists/file_probe), проверка «чистая машина» герметична на любой машине; v3.8.11: полная проверка всего fullcheck''')]]),
        ('DeepClean.py', ['Что нового в v3.8.12 (герметичная анти-виртуализация):'],
         [[(r'''Что нового в v3.8.11 (полная проверка и сканирование на всех уровнях):''', r'''Что нового в v3.8.12 (герметичная анти-виртуализация):
- ГЕРМЕТИЧНЫЙ ДЕТЕКТОР ВМ (core/selfguard.py): detect_vm получает
  подменяемые источники key_exists/file_probe — ключ Hyper-V-гостя,
  службы интеграции vmic*, гостевые драйверы, каталоги VMware/VirtualBox/
  Docker и служба vmms больше не читаются напрямую из реестра и
  файловой системы. Реальная проверка не изменилась (те же признаки
  виртуализации), но шаг «чистая машина» больше не зависит от машины
  прогона: на физической машине, в гостевой ВМ и на хосте с ПО
  виртуализации тест идёт одинаково (провал v3.8.11 на Hyper-V-госте
  устранён — тест подменял только часть источников).

Что нового в v3.8.11 (полная проверка и сканирование на всех уровнях):''')]]),
        ('core/consts.py', ["VERSION = '3.8.12'"],
         [[(r"""VERSION = '3.8.11'""", r"""VERSION = '3.8.12'""")]]),
        ('tests/run_tests.py', ['def t_version_3812():'],
         [[(r'''def t_version_3811():
    """Версия 3.8.11 в константе и заголовке программы (v3.8.11)."""
    from core.consts import VERSION

    assert VERSION == '3.8.11', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.11' in doc, 'в docstring DeepClean нет 3.8.11'
    assert 'fullcheck' in doc and 'ПОЛНЫЙ ОХВАТ' in doc and 'protection_brief' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.11''' + "'", r'''def t_version_3812():
    """Версия 3.8.12 в константе и заголовке программы (v3.8.12)."""
    from core.consts import VERSION

    assert VERSION == '3.8.12', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert '3.8.12' in doc, 'в docstring DeepClean нет 3.8.12'
    assert 'герметичная анти-виртуализация' in doc and 'key_exists' in doc, \
        'в docstring DeepClean нет описания новинок 3.8.12''' + "'")]]),
    ]
    for rel, marker_sets, patch_sets in heals:
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            with open(path, encoding='utf-8') as f:
                src = f.read()
        except OSError as e:
            say(f'Самолечение: {rel} не читается ({e}) — пропущено.')
            continue
        if any(m in src for m in marker_sets):
            say(f'Самолечение: {rel} — уже исправлено.')
            continue
        applied = None
        for patches in patch_sets:
            new_src = src
            for old, new in patches:
                if old not in new_src:
                    new_src = None
                    break
                new_src = new_src.replace(old, new, 1)
            if new_src is not None:
                applied = (new_src, patches)
                break
        if applied is None:
            say(f'Самолечение: {rel} — патч не ложится ни на один известный вариант '
                '(файл изменён вручную); проверка остаётся тестам ЭТАПА 0b.')
            continue
        new_src, patches = applied
        if rel == 'core/com.py' and 'def stats(' not in src:
            # вариант 3.7.7/3.7.8 не имел диагностического блока — дописываем целиком
            new_src = new_src.rstrip('\n') + '\n\n\n' + com_tail_v381
        with open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(new_src)
        say(f'Самолечение: {rel} — ПРИМЕНЕНО ({len(patches)} правок): '
            + '; '.join(new.strip().splitlines()[0][:60] for _old, new in patches[:2]))

# ─── Этап 0a-2/0a-3 (v3.8.8): встроенные модули рантайма и блок тестов ───

# Новые файлы 3.8.8 (base64+zlib; каждый компилируется ПЕРЕД записью —
# битой версии физически не может попасть в проект):
#   core/hwbind.py       — аппаратная привязка («только физический носитель»);
#   core/antitamper.py   — анти-тампер: DLL-инъекции/отладчики/переписывание;
#   modules/crossos.py   — M93 кросс-ОС остатки (WSL/Linux/чужие тома/VM/macOS);
#   modules/asyncprobe.py — M94 асинхронный пробив (MalwareBazaar/ThreatFox).
NEW_FILES_B64 = {
    'core/hwbind.py': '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',
    'core/antitamper.py': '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',
    'modules/crossos.py': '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',
    'modules/asyncprobe.py': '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',
}

# Блок тестов 3.8.8 (11 тестов: hwbind×2, antitamper, M93×2, M94×4,
# pycache-self-skip, wiring) — дописывается в tests/run_tests.py.
TESTS_388_BLOB = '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'

# Блок теста 3.8.8-r2 (dist-аудит рантайм-.pyd: рантайм CPython — не брак,
# наш .pyd — брак) — дописывается в tests/run_tests.py идемпотентно.
TESTS_388R2_BLOB = 'eNqdVktv20YQvvtXLJIDSVSiHymKQECAurGBGmibIEkvSQOCIlfR1nyBpOIoJ9lu0ABN6x7aY4EeC/Qiq1IjW5EN5Bcs/0J/SWdmRUqU5EdCQOLucuebmW/nsTdZtVplt8zb5u1qvFFjrkjSquxmh7Ivh9kByzqyK8fZAfyfyHdVM2q7KHGdZ2Xl85Qn6YrLGyy1ENiyW65IrbgVpMLnFmDpRm2FwXPjxo2tZZrfyhFMfoTR4AJj5JDJP+Sv8i9GU/157othrhC0ZSftwBHhqlV/ubFqOY2GsOq2s8sDF2ZpO+LJquVyR/i2x/7r/EZasv3sNSjuyIEcw/toTrXsEvTd++20GQarYGZX9mDfvhzCxzOQPgDJkxr7piXSXZvJM3mcHdG2MZPnMB3B71/0M3sDLmSvQAFs6MPqO5btM/6CV1j2M8CcoXu/MzCjm70mrfIUdvWZDrt7MDpBC2GtiwQw2UO4/ewV7sm/ALw8Bw/OwKhT9AHhgFCD/CX1iD/heigHBKMk+nAgKDMgO5QBx8TGaS1n5Q2QBd+nZ5fvAPke4oJLRAHy0iNOx9lh9gsuHwNdHdBwyN7/jVr7ZP4BrA1B4BAEhiiiThd2D+RbMqJa3RNps+rQCbwfmWgeMMSQfzJ6hMyeohWTyCjzxZww5qv12BYB8TYgrSDSUz4uIVHRhQxRHAwwDiA0yM1zihJ1SvDlHzw3Oicke5HMWkFRJTcSAnmWTjPPC3oLPwrjdPLyRN1spcJjdsKsFn1PIu6wOzAzcWQ14tC3GsLjlhc6dirCQNe++Hbnqy0r3lBJqFVYmJiRnTbN70MR6F9uP9iuMLUJ+NAMg3DrkUL1Q7cFaISLGnT8MwrVphfaLo9NCFvHUnv1epRDmA/u3XsEOKgjX9raeYhLy2ygSlHYqUD85FkC2588VSmd2G2YAQwMckS15tl+3bWZXyMR044iyHPdVyhp3FblhuxuIodm7KcxR2vJpAoTzwIIDIvHcRgndx7FLW4UImSZK+J5wwthbYvz6K7H7UCbSsFW397lIJfoOUIFMhyH4e6cCmBwHn0qM4VHpmdUYCqwEFzVqXBoe3XNwOhoNKf+4tNomnuxSMFd7evHGvsEFbViO3BDX/9sDR8490LC8ewEImyzjBHZbTxtK+FOzFMwVtOK740wBg/S2GYiYLoWUXLeWl8zXc+DiNPyWowJSXMoyWpcUjF9tFK9LsRU2S6mk+pNc6Ns7ZSZCzglc41LOLuSt0+N6UEAYRzyFAKi3hKea03I0q1NHXTkWlEdVYex6hNUjTtY+7pUGn9SBXmQl00sCyOoR0faEkUNEdieeMlLPnFU8XjnfhUKE9Zh7J5XIN5k6waTfy522PlGAzW9aDWzXWVQ7irUtSZFzlxi93Mei0bbimIoF046x5DygYmEYXpU2HelI9HmbynUWRd6Tvm2sLStTzo402cjk+4U/axjGgt820Fb1z4AWMNE8CkvfBpCUQI38fWktr72dIb9DaN8kbm8XfUu6VCLrM+WoItqCyrQjAsL05WJpADgnRvpasbHlqLZlLo4xJE17MFE+Q+qg+PtaoDnMBPo45oKVHW5GWNHzmOlyyYEdhVz1L/pAAr9paYxMegasVsSAUYSzjYphqAZb2Nz0RejWGXTOdx69uneM8oNuuhSo802DodHKXvYTlLub78Q6XzVTpKlwTxzryrfqa4VunQy3gxBRSO28tb8gb32fzo/Wgc='


def heal_new_files():
    """Этап 0a-2 (v3.8.8): записать новые модули рантайма 3.8.8.

    Четыре встроенных файла (base64+zlib, каждый КОМПИЛИРУЕТСЯ перед
    записью — битой версии не бывает): core/hwbind.py (аппаратная
    привязка), core/antitamper.py (инъекции/отладчики), modules/
    crossos.py (M93), modules/asyncprobe.py (M94). Идемпотентно:
    существующий файл с маркером 3.8.8 не перезаписывается (ручные
    правки не затираются); отсутствующий/устаревший — пишется целиком.
    Возвращает число записанных файлов.
    """
    written = 0
    for rel, blob in NEW_FILES_B64.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(blob)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб не читается ({e})!?')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — встроенный файл не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and ('v3.8.8' in cur[:4000] or 'v3.8.9' in cur[:4000]):
            continue  # v3.8.9: модуль уже обновлён до 3.8.9 — не даунгрейдить
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (новый модуль 3.8.8).')
    if not written:
        say('Самолечение: новые модули 3.8.8 уже на месте.')
    return written


def heal_tests_388():
    """Этап 0a-3 (v3.8.8): дописать блок тестов 3.8.8 в tests/run_tests.py.

    Вставка перед def main() (маркер «# --- 3.8.8: тесты новинок» —
    идемпотентность); блок компилируется перед записью. Возвращает число
    дописанных тестов (0 — уже на месте/не применился).
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.8 '
            'не дописан.')
        return 0
    if '# --- 3.8.8: тесты новинок' in src_t:
        return 0
    try:
        block = zlib.decompress(base64.b64decode(TESTS_388_BLOB)).decode('utf-8')
        compile(block, 'tests_388', 'exec')
    except Exception as e:
        say(f'Самолечение: блок тестов 3.8.8 повреждён ({e}) — не дописан.')
        return 0
    anchor = '\n\ndef main():\n'
    if anchor not in src_t:
        say('Самолечение: tests/run_tests.py изменён вручную (нет якоря '
            'def main) — блок 3.8.8 не дописан.')
        return 0
    src_t = src_t.replace(anchor, '\n\n' + block + '\n\n\ndef main():\n', 1)
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.8 ({n} тестов).')
    return n


def heal_tests_388_r2():
    """Этап 0a-4 (v3.8.8-r2): тест dist-аудита рантайм-.pyd в run_tests.py.

    Вставка перед def main() (маркер «# --- 3.8.8-r2: dist-аудит
    рантайм-.pyd» — идемпотентность); блок компилируется перед записью.
    Возвращает число дописанных тестов (0 — уже на месте/не применился).
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — тест 3.8.8-r2 '
            'не дописан.')
        return 0
    if '# --- 3.8.8-r2: dist-аудит рантайм-.pyd' in src_t:
        return 0
    try:
        block = zlib.decompress(base64.b64decode(TESTS_388R2_BLOB)).decode('utf-8')
        compile(block, 'tests_388_r2', 'exec')
    except Exception as e:
        say(f'Самолечение: блок 3.8.8-r2 повреждён ({e}) — не дописан.')
        return 0
    anchor = '\n\ndef main():\n'
    if anchor not in src_t:
        say('Самолечение: tests/run_tests.py изменён вручную (нет якоря '
            'def main) — тест 3.8.8-r2 не дописан.')
        return 0
    src_t = src_t.replace(anchor, '\n\n' + block + '\n\n\ndef main():\n', 1)
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан тест 3.8.8-r2 '
        '(dist-аудит: рантайм-.pyd CPython — не брак, наш .pyd — брак).')
    return n


# Новые файлы 3.8.9 (base64+zlib; каждый компилируется ПЕРЕД записью):
#   core/antitamper.py  — v2: свой дистрибутив больше НЕ бракуется на
#                         первом запуске (все свои корни, все формы путей,
#                         onefile-распаковка, рантайм-имена CPython/MSVC);
#   core/hwbind.py      — v2: режимы привязки adaptive/build/off;
#   core/firstrun.py    — привязка первого запуска «внутри себя» (блоб
#                         в хвосте exe, самопрошивка rename-and-replace,
#                         обновление манифеста SHA256SUMS.json);
#   core/selfdeploy.py  — само-установщик: --install-usb/--install-to/
#                         --selfcheck/--show-binding (визуализация,
#                         многопоточная сверка, защита флешки от записи).
NEW_FILES_B64_389 = {
    'core/antitamper.py': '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',
    'core/hwbind.py': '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',
    'core/firstrun.py': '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',
    'core/selfdeploy.py': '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',
}

# Блок тестов 3.8.9 (10 тестов: antitamper-2 ×3, firstrun ×4, режимы
# hwbind, selfdeploy ×2) — дописывается в tests/run_tests.py идемпотентно.
TESTS_389_BLOB = 'eNrNPH9z20Z2/+tT7MSTAeCQlETbqSvVd3UkucnU9mVi+3JTUeVAJCghJgEOAFpWbzxjy+fIqV377F6uM9c21+tM/7r+QcuWLVsiPeNPAH6FfJJ77+1isQuCFOkknWpiEgR23759v9/bh5xgxWKRnSqdLf31AhvsxPuDO4OdwQMWv4XL2/Fe3I+fx30Wv4q78dvB3cGd+E3cZabtRW5kt9pOwMpslm1urbtevQgT9uOX8UF8BBBmWcMNwijoeHAZOs1G3Wk3/W0LF5yZ+dvICaOZutNgUTUFVvW3vGrdDaNq4GwEThi6vmdaCzMM/j744IP4t3EPcDwowkc3PuI4shsJ9ncI3dcsfhEf0DZuAyrPAGmYEu+x+Bk8PRw8HNyP91n8n/G3cAeGdOM3g7sAaAemPGYm7eE5fsLvOwDosVWaIQTiPw2+hme9uEuAYZ1DAPgSbgga9WEhoA7Siih6doE5N52Udt/gbAZTXyF54R6MPmDxUxb/Mf4u/vf4f+N/g++nsMv/jr/F30WxbvwHuP8fDIHTzg9pxX1mLgO9mr5dDy32/e3fIQX6sCfYOlACMe0NHsCwZcdpLzUd2ysBOgXW3o42fe/U/Fyp3mwWaAlxi26wXy59ce3y1c8urcyfpiGSTAB8j1ZH6j4kdOI37N2fYUe9wT/Dgm+AQAe4Jdgiwe2ETlDMoN19d1hisMN9zr7BwwUGrOzHL4ALhzj5T0CC74AA/xp/N4KVKIHA0MFOabALsODqN0D82wBmn5atwN/PK5UiUX2HEMJRvuc03KaTRWjfQk4C02EpBH+EZFtkg11A6CUJlHPDbXJKIO9gEDGcM+clEDh3m8QR2GMf0eCK0YPPo8FdTrke7g3+wSSWpWApkXj6bgR+i9X8wGFuq+0HEUsVhp5HrTY7xyKn1cbtlVrX63httgPY7s1zRr1WtaNy1bD44GCb61PCn2rg+xHM98NS2442S1/5rmcCyAIzpHiJufgHt7KDJRScksiaOoXTPX8N8bAKv+bLp9RZYallX3fqYERMWHTEAz47fRg4RKFzbNX0Cvp6AKTAPMtiDT9gHnM9OSn9Mw1NWQxAUFMX5UbyM6suhrUmAZ+QMocaBOr5VuoRiAAIfl/oFkgVfj0jG9JFa8Rl7cOrK5c+/7CSEOlkgSwKSRY+lgzK7L9kt9uOVzeHt6NThINV2UbDLMsaCTBLjhEA9WEqwBN8qz3a6Ov4iFstJMQ3Yuf5eppv3Y5QmVD3SbfALHCjdLnjRtdtdRd2k5wLimkI4pGqUEnelqPzHsKcpt1ar9sLbJUkSWC5xj7KQDfTZTVlw7+wE7adWhYDcbfa8uudphOanOYF1LVCjpAe87du1zki51YVzQT9WksRa7ie3WxmkBuxbX13KZFCAB4pOwKdWyvI3yq/uSXtgntdvngRLXGewQSf/JS88jCfEwc7yhmQPggnJddFoz3OUiVGXTE5QLnxjFk102kFWsFam5ZNk7BH0Ha1TbYKzGR1C+wVTl0jOuPKsDD8nsnlZrjZiQDNoBUFjsMNrbvhgQepOkHgB+G5q0EHjObIMAwpVoWlW+HE0ZfwaX34d4ARDzoyYHjimZnwxfvgTs0bTrBuR25r9mzp1CxykDhKNmHwIAm3IHR029VkKEpFj5wztxHCxRfoolSpoIvnlhSDQLK2u1w61OHXLi9VKosEvmZ7vufW7CYjH/wEBiW4ood+AZEiYH+HYO6RdenhhhYZ0eaGHbhAr5AL6wuKlV9i/IB4QET0RoqiiKgfvjssUBiikAkw7AFRHqkL8zBOXxVVQ4tde/jxioYcUIy6Q8GnjEy4NHIkKICR8RH++BJCdX8r5PHqC9Q/wZzBw+niDiGlqr5oPDMNQfalhUrlZqWyzZ0LSrCh3ZoCWklAU8EY02FDQhAGN+Bj0w6cSqUhgOFz/f6EgBGLdtN2PfgC6VBwU+9ysdMNjJRCjVbLgGDGI6uY1BB8YtdAq1s1O3RM9QZecLRyQFkFViNwUog1lDT5ngatH4ARGrdkyYK8muHuI6FzUUpxd4yPkCE/JXjoWhKTQWE42qYeqSCq1bs/i6QRDMu7w5k0viVMr8G2wkqlA/gmcZaCOuenEm8OR4oK7cbDAgnR46WsP8mJSyeBmqEzD0wTBzRmmyMFf0ygojq25HLN4mGB4KRw3t3BvSQEpgSJkV0nU5eJDSlGlskh5pyQxv+BEuTfQoL8HeSI38qIWOb/Jgx9BBazq/ifuGuN2FM1tFtOFbKJIVnP8nNVyK+xpsHy/AngYRw/HuJIZxx04BpAegh33a5dDyO/PXlVRCNokYozj4mO2fBLZhaZZDjuC4+sYT97oyYQE3nPrJIXUVHjOD4RzEwusPQ5AZm9dOWXS8zMlRdUYnKBZAP2KKV6IRzlwVC8cWBxd0+YYBkFjMLv8UPSgadYfOfH5eUgWm/J33Nx7Q6JqzWdB53S2GBaPzz+fLu9bEd2pXLRB0cCogajjAQ8qmoo02FY7iM0SwZ8eWMSYfPYrDfLfbzXqQXROhh+NQs+3oYkSA5bEfqNe9bMyKb7FehAvsUlAtEOM/ZUWr7x8T2HPRaTmUni81F4iJhdV/WkTFpdb/rrsGLHq2N8oWh4MmIB40BU12eJM9sbPAaHhmVEoVnPSPxBjmdFNEw3IMgePKAi1Ct6RlK8J6pSL5LYVqg5obHecZt19v3XT/nPth2EDjMlchQ08xR8cM9aVPDaQyy6ZLR5bg5jvhZ1ObTJ8WuKUvfQHCxy4CGHiEbhFWHVlaUASvjukcrxWmYCAkvUz3A/cum4S2gc4DNhXJa+WKKYm1dZ9ilk5mWD1wrGGE1LYh3Q8o9kNXiXx+9i0mVI+o9T8YRZ9LQOigki92sDJMwxFkCNaqgpm1tuHX/ZBjvJPj4Nd6IQfs//1Zz4Qw3DG7ckRwBKArmUcsjEBTSZxGcQoNpBFG65EHPJSZ9c/MUn1Uvn/+6zJQtUoM4HOl599DChMyFW7taNS/+AVgNiuk4A0/2WeWa+rK2so0cSY9Lsj2gt0mFEd/QcEoShOfhbBBBCbndExaePArEHORFP9ESqdEASjX6wTwknmmcYu0DhB+aaGf6nqtFNjgEk1csjyJ4ytOXUXVvl6flPlpbny6dOG5KH01BJfJVp50OrTF8MSv7GoDcJPyQjiAtZxUud5xuZ7/Jsxw+CThsjzfXtyLGDwN7W2KsOWi3Oz62xfzzH5m5euHAsxQBcaIqZmD+EpJtTEHp1oXhqbaqJEw8mKyEHjzL2kIW73kYVa4j5pn5IsLMmnx98YORxSOWPXS7ufLCoLHPZx+MSsnNgdJP6ylbgRk6CBgWEqDB3hHL1Kac64LUDWkJzPjDmMYA8hE+hMgWsE9YTeNzc51p06Tji/cWsQmPEzo/LkjOmHq93dEm63uIBkazpJOiIwxq5d752n9C6S5+QJGKdhQ7gXue7TmTVNIb9+DOXRpB75IJRcP5hS05mTXwC88z8tuOZdHpnbK0bYMBD1tjUq7eNzRKx1Mwx1eW502eVEnzo/pMzp2Cx4UR4CxcYqkFKAVfZSyM1dZjA2a1nnJ1ugPKW1ESUb5/8Ha6MFUxtQ/MTboiP/RknwhS7Vb2X9Eb70nMIiZ3GyxSSsOOIMjY+EWMQysB6zHxH0Uk/PYWXFtfSiF5mOb4iJfzyyvlliCnmjYT05fcmfXmY9hNTrqyxqzwFu8qsKNj2N+K7KGT4IzY/Vz4tnJIaz90FO8MLO4fSoQuu8bj3SB4hpSaOYYMDMaEnEs4DYYH6gqtPlPggUwJINuPcdMMoxL0AdpIql1e+rF699Hn1yrULFz77lfUjlu2lR2nZntuA+9VOG8g9wqmQjUf5SsN0NId94Wtox0fc5QBVyJezK5+eL5/5+Mq1S1dKX4W+R75FUEhxAEmXxP8M/mVwnzc+7A3BQloS5dN5jCfSv6FGjB2qiu9Tmwk4HzDs2HJxKOjf49/oFwRDsCjEkxBeTRCMpASDC8IOObPnqdYtYkHRbWzzGhivP6kbeiKqiXQMkEE/KdDv8oMorIxM7jKGnrpe5GyAnm1P7FFa/39cCuqdlQcyBw/U/hJ8GNZki+F4BV2skUhalSgAl8KOKwzZDI/97Bwrj9yunWKQiZJP8Ipwnl50RX14CN3x6YHuAmvSBYrMIEW9tunUrjv1AmsH/nrTaYXaphWRzd1xMgkgU4mb69gTaeFIHeWxEfqbXd6MlNVPkHtjpGnnhiWlfRIFaP7gh20ELWm6meQqO0qskbL5RzalAktkYphrR6mGuc8rLfkBJVKWhAetm9muWYw7kz4/sEOrBnbMJGctO8z+mBYX0UBiHx1ltCIs36UA9w3VIZ/T8shJbjOlbbTUTjjMgN8St7vE3Dez8Gyf969x0eALk8GjKIRwh4GyAQqzCX4zaW8D+GLPdMaKc18v8oIr95KPZ5Uj/wx1KFmUIToHuEhH+3D1PNmG5gZE6kMxECLNZDNNn5/myHoNWXOQ5UOCBYI+jX32r2Mdb3NbTfmFICThzCi9bnC9vjVxgg7yuuEE7QAUo9rwziWdJQkg/VztukTv/wa7UcjN5SBHkc91KigZqsgbWA8FdGksCfn4GDUtS+hIGui54PnKwpiDrVuT8o+WLbAbfrPTcqqwAddupltk1UDF5P2YMMkSF+APq3zGaFJmDIVGzh8gqMZPI6Ic9UmRM3hkdofHaZQrPTR+aryyvqweuDcc7ofGCxc/zMchxrGAZv12NFuvwX98alpfxbAodDAYQkBWfkkQJAd8VBi5NTz0M1eNYhFIh03QxpruaCeY6XphBD6x2AnXf8DsyD+3DBj/6j1AhBDGehFKX42OsDiEC3YzzBbFePu4LIll3S5/rJ5opl3mQ77XrtvtCDgyS5HYrN9okOOl1jFyhTvkWW6zjY4d1BPH+1Q7aSAn2x3cU5ZCN9+jspNpGNYiA+psOJmOd0oLdlR3hD2aNR9IGfJTSFrTtKhyp4CGlSTahPARdfvsJgeMr6gd/b6oe5mZPZOj19r1+Z70ln3wx29FW5FI2iTz8PyGn/miVz0oqsdI5Os5UXhAET+DJPg2ee4+L3Dsi2ZvjVj84BYzOqW5XpSI+dkSP0rF7o0XsmpJXfMiUM2kiccdu3AhyX/GWaDKLR9dUiXO5IpuUI0gKwwHC8lZlqgPYP2R5CEHasJltT4W2jecOq0DhnHDiewoCkyOFyjIp19+8tnl5eqlXyyvgL5Q/ViZFdrNaMysK+cvXs2Z1bLD6+PWOn/l77VZWkqJx5qILPYb4wkpuh/TNBIpRaWW15DUmQbxFG/zC+sYc24aIOc4HL8IwJbjBnUdrqUniHwHJYVWsD1EUm9iPYbBfD8FfeIJTQEW5CGGLu/dQmIDNFGnQ1Ih0lzASYzT1MZtsE07HM3xzD7rTjNnrzP5ZEDmY0vAHAVn8x+PGIbcxmE2FWFPlWcmJZfgZ36SBRtT5FqIu76ZKfc+wf4d8B8TCEaK2DC6pFDToktqNhG6OHJidAUDU8RyqIuaPDV1Ub8noy6MnJy6XJBSxDKuPH3Rq7puB4oTTx/wKqQo6j2QuZ185UocJz7nvTVgir/GUQfcK/Yoa+SnUyLhTdoWYLm5wmVLS0QLdPsyv02LikMmzMrn5+Y+RJWmF4/2k5T5gHfREhI0QvGmAkLirngeCjhg9/AwenTqBiEAwKe3ptS26KFC86xSUjg4ztmlxFTdT3q3xIkB+FtqL4Dx/e+f6DlHZsq8mCPDVgMpoE8xzsxRNpKZeoZmjkdnFOSG22xSk1JmisuxqfkdL0Lk7xu8Z8nF9QMb8gBzfl5vNBKgQEKBTk7dpN+84YEuV+eoQ2dOuVOcp1vl06NFmV5JhBmiMDRCrLEhTbB1L/cogWRYdKqK9gRe1KFORbWkdOXT88XymY+FaNPyWBUOKd4Cd0QCt0cK8zDRIOyRhHirgJ13/4UvDPJ3KQ4pwuqrjTnZir95suRDrExrnSzVa56zxctVL2EXdC7LU7VFFjiNwAk3ZQlQnoEBIrui90aez2ZqizwEFrkg7abaiph5dRNPjD73/ebKTafWifzAkrQQgSqEuncGT5K+A6F19+jlyyR2RMXlisqTSuqJV3r1BnfTw4HudNp1fGE+rOfW5cOgll+XhwejXnRTB8MwHNxZNyz1zR0UA6yl6GnqQl6Lzqm5ubxIzKjDVErKqrI0j/PxO2945gCIxv76Vu5QwHb2Zqm9XadB+J03SkMdZY9G4/fxo0k8aTx+542nkKXU9DdoFH7f0gLbwGkWeLMNmBGiZ8kFlsqU85gzDWLLSQBSCttNF7N+6qkfebChH27IthfKB6kLexVgpYhVG/AvzFjY1ALg8sobholR1oUBZ29QW3I9l9ni+RCUlHsahCz/R00fZitVYCYazdk6bnzKVmVUQRuKJ0UK1bLWimiXe1h0usC8sScYCtSMBcsHOu0xxmm9r0DrMZZ2SzFulE8rLiPppz5ObvOkYcJTOT/adALD+jHJJGeimNnetjlKWEWjLV2KOT/JGXq6/JYbYK0y9fSpuLaTEPYFEP5w8IifpYmDinH/2wRs0hI+uKjHB4NveM1JOPyWDfyy+BnS7cF9+MdfdnyF/am8oMK0Ct+sWrGDH8gH4g936nBj098qKs1e6O9mFW7Vmi6Lf4dv3KvFJToHUnoG9AKHaPICl/8qdfskmLIs6HhhB0hPv6kwaDHzynYI1nblphslkcsz4dI1IKJxPylGcQoxXi7i0U+P2rvodQAtAhIZBNkLfKFpm4f7yCxkEjWEJm/R9eicCu7pMYGIBCTPUTWWl2YUrz6kXp+ufLGinbm3t1GzHK/mI9HPGZ2oUTxrWNQgY+oh9ciDqYqX+v2RJOXhOGp3RaqBAYS4PXiEFBsvkj0utYow47GxMR69VHBSBAMn6gSa0wKZMu1gI8xHcKwmyBrgSPlHEdGxFApQxYK3WJC7L6kMmduKSiRPtGqeyKyXl5KyFu/vTGwgbg0kYXmppD40rRJdVPFxTiFeeysChpQUtKng8nOjMPTgvdcr4MnFJKvCqPdaJPJxDTwiuAoRfDhuqcinldKxUy2YMhHW0+1Z3qJyeHJqwV0MPYKpsu81OdP4C/UkE2E='


def heal_new_files_389():
    """Этап 0a-6 (v3.8.9): записать/обновить модули рантайма 3.8.9.

    antitamper и hwbind ЗАМЕНЯЮТСЯ на v2 (маркер v3.8.9 в первых 4000
    символах; файлы 3.8.8 перезаписываются — это и есть лечение ложного
    отказа первого запуска), firstrun и selfdeploy пишутся новыми.
    Каждый файл компилируется ПЕРЕД записью — битой версии не бывает.
    Возвращает число записанных файлов.
    """
    written = 0
    for rel, blob in NEW_FILES_B64_389.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(blob)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.9 не читается ({e})!?')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.9 не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and 'v3.8.9' in cur[:4000]:
            continue
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (модуль 3.8.9: первый запуск/'
            'само-установщик).')
    if not written:
        say('Самолечение: модули 3.8.9 уже на месте.')
    return written


def heal_tests_389():
    """Этап 0a-7 (v3.8.9): дописать блок тестов 3.8.9 в tests/run_tests.py.

    Вставка перед def main() (маркер «# --- 3.8.9: тесты первого запуска»
    — идемпотентность); блок компилируется перед записью. Возвращает
    число дописанных тестов (0 — уже на месте/не применился).
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.9 '
            'не дописан.')
        return 0
    if '# --- 3.8.9: тесты первого запуска' in src_t:
        return 0
    try:
        block = zlib.decompress(base64.b64decode(TESTS_389_BLOB)).decode('utf-8')
        compile(block, 'tests_389', 'exec')
    except Exception as e:
        say(f'Самолечение: блок тестов 3.8.9 повреждён ({e}) — не дописан.')
        return 0
    anchor = '\n\ndef main():\n'
    if anchor not in src_t:
        say('Самолечение: tests/run_tests.py изменён вручную (нет якоря '
            'def main) — блок 3.8.9 не дописан.')
        return 0
    src_t = src_t.replace(anchor, '\n\n' + block + '\n\n\ndef main():\n', 1)
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.9 ({n} тестов: '
        'анти-тампер-2, firstrun, режимы hwbind, selfdeploy).')
    return n


# Новые файлы 3.8.10 (base64+zlib; каждый компилируется ПЕРЕД записью):
#   core/antitamper.py    — v3: нормализация bad-корней — на Windows
#                           (normcase опускает регистр) чужая DLL из
#                           user-каталога больше не ускользает (ложное
#                           отрицание v3.8.9: падали 2 теста анти-тампера);
#   modules/diskverify.py — НОВЫЙ M95: сверка всего диска (зашифрованный
#                           снимок AES-256-GCM + отчёт «новые/изменённые/
#                           пропавшие», --disk-deep — SHA-256) и полный
#                           снимок данных машины --sysdata (локально).
NEW_FILES_B64_3810 = {
    'core/antitamper.py': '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',
    'modules/diskverify.py': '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',
}

# Блок тестов 3.8.10 (6 тестов: анти-тампер-3 normcase, M95 diskverify —
# снимок/сверка/реестр/снимок данных/CLI).
TESTS_3810_BLOB = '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'


NEW_FILES_B64_3811 = {
    'core/fullcheck.py':
        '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',
    'core/elevate.py':
        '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',
    'core/selfguard.py':
        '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',
    'core/firstrun.py':
        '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',
    'modules/diskverify.py':
        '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',
    'modules/__init__.py':
        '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',
}

TESTS_3811_BLOB = 'eNrNPH9v3EZ2/+tTzDl/kER2V9IqSnzrqqgtK5cAlp2LnLSFLBDULlfiaZfcklzJOkGAJV/OudqIk2uKXlvk3CS9/nMFqiheW7F+BMgn4H6FfJJ7780MOUNSq3Uuh55gSPwx896bN+/3PPoVVq1W2Uztcm16usGG+8lguDfcHz5kybfJWXKcnMLvb+BmeA8uDuHtveRFcsTg33APrg5gwJF4x68fM/hzwJJDeD8YfsCG98Xr0+FjuK0qPxMTfxe7UTzRctssttteGMVh37dD12kFfmfbjryO68em1Zhg8HPp0qXkCRFwOHyIND0HjN8CeKBD4ARi4e4IVwGkD9h3f4RLWMXwEZB6xoYP6A1QmQy+O2bf3/sUF3w0/BAe4Hxzk/PBqk0QxuRzmHyWfDX8jZwFEJOnAO8x58gRkPIY6ECODH+FKAEWsSeljRAAViZuDoijh8mL4X0Gw38z/IQBoIPkOS2Bo6XJMG0P1olsHSQnMOekuD6zWvX8KHY6nWo/WrVgTcmXySfJfyUfJ58lv4dNQrCHBOUM6D5oIMo9mHqEjz9ESMNHHOdX8BSWijgGxLDnsEhTxzh8RLQBO46Q8OSUwdt9hd7kyKow14/6ocu304b9ZET98fCBXB6XpackXs9weQCDePAVghver7HkiSZusLNf0+UJjgVED5BXsJgzYOO94X2AIveHpPYpDkR5w+HAxceE1wT6cDPv0R6cchkStACMF0DFqwzePaWt28fNRTTFvT7Acd+mQn+cZ0AUt4J+LNZKdIMe4FDUK76hnKyalGv663V7QRizZuDH7t24463S03YYdOFZ6Mr3Uk0qbH1r1fNbNGq132ZzzAtqS3Ho+Wtv3zIteg6q1IEXOwaA+aXrG410eo0/qTDDveuqz+HW7jnxeoUAyB8DlVIdhvc24gd0AKTdU1/aXae57vkoBP6aG/aApjgHbyv0Yg0vPVAgtjxnTX2P934QxV4ThSoHrRu0EBjnSE0AsfHpLueivmpgScfprracBrsd9l19iGSAMig05ht3rvZ60Z3rrtub77gODTP0iSpL0skMQc3dDHy3wfC3PkVfVDbJCdc2xaQ3nU6Um1XGXoVa4813Zi5PT+eo0/irk1dhLSd2BCrGXmEFtR9pSAlPCetVkpyW04u9TcGyONxupBu45QGvM6kHNra80G3GNtcjE2TbamjbHboRwM42LGdwhOzjjxNFLugMTvCijP/KK4BeW3PjTafTd02Lzc0xw6iwOxq+tiH0+EdyPATtAdoDaf328o6mwXZ0yn4S7soN9cHeK/wryjZq/bJU+ZXiQEXC+VCU5ZJxOYHmY8kQlAw+RygFLb2yKXmR5GO5ZSgZXlAWPp4MRTa8XBD5UDITfGgUNuFx0HN9M4hqyI3aLwLPN99aeHcBrA9aXAPtmkTe2zbItzUDBDtn9ON29bJhEY+EwAmJMjJfhqJR4u3I9rPk04sDCYP5Qcw8H8kFVL2O03RN446PpDHA3gm23NC0VIE1isIkiODO8RAlE25PQYA/KotKckEFRXIQpYhgJTlkKk8m9BjO7bibDuyps+l4HWfV63jxthK/idc1/tcLfDmwA4aOwoRnSAijCAXWccADHwyVKBoFah/woIUv6QC9aTFs+xIDAu7KTzC0o0gPDT2GOQOMibgG3yOtPbjCbgcbrr8gibq93XNveF2QwhZEQCkUCsj2ESvnoIybCCDn7EPYtQGPgi1CqiJi712dZygIBOY+GoHk9AqjrXqIIY2ISITdeM7Di9QEIzgy0Fc4YojT2N+DkAdbEb1D48ZMiE9PKdikMOaYkD1CHEjEAB6ifSIOfndsgQz+jrb/jCKqIx66ahHU8CMurohCjd5Gh2bCKh4PP0I9wFX9PvkccwYIS3+X/Afc/QtI/8d8EYQQM4nnWXSEvKqqzNNDpUJQJASLXgYbFba1vg3aPULcTC+ynVbX8+22P6fGApoqBxvoNkhyHL8FqnWfSxbPkR4ZqJmAqsJMgdT6MymgDdZjm9E/MUquHYPEqmDqI1cBvP2rpXz6ZUD0nabdCzpec3uMXeTBDTEgVVpuQtj5Op4c/HmcKtDhMxPpqwh+kdZaedhem4FP8p2uy34C8YgfG4182MLXhLPBE0iVG1SlQdDMzKm4fqSsmBRPtwpouA7yBr3d73Sa625zw44gJIPFRYo5T182smpBmi9pNoKKAWApznjSjTcvhr8GjlMlQYx8ihYIdL9gz59IUz9ZyMQgAuMujDB+Q9bscHh/EoAPhPnbzxgwCX/4ggEU2t0P0NZlSe3+JBJBhY2jSY77RKSHwiPBJKp3HKSGEbk5INqFAccc9sHwk+E+2Pajcc2rWWJGz6ShL5hS6wrRMvxAJLOpn09xwxzyP1/A8P9M/hdtLl8mJv2/Ugo2SPQJz4+vLixV67OvV382v2hBzhP0/VYV0ske4OKMIscB1FYIEeXeDymn/YYKR/BgD8sBRLDgI0maTIVB3kR+DYu8wKKnskWvXX/TbjsbLuWyLXe1vwYhJiR8plCj5RVQIiOiqK3BpuB60w1bXhM0B6z2A7kPRtG6GJtdGLNjgE1b64PcG9KUAThvDULtCJ4sr8DtOoSedhS04y2HsCyv7JaAi8DCrAZ3CWbUj3qgNW7rHKBl80O3G1BivJNdls7dFQl+D1MhyawaXtl0aaawQ29tPY7mskH8gdToH8OcpxZPhSEsnXFhEGRYVoZKBO4KuTKUl/RqVMmXnt8OVOQ7Rg+yPhdtJxN0iCKB0Wti+Ly+5eG+GFevTde/v/c/Rm4zQH68tuJX2Gq2IMwEEJiKL8twlbVACuSuQTqzrawmfZauJ48KEM2QSCuQQAEUGHDnhYHfheWlUBwQje1fajRJrVHgtLxoQxUFuk9hhEEAcqFAWJa5kbMa4V/MlSK3Z60oIIET/Y6rAhVPMtJQuuZeOkII3TUPEo3tueUdg0BIVditsOwJ7sku8GpCy/d7kHMGYdeJjRXK6VvNakrfpCiNqIOlueCjVYuRe8+TR8oo4bF0iuK5gBi5sRlZ7G/RWHFdQ4ETkoqXqQzgjbKZxnnsMVa3ewDcoLoY7JjBxRm5bOxqqJclxpVlwaIVPfrRRjQdX+ZsfFxaDsvgSbpXiAte2wN7tqJFlPognmQTH/WqTwYyWz+MDzaK4LQBtGmEFGDO5EBxduTA5MZITsGoOIDElkOqS2TKa8zmt/nr6Twb+A4QF5pxEEZ82DLf+VcoiMHwBcNGlgUXVKcuRC2fJf9a8Krs+1//Nh8KQTpHThNcKcQDotS26rQ0m88pK5pHVH/x8EexHdIy72RyoPim2CFfZdDaks+TP0Dk8Slke1/A9f+p1jUziju4aal57oUBOJCucG+aPsOK8yqq8sWgnRSDxN5U8F5uTWngA1eD0jBKjX0qWsBGkRhBSCOhXsfxqHRJkc5wvzyaaYbbvdgNK1jnjOKIF0G76Lpjt9trex231t1o4bUJbqvt3Z0Di2W3m7ZhFQumusePnE3Xdn2OoWWCWaowraIFeLCQlZl8MIpWoUQqp3gRUmP2sgGrnWBVlsoQUriql73UfdLsbFq8QggYB4wKGtXINQ0Vj/Vg0shocpobQNMvosCvdQKnFZmCw7WWS1c2rUKzpkB7G2JHt9fE+n1GZqOxw3el9v7Cu0tv37q5C+sDMGDGTFnmK64UCBjtYoRM4rBznUt5QTda78depxZ249B1+fZB4AfSZLthCMI9xzPc8xK1LA8FSepHTodqvUralp1h9LYbIpSnE0iKzdCMPcWNwNxq1CHwoCLSyBeMMsivSYvA4InEbrzT1Cd64UwWKylJ5ZShwnHd5NljvqI6/AhzMMrrngGAEzXfKBbSMNU6E7SeUqI1yE4DT0Xh9p6a9w2Sb845WeWEcFgnycnw4ZWsRHakMDYZTNIKSpJyGMe5DgQ8108HFR0P/Pyuuq30TJMXSQspdzmylLmvjp2yV1AmXmAGSmcWj5U1SpeGBdryRBwzVaxnHyRfsyrpR5WWhAw+AFPwIZ7f0mHrc8yrgdpBllfP33i79Ig0FWDQRnZ9fpx6virz4xbyL9EZhmn8RWT0XPm8pJT8L6jrV4t6B4yjmOElBRzlWy/z546ocEu0KM4YLZ2mE65FllG2jrzBIRsyvtVhZorZylF0bg3hjp/lFHE/9BXVana8EbTqIkuUjie3gjIADFJ5fb622vc6LTDEYYTnNTW6sPG1uawhMVY0EcQRSk6vx7cvD7yCK8Kz3iq6R7z9h8adO+0mxQRjYSavRu8QDHlZcmoKnHHqOeA4WduncqihVyOUTEl9VMiai6mSURLZEjQtPE5TqBGAcvmrIcInO2UiGQYQdVxZyfwyhcBpeqiGT0D6DKtQ3G1CPEDl4zUXouo4zCQeQhjfsvB3zv1Hbqe91nfClr3ZtSEadf0WKKHSOfUxmAAQ1yrFrvfIL+D50BHFxtxwUFlzjwLleyLaTX14g7213XPD6vuT8++8N7kIektmrqRoKby9GF5FDyKqz6b0ImCi3vfCuO902CI/NP7uGBaFhjF1RVjAhXl7vArPUjDgv3++sPge4ZBAgCSYvohHRmAIqd9mT7beYOcT1p1vvj1PdoXdeu/tKq97g2PCLIs8KCI4SqcgV8642eFudupyY2qqUX9DorwW3EXPJiM58qAnPMkgvmEzAEA85WdwacEdjTTYuLJztyxmKT17Kzpo9ZSZjszKCsUXFFlTqamwLc8P3TWn56V9QzaVW9PntQ13GyTLk+nLK2zaKtllCCjlLsOD++isZCzAWx3UvgjqCrxPMcORssUTvC2kiFhpWwGKg63XX5ubarAINKRnQWLbirCXxDRywlWWQ/G6abp+iPdjbDnZ7JpYadvZrbCu07R9yAHSjJgOWybGKltRC+NcRqrfwKJhsSult5zVnVe4afW3TUNwlXskspURXvKKk6gBY8EbHpRnEOfwTuyq2L66NabGTYxmmFajHINz5/AHtVrVaAOPwXxyLu+EQdONoiC86XRd3uFmMBcLWpKrF3G0uMKxmfsKm7G4bdGMRrnBAIuZWQgmrYY18QNFburu1OWpqfobV6/NX1948yLhGy14F7Eobz5Ll8e5Nk4NdxzGvmaNMKHioLBoRof7FX4S9zXmFXSVVnTSc04KICGw/eGcv3r12rX5+evXFxbe/MtwXqvK6lzihUXOqvP8PD8dggdRhCU8xdV/yXs/sEFXxP2UygGLYF/fvf7O5NLSW9ynnFeyVE5Ehw8Libxgn05AAyEz82duvLQdxW530QU9bUZsadF+d2Hx1u2FpYUlLK7gjlNLbPK8xOVhqzP1JXX5dBvCnQpDek34Zc/funlzYf42gME12Ldv/yMdv+bbgI8snoiPFi5ifo3J2qcSPWoJr2zQEyfWQBtf+LiudZQE5vYwW7TWzFARlrUoTeKEcKVEhJanVmpR7ISx8ImwO4aifOMRlJ3xFCnLHecQiYa+SVgOnq7VazO119gs/LDZ2uu1N2qXWb1uXLQaskkAbmw7/YNZLCrYF/J4TH0laYB4XSOmRMhyTYMCDS6RZtPZhBtT6J8RIQ+V+K1yJLyrpa2lMi3y7Jxg3x9hLPLNIJDTgNe1eS4UbLqhs+aqhufzsg9CEOuoD0JuTE/eqE/emCmYmcWfzlJ9q7SNJO3TOMDIf7Y+uTh7GRKM1GzBc+5BJDI0L4/YdNapIps1RGc+NxiivwvpvTFNha9jakocaO4lWwG6mOIZwsEVdJ/HAO2rLB/Ivp0RedY+lTuGewKzAvKEmRGezOFJWoMziLWdKK4wYBNWsNnSW1exVQNzkHzShgsbZN+RHPLPErDcI0qAN6aZ+eri62+wq9eXgHeXZxhVND6gct5Dq8SuiXxYmjZMn/mZtW76aquhA+IrRt1YeH/hhn3t1s33lmhYZxqbN7rgAvEkD/W5S2cD21yszGmLH2R26qPH1eW4mdHjZiztYBTQ/w3Chl8zeBYx1s5ScRQLPR/K7igZ2kBczasXIHuohyB+9OensyX5vBgMJKBWy7u6dgdEwWV+5poboxSY8MpaNmhh4nSSD6fxzQ6MZvbVXi/DjOr437gGzLMoCR7Imm22bjrr0hvVdXVB+aH33/J5dDpjEshT3iZHp5SpsFo1KTe0Q0gubNKUug+Z8NTSaSbSblq8+x4FnfMZn9YkkOkfA0j9xwAy81JAUF2NC2dQG2AOqfQMoKrkFhSFWp7mTtIA7S15V9GUT7fh4Av60pCHLvZxN+N+qJnxJ2C4TmljRVj2EZvFqvK/ZcaVuvZOqOh9JDol0dB9/d0x2lDxjdUVNDW8dlFqcosnRBqGw/Q0QZy8HqrqedRgvTCIeYXOXg09WF3pKQpMw48KnX4c2O1OsJU11UnPg316VB0bSIkW336d8XovZwFVVUBP0BZwZ0qpx1Oa9QyJRgUTnAPos2ln435W30ECvxKZojFrXFGmsGkegv8zRMGHeBDAizpPqIHvs+SPyb9jRecPyW+Tj5MvCLfqVajgU+Ye/z8PUIxZi40jNYZ25GEoPFEEsPAZgnynacslr82a64HX5GXpWaNxKQdc7siBvhslCLDmHDpNbGAxc0cN01Yq2+UbZJQuZzptvC3sc7mK5CwBeBd1JYpwnso0RflEt0wcmAlAcotBw5DXJVMi4nam8NrpQY5LZuScQ57n6rbz0HO0PjMzj0QnMy2KX5+vFUbmjFyB3My65V81ONNQkV/kE1+tPKmGrfLT4fIvvEoamAs57kPsNy/2Bx/QYxNbTaPJZhRG0SQlEJZW/1VKw3yTFTvDFyqy3n08ktXaljOzeFR6xkeNxaJ+XCCO8UIQfUGiHHnxEjn/8iR/7MwL+0IEaAWnUuILscU4n8OeY8BEXaLN7NUg6JpKCAYhKaRst5YWsHXCNISiaGQeGNbEyK9oX+4LRXjCj+UKUsjb9evjFJFJAmxsqupHSk/rqgM5JZa0IbO+a7xMM2XuiGodS0iCQOrjojbKcQCSVNoYuih0Kd3W1F3zg0lDS4O1XhfbwHZ2x6KI18MKvAKv72OlOGswo4bf1+qv1fU0HzZMi621KNFInkGetsddBuqNZtgonSYDSEBo10QBw6DeNEq88Ehb/WRIHVsghPh7TquQpAnXkEGi9euQjJy1xaMWdoPP0b8rreTuxxJ4TUV00a+PlH1IWzTJJnUdS1YUseOT9G2nZ3rwUWaOJNPqKf8rdPsyE8UGvfxEsU9i4nntW50APJ2N//9F2Zc2Rc9D+dwLquE8QoTk0AbkjbBn5QMRFYss8FBETmnvhwwdMp8lDfC4X8imrRRjBIaYOq86vu+2ePbcDztcvv6JiuJY0AqaG25ca8Kk2LVBBv3sEH49jnvYsIGd0sUsW8BVo722kfFChsiCF/Qha/b90g6fvYslr4k/AT9H85U='


def heal_new_files_3810():
    """Этап 0a-8 (v3.8.10): записать/обновить модули 3.8.10.

    antitamper ЗАМЕНЯЕТСЯ на v3 (нормализация bad-корней — лечение
    ложного отрицания на Windows: там падали 2 теста анти-тампера),
    diskverify (M95, сверка всего диска) пишется новым. Маркер v3.8.10
    в первых 4000 символах — файлы 3.8.9+ не даунгрейдятся. Каждый файл
    компилируется ПЕРЕД записью. Возвращает число записанных файлов.
    """
    written = 0
    for rel, blob in NEW_FILES_B64_3810.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(blob)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.10 не читается ({e})!?')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.10 не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and ('v3.8.10' in cur[:4000]
                    or 'v3.8.11' in cur[:4000]):
            continue
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (модуль 3.8.10: анти-тампер-3/'
            'сверка всего диска M95).')
    if not written:
        say('Самолечение: модули 3.8.10 уже на месте.')
    return written


def heal_tests_3810():
    """Этап 0a-9 (v3.8.10): дописать блок тестов 3.8.10 в tests/run_tests.py.

    Вставка перед def main() (маркер «# --- 3.8.10: тесты сверки диска и
    снимка данных» — идемпотентность); блок компилируется перед записью.
    Возвращает число дописанных тестов (0 — уже на месте/не применился).
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.10 '
            'не дописан.')
        return 0
    if '# --- 3.8.10: тесты сверки диска и снимка данных' in src_t:
        return 0
    try:
        block = zlib.decompress(base64.b64decode(TESTS_3810_BLOB)).decode('utf-8')
        compile(block, 'tests_3810', 'exec')
    except Exception as e:
        say(f'Самолечение: блок тестов 3.8.10 повреждён ({e}) — не дописан.')
        return 0
    anchor = '\n\ndef main():\n'
    if anchor not in src_t:
        say('Самолечение: tests/run_tests.py изменён вручную (нет якоря '
            'def main) — блок 3.8.10 не дописан.')
        return 0
    src_t = src_t.replace(anchor, '\n\n' + block + '\n\n\ndef main():\n', 1)
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.10 ({n} тестов: '
        'анти-тампер-3, M95 diskverify).')
    return n


def heal_registry_tail_3810():
    """Этап 0a-10 (v3.8.10): хвост реестра в тесте M93/M94 — +M95.

    Тест t_M93_M94_registered приходит БЛОКОМ 3.8.8 (heal_tests_388),
    т.е. ПОСЛЕ heal_sources: запись в таблице самолечения не могла его
    патчить на свежем дереве. Правка выполняется здесь — после всех
    блобов; на дереве 3.8.9+, где тест уже в файле, правится так же.
    Идемпотентно (маркер «[-3:] == ['M93', 'M94', 'M95']»). Возвращает
    1 при правке, 0 — уже на месте/не применилась.
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    old = "    assert [m['id'] for m in MODULES][-2:] == ['M93', 'M94']"
    new = "    assert [m['id'] for m in MODULES][-3:] == ['M93', 'M94', 'M95']"
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — хвост '
            'реестра 3.8.10 не дописан.')
        return 0
    if "[-3:] == ['M93', 'M94', 'M95']" in src_t:
        return 0
    if old not in src_t:
        return 0
    try:
        compile(src_t.replace(old, new, 1), 'tests_tail_3810', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: хвост реестра 3.8.10 не компилируется ({e}) — '
            'не применён.')
        return 0
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t.replace(old, new, 1))
    say('Самолечение: tests/run_tests.py — хвост реестра M93/M94/M95 '
        '(3.8.10).')
    return 1



def heal_new_files_3811():
    """Этап 0a-11 (v3.8.11): записать/обновить модули полной проверки.

    fullcheck — НОВЫЙ модуль ПОЛНОЙ ПРОВЕРКИ ВСЕГО (права, привязка к
    устройству, целостность, среда, диски, модули — то, что происходит
    при отказе UAC и по --full-check); elevate (elevation_available —
    можно ли самому получить права), selfguard (анти-виртуализация
    Hyper-V/CPU/MAC + удалённый сеанс RDP/SSH), firstrun (носитель
    «только чтение» — молча, без сообщения), diskverify (M95 на всех
    уровнях, глубина по уровню) и реестр модулей (M52/M58/M95 — уровень
    1: сверка и защита на L1/L2/L3) ЗАМЕНЯЮТСЯ ЦЕЛИКОМ. Маркер v3.8.11
    в первых 4000 символах — файлы не даунгрейдятся; каждый файл
    компилируется ПЕРЕД записью. Возвращает число записанных файлов.
    """
    written = 0
    for rel, blob in NEW_FILES_B64_3811.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(blob)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.11 не читается ({e})!?')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.11 не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and 'v3.8.11' in cur[:4000]:
            continue
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (модуль 3.8.11: полная проверка/'
            'уровни L1-L3).')
    if not written:
        say('Самолечение: модули 3.8.11 уже на месте.')
    return written


def heal_tests_3811():
    """Этап 0a-12 (v3.8.11): дописать блок тестов 3.8.11 в tests/run_tests.py.

    Вставка перед def main() (маркер «# --- 3.8.11: тесты полной проверки» —
    идемпотентность); блок компилируется перед записью, файл после вставки —
    тоже. Возвращает число дописанных тестов (0 — уже на месте/не применился).
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.11 '
            'не дописан.')
        return 0
    if '# --- 3.8.11: тесты полной проверки' in src_t:
        return 0
    try:
        block = zlib.decompress(base64.b64decode(TESTS_3811_BLOB)).decode('utf-8')
        compile(block, 'tests_3811', 'exec')
    except Exception as e:
        say(f'Самолечение: блок тестов 3.8.11 повреждён ({e}) — не дописан.')
        return 0
    anchor = 'def main():'
    if src_t.count(anchor) != 1:
        say('Самолечение: tests/run_tests.py изменён вручную (якорь def main '
            'не уникален) — блок 3.8.11 не дописан.')
        return 0
    src_t = src_t.replace(anchor, block + anchor, 1)
    try:
        compile(src_t, 'tests_3811_full', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: файл тестов после блока 3.8.11 не компилируется '
            f'({e}) — не дописан.')
        return 0
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.11 ({n} тестов: '
        'полная проверка fullcheck, уровни L1/L2/L3, меню, тишина firstrun).')
    return n



# Новые файлы 3.8.12 (base64+zlib; компилируется ПЕРЕД записью — см.
# heal_new_files_3812; selfguard 3.11 → 3.8.12: герметичный детектор ВМ).
NEW_FILES_B64_3812 = {
    'core/selfguard.py':
        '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',
}


def heal_new_files_3812():
    """Этап 0a-13 (v3.8.12): записать герметичный детектор ВМ.

    core/selfguard.py ЗАМЕНЯЕТСЯ ЦЕЛИКОМ: detect_vm получает подменяемые
    key_exists/file_probe — ключ Hyper-V-гостя, службы vmic*, гостевые
    драйверы и пути ПО виртуализации больше не читаются напрямую, шаг
    «чистая машина» теста не зависит от машины прогона (провал 3.8.11 на
    Hyper-V-госте устранён); реальное поведение детектора не изменилось.
    Маркер v3.8.12 в первых 4000 символах — файл не даунгрейдится
    (маркер v3.8.11 в шапке сохранён — блок 3.8.12 его не перетирает);
    файл компилируется ПЕРЕД записью. Возвращает число записанных файлов.
    """
    written = 0
    for rel, blob in NEW_FILES_B64_3812.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(blob)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.12 не читается ({e})!?')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.12 не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and 'v3.8.12' in cur[:4000]:
            continue
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (модуль 3.8.12: герметичный '
            'детектор ВМ — все источники подменяемы).')
    if not written:
        say('Самолечение: модули 3.8.12 уже на месте.')
    return written


def heal_vm_test_3812():
    """Этап 0a-14 (v3.8.12): герметичный тест детектора ВМ в tests/run_tests.py.

    Тест t_selfguard_vm_extended из блока 3.8.11 подменял только часть
    источников (reg_read/env/mac_node), а ключ Hyper-V-гостя и службы
    vmic* читались из РЕАЛЬНОЙ машины: на Hyper-V-госте шаг «чистая
    машина» ловил настоящие сигналы и тест падал (AssertionError на
    rep['is_guest'] is False). Функция заменяет тест на герметичную
    версию 3.8.12 — подменяются ВСЕ источники (key_exists/file_probe).
    Вызывается ПОСЛЕ heal_tests_3811, поэтому работает и на дереве
    пользователя (тест уже дописан блоком 3.8.11), и на свежем дереве
    (блок 3.8.11 только что дописан). Возвращает 1 при замене, 0 — иначе.
    """
    old_test = r'''def t_selfguard_vm_extended():
    """Анти-виртуализация расширена (v3.8.11): Hyper-V/CPU/MAC — герметично.

    Hyper-V-гость (ключ «Virtual Machine»), имя процессора гостя (QEMU
    Virtual CPU), MAC-адрес первого NIC по OUI-префиксам гипервизоров
    (08:00:27 VirtualBox); чистая машина сигналов не даёт. Источники
    подменяются — проверка работает на любой ОС.
    """
    from core import selfguard, winregapi
    real_ke = winregapi.key_exists
    # 1) Hyper-V-гость: ключ существует только внутри гостя
    winregapi.key_exists = lambda p, wow64=0: str(p).endswith('Virtual Machine')
    try:
        rep = selfguard.detect_vm(env={}, mac_node=lambda: None,
                                  reg_read=lambda p, n: '')
        assert rep['is_guest'] and any('Hyper-V' in s for s in rep['signals']), rep
    finally:
        winregapi.key_exists = real_ke
    # 2) имя процессора гостя
    rep = selfguard.detect_vm(
        env={}, mac_node=lambda: None,
        reg_read=lambda p, n: 'QEMU Virtual CPU' if n == 'ProcessorNameString' else '')
    assert rep['is_guest'] and any('процессор' in s for s in rep['signals']), rep
    # 3) MAC-префикс гипервизора (VirtualBox 08:00:27)
    rep = selfguard.detect_vm(env={}, mac_node=lambda: 0x080027ABCDEF,
                              reg_read=lambda p, n: '')
    assert rep['is_guest'] and any('MAC-адрес гипервизора' in s
                                   for s in rep['signals']), rep
    # 4) чистая машина — сигналов нет, согласованность полей
    rep = selfguard.detect_vm(env={}, mac_node=lambda: 0xAABBCCDDEEFF,
                              reg_read=lambda p, n: '')
    assert rep['is_guest'] is False and rep['signals'] == [], rep'''
    new_test = r'''def t_selfguard_vm_extended():
    """Анти-виртуализация расширена (v3.8.11): Hyper-V/CPU/MAC — герметично.

    Hyper-V-гость (ключ «Virtual Machine»), имя процессора гостя (QEMU
    Virtual CPU), MAC-адрес первого NIC по OUI-префиксам гипервизоров
    (08:00:27 VirtualBox); чистая машина сигналов не даёт. Источники
    подменяются — проверка работает на любой ОС.

    v3.8.12: подменяются ВСЕ источники (key_exists/file_probe — ключ
    Hyper-V, службы vmic*, гостевые драйверы, пути ПО виртуализации):
    тест одинаков на физической машине, в гостевой ВМ и на хосте с ПО
    виртуализации (провал v3.8.11 на Hyper-V-госте устранён).
    """
    from core import selfguard

    def probe(**over):
        kw = dict(env={}, mac_node=lambda: 0xAABBCCDDEEFF,
                  reg_read=lambda p, n: '',
                  key_exists=lambda p, **_: False,
                  file_probe=lambda p, kind='isfile': False)
        kw.update(over)
        return selfguard.detect_vm(**kw)

    # 1) Hyper-V-гость: ключ существует только внутри гостя
    rep = probe(key_exists=lambda p, **_: str(p).endswith('Virtual Machine'))
    assert rep['is_guest'] and any('Hyper-V' in s for s in rep['signals']), rep
    # 2) имя процессора гостя
    rep = probe(reg_read=lambda p, n: 'QEMU Virtual CPU'
                if n == 'ProcessorNameString' else '')
    assert rep['is_guest'] and any('процессор' in s for s in rep['signals']), rep
    # 3) MAC-префикс гипервизора (VirtualBox 08:00:27)
    rep = probe(mac_node=lambda: 0x080027ABCDEF)
    assert rep['is_guest'] and any('MAC-адрес гипервизора' in s
                                   for s in rep['signals']), rep
    # 4) v3.8.12: гостевые службы (vmic*) и драйверы — тоже подмена
    rep = probe(key_exists=lambda p, **_: 'vmic' in str(p).lower())
    assert rep['is_guest'] and any('гостевая служба' in s
                                   for s in rep['signals']), rep
    rep = probe(file_probe=lambda p, kind='isfile':
                kind == 'isfile' and 'vbox' in str(p).lower())
    assert rep['is_guest'] and any('гостевой драйвер' in s
                                   for s in rep['signals']), rep
    # 5) чистая машина — сигналов нет, согласованность полей
    rep = probe()
    assert rep['is_guest'] is False and rep['signals'] == [] \
        and rep['host_software'] == [], rep'''
    marker = 'v3.8.12: подменяются ВСЕ источники'
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — тест ВМ '
            '3.8.12 не заменён.')
        return 0
    if marker in src_t:
        return 0
    if old_test not in src_t:
        say('Самолечение: t_selfguard_vm_extended не найден (файл правлен '
            'вручную) — замена 3.8.12 не применилась; проверка остаётся '
            'тестам ЭТАПА 0b.')
        return 0
    src_t = src_t.replace(old_test, new_test, 1)
    try:
        compile(src_t, 'tests_vm_3812', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: файл тестов после замены 3.8.12 не компилируется '
            f'({e}) — замена отменена.')
        return 0
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    say('Самолечение: t_selfguard_vm_extended — герметичная версия 3.8.12 '
        '(все источники ВМ подменяются; тест одинаков на физике, в '
        'гостевой ВМ и на хосте с ПО виртуализации).')
    return 1


# ─── ЭТАП 0a+ (v3.8.13): тихий запуск, самосборка, умные дубликаты ─────────
#
# v3.8.13: весь апгрейд 3.8.13 перенесён ИЗ отдельного установщика СЮДА —
# один BUILD.py, без лишних файлов. Что входит:
#   core/selflog.py    — скрытый лог самосборки: стартовая зона (распаковка
#                       контейнера ядра, среда, права, привязка, диски,
#                       модули) молчит, весь след — во временный лог, который
#                       ВСЕГДА стирается (zero-trace);
#   core/pathindex.py  — умные адреса и индексы: канонизация путей, классы
#                       корней, вложенность, перекрытие содержимого;
#   core/diskan.py     — умные дубликаты: одноимённые папки в разных корнях
#                       Windows — НОРМАЛЬНАЯ раскладка, а не «дубликат
#                       установки»; дубликат = совпадающее содержимое;
#                       + краткие тексты проблем без скобок;
#   DeepClean.py       — тихий запуск: страж среды молчит, стартовая полная
#                       проверка — в скрытый лог, краткое меню без скобок;
#   core/fullcheck.py  — стартовая полная проверка обёрнута в скрытый лог
#                       самосборки (фикс 3.8.13-r2: якорь — РЕАЛЬНОЕ имя
#                       функции on_elevation_refused; прежняя маска startup*
#                       на реальном дереве 3.8.11+ не находилась);
#   consts/README/тесты — версия 3.8.13, LEVELS без скобок, раздел README и
#                       блок из 19 герметичных тестов (итого 289).
# Идемпотентность: маркер «уже применено» → пропуск; якорь не найден — честное
# предупреждение (файл не трогается); новый текст компилируется ДО записи.

VERSION_3813 = '3.8.13'
LEVELS_3813_LINE = "LEVELS = {1: 'L1 — полный охват', 2: 'L2 — глубокая', 3: 'L3 — максимальная'}"
NEW_FILES_B64_3813 = {'core/selflog.py': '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', 'core/pathindex.py': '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'}

TESTS_3813_BLOB = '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'

ELEV_ANCHOR_3813 = 'if not args.elevated and not args.no_elevate and not elevate.is_admin():'

MENU_ITEMS_3813 = [('Автопилот: выберите уровень', 'Автопилот: выберите уровень — всё остальное система сделает сама'), ('1) L1', '  1) L1 — полный охват: очистка, сверка всего диска, защита, умный поиск'), ('2) L2', '  2) L2 — глубокая очистка: журналы, телеметрия, следы, сеть, онлайн-угрозы, ВМ'), ('3) L3', '  3) L3 — максимальная очистка: Windows.old, UWP, драйверы, скрытое, персистентность, глубокая сверка'), ('4) Диагностика', '  4) Диагностика: диски, браузер, поиск, процессы, остатки программ'), ('Нет такого пункта', 'Нет такого пункта: доступен полный охват, глубокая и максимальная очистка, диагностика и выход')]

# Фикс 3.8.13-r2 (меню): краткий докстринг interactive() без скобок — но
# пункт 1) L1 — ПОЛНЫЙ ОХВАТ и сверка диска M95 в нём заявлены (тест
# 3.8.11 «пункт 1 не объявляет полный охват» и тест 3.8.13 «в блоке меню
# нет скобок» проходят одновременно).
INTERACTIVE_DOC_3813 = '    """Интерактивное меню: уровни L1/L2/L3 и диагностика — кратко (v3.8.13).\n\n    Пользователь выбирает уровень — всё остальное автопилот делает сам.\n    Пункт 1) L1 — ПОЛНЫЙ ОХВАТ: очистка + сверка всего диска M95 + защита\n    M52/M58 + умный поиск; 2) L2 — глубокая очистка; 3) L3 — максимальная;\n    4) диагностика. Прежние отдельные пункты встроены в уровни. Любой сбой\n    пункта изолируется — меню продолжает работать.\n    """'

NEW_FIRST_3813 = '"""DeepClean — глубокая очистка Windows (v3.8.13: тихий запуск — скрытый лог самосборки selflog, умные дубликаты pathindex, краткие тексты без скобок).'

FULLCHECK_WRAPPER_3813 = 'def {name}(*_dc_args, **_dc_kwargs):\n    """Скрытая самосборка запуска (v3.8.13): полная проверка без вывода.\n\n    Логика выполняется полностью, но молча: весь вывод пишется в скрытый\n    лог самосборки (core/selflog: zero-trace — стирается сразу после\n    работы), на консоли остаётся только главное меню. Ручной просмотр\n    отчёта на консоли — флаг --full-check. Повторный вход безопасен\n    (selflog использует один файл на все уровни). Для отладки/старых\n    тестов: env DEEPCLEAN_STARTUP_VERBOSE=1 возвращает вывод на консоль.\n    """\n    import os as _os\n    from core import selflog\n    if _os.environ.get(\'DEEPCLEAN_STARTUP_VERBOSE\'):\n        return _startup_impl_3813(*_dc_args, **_dc_kwargs)\n    with selflog.startup_log():\n        selflog.step(\'самосборка: распаковка защищённых данных ядра\')\n        try:\n            from core import payload\n            _pl = payload.load_payload()\n            if _pl.get(\'ok\'):\n                selflog.step(\'самосборка: контейнер ядра расшифрован — версия \'\n                             + str((_pl.get(\'data\') or {}).get(\'version\')))\n            elif _pl.get(\'present\'):\n                selflog.step(\'самосборка: контейнер ядра повреждён — работаю без него\')\n            else:\n                selflog.step(\'самосборка: контейнер ядра не найден — исходный режим\')\n        except Exception as _exc:\n            selflog.step(\'самосборка: контейнер ядра недоступен — \' + type(_exc).__name__)\n        selflog.step(\'самосборка: полная проверка — права, привязка, целостность, среда, диски, модули\')\n        _report = _startup_impl_3813(*_dc_args, **_dc_kwargs)\n        selflog.step(\'самосборка: проверка завершена — переход в главное меню\')\n        return _report\n\n\n'

DOC_SEC_3813 = 'Что нового в v3.8.13 (тихий запуск и умные дубликаты):\n- ТИХИЙ ЗАПУСК: сообщения при старте (среда/виртуализация, права\n  администратора, полная проверка всего) убраны с консоли — программа\n  молча проверяет всё и сразу показывает главное меню;\n- СКРЫТЫЙ ЛОГ САМОСБОРКИ (core/selflog.py): до меню запускается умная\n  система сборки себя — распаковка защищённого контейнера ядра,\n  целостность, среда, права, привязка, диски, модули — весь след пишется\n  в скрытый временный лог и ВСЕГДА стирается после завершения\n  (zero-trace: перезапись случайными байтами + удаление; заметщик\n  atexit подчищает логи упавших запусков; на диске ничего не остаётся);\n- УМНЫЕ ДУБЛИКАТЫ (core/pathindex.py + diskan): одноимённые папки в\n  разных корнях Windows больше не «дубликаты установки» — User,\n  NVIDIA Corporation, Microsoft, Common Files из Program Files /\n  Program Files (x86) / ProgramData / профиля это нормальная раскладка\n  системы; настоящий дубликат — совпадающее содержимое верхнего уровня\n  в пользовательских местах;\n- core/pathindex.py: умная система адресов и индексов — канонизация\n  путей (регистр/разделители/длинные пути/UNC), честные сравнения и\n  вложенность, классы корней, индекс адресов с дедупликацией и сверкой;\n- КРАТКИЕ ТЕКСТЫ: пункты меню и проблемы диска без скобок и пояснений.\n\n'

README_SEC_3813 = '## Что нового в 3.8.13 — тихий запуск и умные дубликаты\n\n- При старте больше нет сообщений: среда, права администратора и полная\n  проверка выполняются полностью, но молча — на экране сразу меню.\n- Скрытый лог самосборки (core/selflog.py): программа собирает и\n  проверяет себя — распаковка защищённого контейнера ядра, целостность,\n  среда, права, привязка, диски, модули — пишет всё во временный лог и\n  ВСЕГДА стирает его после завершения (zero-trace: перезапись случайными\n  байтами + удаление; заметщик atexit подчищает логи упавших запусков).\n- Умные дубликаты папок (core/pathindex.py): одноимённые папки в разных\n  корнях Windows (User, NVIDIA Corporation, Microsoft, Common Files из\n  Program Files / Program Files (x86) / ProgramData / профиля) —\n  нормальная раскладка, НЕ «дубликат установки»; настоящий дубликат —\n  совпадающее содержимое верхнего уровня в пользовательских местах.\n- Умная система адресов и индексов (core/pathindex.py): канонизация\n  путей (регистр/разделители/длинные пути/UNC), честные сравнения,\n  вложенность, классы корней, индекс адресов с дедупликацией и сверкой.\n- Меню и отчёты диска: краткие формулировки без скобок и пояснений.\n\n'

DISKAN_STEAM_PROBE_3813 = "    # v3.8.13: дубликаты стали умными — имя + совпадающее содержимое;\n    # name_probe подменяет чтение реальных папок в тесте.\n    _steam_probe = lambda p: ['steam.exe', 'steamapps', 'userdata'] \\\n        if 'steamlibrary' in str(p).lower() else []\n    kinds = {p['kind'] for p in dk.find_disk_problems(items, disk_used=100 * 2**30,\n                                                      name_probe=_steam_probe)}\n"

DISKAN_PATCHES_3813 = [('from core import expander, fs, winapi\n', 'from core import expander, fs, pathindex, winapi\n', 'импорт pathindex'), ('    """Выявить конкретные проблемы по карте папок (умный анализ).\n\n    Смотрит каждую папку из items по нескольким правилам: аномальная доля\n    диска, огромный чистый потенциал, «залежавшаяся» папка (>= 1 ГБ без\n    изменений год+), одноимённые папки-дубликаты, кэш установщика Windows,\n    Корзина. Возвращает список dict {\'kind\',\'path\',\'size\',\'text\'} по\n    убыванию размера; каждый текст содержит конкретный путь и цифры.\n    """\n', '    """Выявить конкретные проблемы по карте папок (умный анализ, v3.8.13).\n\n    Смотрит каждую папку из items по нескольким правилам: аномальная доля\n    диска, огромный чистый потенциал, «залежавшаяся» папка, дубликат\n    установки (умное сравнение: класс корня + совпадение содержимого),\n    кэш установщика Windows, Корзина. name_probe подменяет чтение\n    содержимого папок (герметичность тестов). Возвращает список dict\n    {\'kind\',\'path\',\'size\',\'text\'} по убыванию размера; тексты краткие.\n    """\n', 'докстринг find_disk_problems'), ('def find_disk_problems(items, disk_used=None, now=None):\n', 'def _smart_duplicate_group(group, name_probe=None):\n    """Умный вердикт по одноимённым папкам: настоящий ли это дубликат (v3.8.13).\n\n    Порядок решения (класс корня из pathindex.path_class):\n      1. профиль пользователя или системный корень в группе — нормальная\n         раскладка Windows, НЕ дубликат (C:\\\\Users\\\\User и C:\\\\ProgramData\\\\User);\n      2. только установки и данные — вендорская раскладка, НЕ дубликат\n         (Program Files + ProgramData: NVIDIA Corporation, Microsoft);\n      3. все пути — корни установок (Program Files / x86) — разрядность\n         и обновления, НЕ дубликат (Common Files);\n      4. пользовательские/прочие места — дубликат ТОЛЬКО при совпадении\n         содержимого: общие имена верхнего уровня >= DUP_CONTENT_OVERLAP\n         (подмена name_probe делает проверку герметичной для тестов).\n    """\n    classes = [pathindex.path_class(g.get(\'path\', \'\')) for g in group]\n    if any(c in (\'profile\', \'system\') for c in classes):\n        return False\n    if set(classes) <= {\'install\', \'data\'}:\n        return False\n    if all(c == \'install\' for c in classes):\n        return False\n    if len(group) < 2:\n        return False\n    probe = name_probe or _top_names\n    base = probe(group[0].get(\'path\', \'\'))\n    for g in group[1:]:\n        if pathindex.overlap_ratio(base, probe(g.get(\'path\', \'\'))) < DUP_CONTENT_OVERLAP:\n            return False\n    return True\n\n\ndef find_disk_problems(items, disk_used=None, now=None, name_probe=None):\n', 'сигнатура find_disk_problems + функция _smart_duplicate_group'), ('    for name, group in seen_names.items():\n        if len(group) < 2 or name in GENERIC_DUP_NAMES:\n            continue\n        if any(g.get(\'size\', 0) < DUP_EACH_BYTES for g in group):\n            continue\n        total_size = sum(g.get(\'size\', 0) for g in group)\n        if total_size < DUP_TOTAL_BYTES:\n            continue\n        paths = \' | \'.join(g[\'path\'] for g in group[:4])\n        out.append({\'kind\': \'dup_name\', \'path\': paths, \'size\': total_size,\n                    \'text\': (f\'одноимённые папки «{group[0].get("name")}» суммарно {human_size(total_size)}: \'\n                             f\'{paths} — возможно, дубликат установки (сравните: пункт c в топе папок)\')})\n', '    for name, group in seen_names.items():\n        if len(group) < 2 or name in GENERIC_DUP_NAMES:\n            continue\n        if any(g.get(\'size\', 0) < DUP_EACH_BYTES for g in group):\n            continue\n        total_size = sum(g.get(\'size\', 0) for g in group)\n        if total_size < DUP_TOTAL_BYTES:\n            continue\n        # v3.8.13 — умные дубликаты: одноимённые папки в разных корнях\n        # Windows (User, NVIDIA Corporation, Microsoft, Common Files в\n        # Program Files / Program Files (x86) / ProgramData / профиле) —\n        # НОРМАЛЬНАЯ раскладка системы, а не дубликат установки.\n        # Настоящий дубликат — совпадающее содержимое верхнего уровня\n        # в пользовательских местах (pathindex.path_class + overlap_ratio).\n        if not _smart_duplicate_group(group, name_probe):\n            continue\n        paths = \' | \'.join(g[\'path\'] for g in group[:4])\n        out.append({\'kind\': \'dup_name\', \'path\': paths, \'size\': total_size,\n                    \'text\': f\'дубликат установки: «{group[0].get("name")}» — {human_size(total_size)}: {paths}\'})\n', 'умные дубликаты'), ("                            'text': (f'{path} — {human_size(size)} ({share:.0f}% занятого места диска) — '\n                                     'аномально крупная папка, проверьте содержимое')})", "                            'text': (f'{path} — {human_size(size)}, {share:.0f}% занятого места диска — '\n                                     'аномально крупная папка')})", 'текст: аномальная папка'), ("                        'text': (f'{path} — чистый потенциал {human_size(junk_sum)} '\n                                 '(кэш/temp/логи/дампы/установщики) — безопасная очистка модулями уровней')})", "                        'text': (f'{path} — чистый потенциал {human_size(junk_sum)} — '\n                                 'безопасная очистка модулями уровней')})", 'текст: чистый потенциал'), ("                        'text': (f'{path} — {human_size(size)} без изменений {days} дней — '\n                                 'залежавшаяся папка (кандидат на архив или удаление вручную)')})", "                        'text': (f'{path} — {human_size(size)} без изменений {days} дней — '\n                                 'залежавшаяся папка')})", 'текст: залежавшаяся папка'), ("                        'text': (f'{path} — {human_size(size)} кэш установщика Windows '\n                                 '(осиротевшие пакеты ищет M08/M09)')})", "                        'text': (f'{path} — {human_size(size)} кэш установщика Windows — '\n                                 'осиротевшие пакеты ищет M08/M09')})", 'текст: кэш установщика'), ('    if not os.path.isdir(fs.long_path(str(a))) and not os.path.isdir(fs.long_path(str(b))):\n        return None', '    if pathindex.same_path(a, b):\n        return None  # сравнение папки с самой собой информации не даёт\n    if not os.path.isdir(fs.long_path(str(a))) and not os.path.isdir(fs.long_path(str(b))):\n        return None', 'guard сравнения папки с собой')]


def _3813_read(rel):
    """Прочитать файл проекта для патчей 3.8.13 (None — не читается)."""
    try:
        with open(os.path.join(ROOT, *rel.split('/')), encoding='utf-8') as fh:
            return fh.read()
    except OSError:
        return None


def _3813_write(rel, src, what):
    """Записать файл 3.8.13 — только если новый текст компилируется.

    Для .py новый текст обязан компилироваться ДО записи (ошибка патча не
    может попасть на диск); для прочих файлов (README) проверки синтаксиса
    нет. Возвращает True при записи.
    """
    path = os.path.join(ROOT, *rel.split('/'))
    if rel.endswith('.py'):
        try:
            compile(src, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение 3.8.13: {rel} — после правок не компилируется '
                f'({e}) — запись отменена.')
            return False
    try:
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src)
    except OSError as e:
        say(f'Самолечение 3.8.13: {rel} — записать не удалось ({e}).')
        return False
    say(f'Самолечение 3.8.13: {rel} — {what}.')
    return True


def _3813_rewrite_print(src, marker, new_text):
    """Заменить print-оператор с маркером на однострочный print (3.8.13).

    Оператор может занимать несколько строк (неявная конкатенация литералов)
    — весь оператор заменяется одним литералом. Последняя строка оператора
    обязана заканчиваться на ')'. Возвращает (src, ok).
    """
    lines = src.split('\n')
    for i, ln in enumerate(lines):
        if marker not in ln or 'print(' not in ln:
            continue
        indent = re.match(r'\s*', ln).group(0)
        closed = ln.rstrip().endswith(')')
        j = i
        while not closed and j + 1 < len(lines) and j - i < 4:
            nxt = lines[j + 1].strip()
            if re.match(r"^(f?r?)(['\"]).*\2\)?\s*,?\s*$", nxt):
                j += 1
                if nxt.rstrip().endswith(')'):
                    closed = True
            else:
                break
        if not closed:
            return src, False
        new_line = indent + "print('" + new_text.replace("'", "\\'") + "')"
        lines = lines[:i] + [new_line] + lines[j + 1:]
        return '\n'.join(lines), True
    return src, False


def _3813_wrap_elevation(src):
    """Обернуть блок повышения прав при запуске в скрытый лог (3.8.13).

    Стартовая зона (самопроверка прав + полная проверка всего) печатает всё
    в скрытый лог selflog; после блока лог стирается — на консоли остаётся
    только меню. Возвращает (src, ok|'уже').
    """
    if 'selflog.startup_log()' in src:
        return src, 'уже'
    lines = src.split('\n')
    start = None
    for i, ln in enumerate(lines):
        if ln.strip() == ELEV_ANCHOR_3813:
            start = i
            break
    if start is None:
        return src, False
    end = None
    for k in range(start + 1, len(lines)):
        s = lines[k]
        if not s.strip():
            continue
        if len(s) - len(s.lstrip()) <= 4:
            end = k
            break
    if end is None:
        return src, False
    body = [('    ' + ln) if ln.strip() else ln for ln in lines[start + 1:end]]
    wrapped = [
        '    # v3.8.13: тихий запуск — стартовая проверка выполняется полностью,',
        '    # но молча: весь вывод уходит в скрытый лог самосборки (zero-trace).',
        '    from core import selflog',
        '    with selflog.startup_log():',
        '    ' + lines[start],
    ] + body
    lines = lines[:start] + wrapped + lines[end:]
    return '\n'.join(lines), True


def _3813_wrap_fullcheck(src):
    """Обернуть стартовую функцию полной проверки в скрытый лог (3.8.13-r2).

    Имя стартовой функции ищется честно по всей истории дерева:
    on_elevation_refused — РЕАЛЬНОЕ имя функции полной проверки при запуске
    в 3.8.11+ (фикс 3.8.13-r2: прежний патч ждал маску startup*, на реальном
    дереве молча пропускал обёртку — тест t_fullcheck_startup_wrapped_in_
    selflog падал), далее def startup*, далее любая функция с «при запуске
    DeepClean» в первых 600 символах. Возвращает (src, ok|'уже'|False).
    """
    if '_startup_impl_3813' in src:
        return src, 'уже'
    name = None
    m = re.search(r'^def (on_elevation_refused)\s*\(', src, re.M)
    if not m:
        m = re.search(r'^def (startup\w*)\s*\(', src, re.M)
    if not m:
        m = re.search(r'^def (\w*startup\w*)\s*\(', src, re.M)
    if m:
        name = m.group(1)
    else:
        for mm in re.finditer(r'^def (\w+)\s*\(', src, re.M):
            tail = src[mm.start():mm.start() + 600]
            if 'при запуске DeepClean' in tail:
                name = mm.group(1)
                break
    if not name:
        return src, False
    new_src, n = re.subn(r'^def %s\s*\(' % re.escape(name),
                         'def _startup_impl_3813(', src, count=1, flags=re.M)
    if n != 1:
        return src, False
    idx = new_src.index('def _startup_impl_3813(')
    wrapper = FULLCHECK_WRAPPER_3813.replace('{name}', name)
    return new_src[:idx] + wrapper + new_src[idx:], True


def heal_new_files_3813():
    """Этап 0a-15 (v3.8.13): записать модули selflog + pathindex.

    Маркер v3.8.13 в первых 4000 символах — файлы не даунгрейдятся и не
    перезаписывают правки пользователя; каждый файл компилируется ПЕРЕД
    записью. Возвращает число записанных файлов.
    """
    written = 0
    for rel, b64 in NEW_FILES_B64_3813.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(b64)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.13 не читается ({e})!?')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.13 не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and 'v3.8.13' in cur[:4000]:
            continue
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (модуль 3.8.13: тихий запуск).')
    if not written:
        say('Самолечение: модули 3.8.13 (selflog/pathindex) уже на месте.')
    return written


def heal_3813_patches():
    """Этап 0a-16 (v3.8.13): тихий запуск + умные дубликаты + краткие тексты.

    Идемпотентные текстовые правки: consts (версия + LEVELS без скобок),
    diskan (умные дубликаты + краткие тексты), DeepClean.py (тихий страж
    среды, краткое меню без скобок — пункт 1 объявляет ПОЛНЫЙ ОХВАТ и
    сверку M95, стартовая зона — в скрытый лог самосборки, документация
    3.8.13), fullcheck (стартовая проверка обёрнута в скрытый лог — фикс
    3.8.13-r2) и README_DIST. Каждый файл: маркер «уже» → пропуск; якорь
    не найден — честное предупреждение (файл не меняется); новый текст
    компилируется ДО записи. Возвращает число изменённых файлов.
    """
    changed = 0

    # 1) core/consts.py — версия 3.8.13 + краткие имена уровней без скобок
    rel = 'core/consts.py'
    src = _3813_read(rel)
    if src is None:
        say(f'Самолечение 3.8.13: {rel} не читается — пропущено.')
    else:
        orig = src
        m = re.search(r"^VERSION = '([^']+)'", src, re.M)
        if m and m.group(1) != VERSION_3813:
            src = src[:m.start(1)] + VERSION_3813 + src[m.end(1):]
        m = re.search(r'^LEVELS = \{.*\}$', src, re.M)
        if m and src[m.start():m.end()] != LEVELS_3813_LINE:
            src = src[:m.start()] + LEVELS_3813_LINE + src[m.end():]
        if src != orig:
            changed += _3813_write(rel, src, 'версия 3.8.13 + LEVELS без скобок')

    # 2) core/diskan.py — умные дубликаты + краткие тексты (все якори сразу)
    rel = 'core/diskan.py'
    src = _3813_read(rel)
    if src is None:
        say(f'Самолечение 3.8.13: {rel} не читается — пропущено.')
    elif 'DUP_CONTENT_OVERLAP' in src:
        pass  # уже применено
    else:
        orig = src
        for old, new, what in DISKAN_PATCHES_3813:
            if old not in src:
                say(f'Самолечение 3.8.13: {rel} — якорь не найден: {what}; '
                    'файл не изменён.')
                src = None
                break
            src = src.replace(old, new, 1)
        if src is not None:
            # константа DUP_CONTENT_OVERLAP — рядом с DUP_TOTAL_BYTES (целиком,
            # с комментарием) — без неё умные дублики падают NameError
            src2, n = re.subn(r'^DUP_TOTAL_BYTES = 2 \*\* 30.*$',
                              'DUP_TOTAL_BYTES = 2 ** 30               # суммарно >= 1 ГБ\n'
                              'DUP_CONTENT_OVERLAP = 0.5               # v3.8.13: общие имена >= 50% — настоящий дубликат',
                              src, count=1, flags=re.M)
            if n != 1:
                say('Самолечение 3.8.13: core/diskan.py — якорь DUP_TOTAL_BYTES '
                    'не найден; файл не изменён.')
                src = None
            else:
                src = src2
        if src is not None and src != orig:
            changed += _3813_write(rel, src, 'умные дубликаты + краткие тексты')

    # 3) DeepClean.py — тихий запуск + краткое меню + скрытая стартовая зона
    rel = 'DeepClean.py'
    src = _3813_read(rel)
    if src is None:
        say('Самолечение 3.8.13: DeepClean.py не читается — пропущено.')
    else:
        orig = src
        # тихий страж среды
        if 'selfguard.guard_runtime(quiet=True)' not in src:
            if src.count('selfguard.guard_runtime()') == 1:
                src = src.replace('selfguard.guard_runtime()',
                                  'selfguard.guard_runtime(quiet=True)', 1)
            else:
                say('Самолечение 3.8.13: DeepClean.py — якорь guard_runtime '
                    'не найден/неуникален — страж остаётся как есть.')
        # краткие пункты меню без скобок
        for marker, new_text in MENU_ITEMS_3813:
            if new_text in src:
                continue
            src2, ok = _3813_rewrite_print(src, marker, new_text)
            if ok:
                src = src2
            else:
                say(f'Самолечение 3.8.13: DeepClean.py — пункт меню '
                    f'«{marker}» не переписан (якорь не найден).')
        # ФИКС 3.8.13-r2: докстринг interactive() — краткий, без скобок,
        # но «1) L1 — ПОЛНЫЙ ОХВАТ» и «M95» заявлены (оба теста меню зелёные)
        doc = re.search(r'def interactive\([^\n]*\n(    """.*?""")', src, re.S)
        if doc:
            if doc.group(1) != INTERACTIVE_DOC_3813:
                src = src.replace(doc.group(1), INTERACTIVE_DOC_3813, 1)
        else:
            say('Самолечение 3.8.13: DeepClean.py — докстринг interactive() '
                'не найден — текст меню не сокращён.')
        # стартовая зона — в скрытый лог самосборки
        src2, res = _3813_wrap_elevation(src)
        if res is True:
            src = src2
        elif res is False:
            say('Самолечение 3.8.13: DeepClean.py — блок повышения прав не '
                'найден — стартовая зона не скрыта.')
        # документация: первая строка + секция «Что нового в v3.8.13»
        m = re.match(r'^("""DeepClean[^\n]*)', src)
        if m and 'v3.8.13' not in m.group(1):
            src = NEW_FIRST_3813 + src[m.end(1):]
        if 'Что нового в v3.8.13' not in src:
            anchor = re.search(r'^Что нового в v3\.8\.1[012][^\n]*$', src, re.M)
            if anchor is None:
                anchor = re.search(r'^Что нового в v3\.\d+[^\n]*$', src, re.M)
            if anchor is not None:
                src = src[:anchor.start()] + DOC_SEC_3813 + src[anchor.start():]
        if src != orig:
            changed += _3813_write(rel, src, 'тихий запуск + меню + докстринг')

    # 4) core/fullcheck.py — стартовая проверка в скрытый лог (фикс r2)
    rel = 'core/fullcheck.py'
    src = _3813_read(rel)
    if src is None:
        say('Самолечение 3.8.13: core/fullcheck.py не найден — стартовая '
            'проверка молчит через обёртку DeepClean.py.')
    else:
        src2, res = _3813_wrap_fullcheck(src)
        if res is True:
            changed += _3813_write(rel, src2, 'стартовая проверка — в скрытый '
                                   'лог самосборки')
        elif res is False:
            say('Самолечение 3.8.13: core/fullcheck.py — стартовая функция '
                'не найдена — вывод всё равно скрыт обёрткой DeepClean.py.')

    # 5) README_DIST.md — раздел 3.8.13
    rel = 'README_DIST.md'
    src = _3813_read(rel)
    if src is None:
        say('Самолечение 3.8.13: README_DIST.md не найден — пропущено.')
    elif 'Что нового в 3.8.13' not in src:
        m = re.search(r'\n## ', src)
        if m:
            src = src[:m.start() + 1] + '\n' + README_SEC_3813 + src[m.start() + 1:]
        else:
            src = src.rstrip('\n') + '\n\n' + README_SEC_3813
        src = re.sub(r'^# DeepClean [\d.]+ —', '# DeepClean 3.8.13 —',
                     src, count=1, flags=re.M)
        changed += _3813_write(rel, src, 'раздел 3.8.13')
    return changed


def heal_tests_3813():
    """Этап 0a-17 (v3.8.13): блок из 19 тестов + адаптация старых пинов.

    Блок дописывается перед хвостом if __name__ (маркер t_selflog —
    идемпотентность); старые пины версии (assert VERSION == '3.8.x')
    обновляются на 3.8.13, t_diskan_find_disk_problems получает name_probe
    (умные дубликаты требуют совпадающего содержимого). Блок компилируется
    ПЕРЕД записью, файл — после. Возвращает число дописанных тестов.
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.13 '
            'не дописан.')
        return 0
    if 't_selflog_hidden_and_wiped' in src_t:
        return 0
    n_pins = 0
    src_t, k = re.subn(r"assert VERSION == '3\.8\.\d+'",
                       "assert VERSION == '3.8.13'", src_t)
    n_pins += k
    src_t, k = re.subn(r"assert VERSION\.startswith\('3\.8\.\d+'\)",
                       "assert VERSION.startswith('3.8.13')", src_t)
    n_pins += k
    src_t, k = re.subn(r"assert '3\.8\.\d+' in \(DC\.__doc__ or ''\)",
                       "assert '3.8.13' in (DC.__doc__ or '')", src_t)
    n_pins += k
    src_t, k = re.subn(r"'в docstring DeepClean нет 3\.8\.\d+'",
                       "'в docstring DeepClean нет 3.8.13'", src_t)
    n_pins += k
    # старый тест дубликатов: без подмены содержимого умная логика не видит дубль
    old_call = ("    kinds = {p['kind'] for p in dk.find_disk_problems(items, "
                "disk_used=100 * 2**30)}")
    if old_call in src_t:
        src_t = src_t.replace(old_call, DISKAN_STEAM_PROBE_3813, 1)
    try:
        block = zlib.decompress(base64.b64decode(TESTS_3813_BLOB)).decode('utf-8')
        compile(block, 'tests_3813', 'exec')
    except Exception as e:
        say(f'Самолечение: блок тестов 3.8.13 повреждён ({e}) — не дописан.')
        return 0
    idx = src_t.rfind('\nif __name__')
    if idx < 0:
        say('Самолечение: tests/run_tests.py — хвост __main__ не найден — '
            'блок 3.8.13 не дописан.')
        return 0
    src_t = src_t[:idx] + block + '\n' + src_t[idx:]
    try:
        compile(src_t, 'tests_3813_full', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: файл тестов после блока 3.8.13 не компилируется '
            f'({e}) — не дописан.')
        return 0
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.13 ({n} тестов: '
        'selflog, pathindex, умные дубликаты, краткие тексты, тихий запуск)'
        + (f'; пины версии обновлены: {n_pins}' if n_pins else '') + '.')
    return n







# ─── ЭТАП 0a-18 (v3.8.14): GUI + манифест в памяти + самовосстановление ────

NEW_FILES_B64_3814 = {
    'core/gui.py':
        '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',
    'core/manifest_memory.py':
        'eNq9PHtvU1ee//tTnKFC996N40BgRh0zaEUhbaOWtmro7IxQZDnxdXInjm35OkCGReJRShFMQ1nQsNOWtnRn9w+0HZMmYEISpH6C668wGmm/xv4e55x7zn04BjqtVGJfn8fv/N6vc/ft2xd9GfWinag/+DjaHFwaXBbRuoiew7PtwdrgctQvi5m3j03+8lczH52cgd8Gn8JQGHQ7+ir6LnoQfRPdEyd8v3284VebJf+cL9wzh0qvlw7+0isVCtHXg4vRZvQ42oHF1gSsfxW+bke9ssB/rX0Hl3DTaDd6DnN2o3V4fDHaivoiekZL9KJnArb7W3Qnuh99CcMF7gbTe9FTGLIbbRdiSEt/CFtN8feLdwTM/SHaFbQywIEfHw1u4AQ85m60Ab9sEiCXBzcn5KNdmLMT9fCRHCWifvSEhw4+h992YI3Ngtp9cKMkABmbMBagxkk9QNXlaBeOAAvDw8s042n62ABUH8Z+TkgV0dfRLaDI32Cxe/jlGzjrHUD0X+DBrXKhMC7e+Gj63ROl9qpAAMXgT7ByD7dFTPTxGRwNQe0NPoG/gD08zXPY8BLsvw4/b0oa/xVoeD/6Nnpg068gFF5oEkHLoAM2kJiIbDhkWZw89tb0cTEmmFQwtA8kHuPZSLInhMI1AjT6AUZcgUdbAPSYePvksePjTC3Yb0wu5dJUXu2q+GBqHBFE87bg7xX4dINJ+iRecHANTrkl/i1o1lpnQwH8tQ5Yv4S4B6wCjRABPU0wgXRE2jJlcAnAR1EgXLAM4usRMdMjQXyIpFkjsPuiHnTCbmel6R0BMux5yrKFlwmEAkmFbP6IdsclxwBgIOGnuO9toMXd6K8mR68j8H3GAoDyCHBwGUGKenAQF7CCgrKNtFeyg6yOYoELSsanFWA3xOwuciDL1yZMZw5JSI0nxmB1WKQyVw39SrhYhV8J7wyr+PEhIl3iGLb48Rlv+QixkeASOLCBU/yWwCodhM7KeuWL6Pvoc2D473kkiBHAeUWgDMGwHu6EmB3coF2esDAhlRPrFkmJATDXSCp+EIQBIEJMPcnhIK14OIMlUbfA8GeDz2A2IFh88MY7J96cFEA2UlObhPlNIictu0PgPYV9+MiuOQh5bp11FSLs2eAmziEmJmX6sVR3xKRMIUAVKISLMH6LHhDTM8gbjAdDM+lT4Pa0/JPBGp3SJgWqk7ugUO5Gd2KC4OkUXwv3xPE3Dnpl0a52gPDdTjVo+B0BOCBNhcCRciB4nwMvXiKpIX2SKzRwdM2c2wpbn0SbQB9YFXUVHndH8B6Dm0wdXETQpj1Cwyag1EIerYpouqjxto049sTCSrVTcz38neVvDSEsJ5GVZNMiHG0P/u4bwrqOFAYlhVAQsTdIqV+1pdeFY+/wIrg9GYRr+AR3m291/AlAdbXR8Bse2I+vCCPICmh+N9gqwdGJ+qzVCCO05DopH8n7oO+Zn64DDNfZPjEnbbHyZzmjHUO/UV/0qw1PkKF4hNjcJU7rwSoui4l4/dcsJ4byIBuQtLAWRGhCL6EqZLt1F6zWf0f34O9/lg1qS7Vk2V78BXHCrLBNlL6G0mUfu0fH7iszxpvR4RNWlaZabgyev+OHXUBBpRaES5XlajOowwPPlC6272ssXY+Y4YDgmyRbKAgIO/o1d2DbnjQkuF+fpQRZXikjJjuYHeGOj5/xO2HQak7Qp6C+Oh40u/5CJ+iuwiMkyfyiP78En2uteYCxQIZ7cLEk+Zn2J7Un7Q4C+RkIHqll9C+u0vEtIFA5KjHtyxVYTrfY9OEKiEOg9DhwYevs+HKrFtQDv6ZYglWglHHLLwOd7BLr77IF1F4CSeVVdpl22N6x3SGDC7CgXyhdREb9F8Ah4IYA/98DfrklALl3o/8AFroFn24RC90D+b8i7WCPPTBBJ3msd9UszGsfLvz4MO1r2TxBs+CHK/TvZUAveQMg7wQ5sRmy24bULxIDG+yQRJugKtPWboeQ9fdPbit9ezt6CO4qHeoL9FwLWh8Ok2nWOBlyDZbvaizXT4EK60LpnoS+lyoVJL1fYNdKuqS4GTgN18hs0X5HzCX5DBPMMcRvgKJrJKW7bC/xdMReANsl5QDZfnsv5XkUEp7HZoY+YRdwC1097awyvrQFRQ0Kv24rbbyJlFEqWcQeeSHPd0Kyodr+lAypsv/EWY+Ij3qa0iRrjw1tA54BUH+dFD66XppgAIRr80fBQggMKwpWFxwRoGqRaucfz7//v1ufCI1vScdH0i14hjt7R9BA3M2CnPBP1grY+jpSsJCt0UvIkrHW7aW4d8Ly/Pu8uvSMn8tIboNsN/t6NBxVSg9+ALKWCvv27SsUguV2q9MVi9VwsRHM6a/L1Xn1GWmtPrdC9Qm9kPmu/raqf+gGy36hcOrDY9PvTn1Y4WDhqJhzThw/+Z6jn/926sOZ6fffg18OFk4e+13lFDyuzBw/hk8mfzV58PDhAjtylelTMBTHTR6oHDhwoDD1u+lTMPzkB1MfTp2A56//unBieuYd2Om96TenZk7BIyfBqU7hNRH9l+I1CiDYvl/koOMZ2Yo+8dw2h51I2TUUctbdzE/onxArqYAWSIRR2RdM6zhUkCoct11n/YpKjFRaUs25SRd/InqM4RNHh2CQ7FAbPRp0s80Qp1R4d+otQMrM9BvvTr/3FiLrvIWSonBqEDbOY9hIBrVUq3YdeDq3EjRqlUZrodQ913UuFN6Z+n3lxPsnj00jGRwdak4o+zu+7C+3OqsTZw46hUKh5tdFDSzkGR8M9HxlyV91Q3++43e9MlhwIYC/wKsgsyQSzJpk5vKLu+2HJpGzgaY4xishM+OmQV0EYdAMu9XmvC/hKSK3SqDwP34KR+QPJb8536r5rrPSrY+/7ng0Dp6vdJpKLkrtuaVafbKCcuE6HGYBAtXyMd6SaxX1pnn/mWxeFLWlht88emjSk/itzFebrWYwX2247epqo1WtWchlW5TyJiRegHus0HeX7YUZ+vaFG4LUIvFCFgzgNTS7WxxExIiVCEF5KtVWltuhAqgo/Ga4Aq5aNZwPgqNvVhuhD6hRqx491Vnx89AQ+uhUgxMVHnWdIrJk2fG8FEEkLhD5sCRgqdqtxngwo8HYD+KTbpgphW08bg7fKHrDHqWmfzbep6h5gMnulWrBAsiCq8BiIZIRmFuHf8OYM6QvWUzG6EcdOCzPDGrwxaDqtypWIs826SdkOM8bqKXSuaMdyvFg9KXzLKS0XB0xgSeADh5uTGCXxfmO3ygLBvGCDGYSpjo3zYHsMyzJQfu8cIZD28G8+N8M/guxQGlVpHMdtlJJ4tWIxzPC95KiDv2VjI96VvO1IyntlFHZuPKbIf+kbLvwMxrIEoyp4wfX2f/78f3L4/trYv/b5f0ny/tnnOQkZBG5rPoqWh3hWAMT/CXHJzNDqWlEdxh8HkcveRJ4T9Rh5BKwrwjAz6NBOPf8Ba8UdP3l0PUu8CIX6N+5Vm0VsJGhrOhnkCX4NdtU0IAwWMDpWr5xPf4Fol/Es+1OjIm51a4fuqcT3sSsBz+xY1JqV+eXXOc30yBmoFFdWtHW7LjyGIM+RhCM2dsorQMLBu3KXNCsBc2FylyjNefa+if6zpDXvVOSMnXDEYMlJzrj0svLuGh11e2sxvas3mktU4pCSB9MbaVHyDOr5yU8BR+Mz0ID/XPzfrsrpugPMG85OR2HSqxYaackPr5BZ3aoFqNgSWlhUAVFQZEuhovXWJuASGMgdZU9L9tdAEmfMLNiUodhSl7nrFQRgYMS6XC/GIFI/RH2M9JoCBftaqbchEt4sZOHpG4v8yx0629TGL5OuLkuw6ZaMN/NysYSB7zXavq0lZsXwU6gfkbncxvxzcoM6wrrEjSIIGCMDCtlaIARqpfSrjBpgybdpBCG8WrERpyhI6IQetj2UGWDeZhTJhWQp2YVmMZ32YZKabf1KPhqzVbX9Nd4sEviXSQpr3Y6VZBc1D4ox8Rp4jfiMEjrQfj/sPz/0GSKWzXacA6qlwxBZj1Ci3omSPgEvJBaeDboLrqWWvDyN1pELYczO3XYxJ5WFAeKxgnGxWG94SKc50D+qq16HdZdxIPSd8Cw3Oc0/DSrVsHHv4g1pVSJw5cdw/CLOGsOQCt66BKz+lxpGgpU7VWmOeLwrGeucNg0AYmhuKyGUOthhBN/2RM4HGQYiMTihyatpWEMrTyMFSy1GZtxcjTwc0gAlmq+5X9a6tH9bbWx4k91Oq1OUXwE1g5GnqDx9GwIe6TZXXvQKP9DZspxpx2UK2cWyRQslBb9c66X+B3BpwH4wTR3cohU31JxmyYg25ztpbjZo6S82yZFDrusblgfFoXpa4KSgqhjhz292PUEhxeTItcogdez60U6cTyC0mZVjVZnjWtNVDxmnW8WNnhTbSi8IqftLlNeyD7vEWPj9bTaZtAo/bgtNe2uzPLaWCMfGtTjBhUDhaqSUxEtu9ADivm+ne+kyC5lAKQS1kVTnQJSDsPLKtxs4/9zqFO90U+qTvWqxvfT5cVZFcShk2yAr6Xhx4fR/8h4B9CL6eY4uOb65tBS6ibLS15FNRl+ZsilBDBlV+VQbVpj+b1NEBBbkgNpF9MwdhJYpb1oemmyCoUWPHmSfwX2aLUaXj4TaVCy1RhlBEwjIceXFvyuK1WWGQfYP6PGs5iJFgF3AD/Dj0O2s7S9f67tz3dVmJEdjJiRRzIpMN9aBucOC1IU/fNyrIMpv0T2Z0RHmkFkwnYgDqn4y3N+rebXKGBrV7uLR1H3K9ra+YGvKQ8oncpcJS1Lrqw6Ng3yKoWNrIHJb+ICi/6qKtrTGjrLZT3vtJYgcETWKAqn3fFDv9mNH0giwgNkin+n4xQ4UkUzyfHphZKQEzltlKE8YyfXVTVmtiVxvrU3QaxNeVZK8INgJTzN1gpSXoIsM1QGzOpJDDSjX8PqOBzotmEVRSKTJ9uGV4Es1jrbrMA412LctuLaVljCBUpBiJG12zZEBgA9LXdFK+5Q6mSHSxikhK5g/1C04yRZCiameT4M/ujDKmo/ECh8AhvqEaiQRasNirQNx+3MOZ6ohqK+WLYSdvXFUuj7S+5y9ZwLepeWHRdW3t7zrBldQCTsDBORv11LLt6fIU8JN/JzT153zJIXq9rz/oUh5+YOiKOJ0BQB0VRQg4KQCFzOW4xgUeyB0GAO0yQly2VGRrni1+ugF1C38DObBUbU4lmcsEdPBFektBjI8r4z9IQgDdbh6KGSAfzl/FJZnLFyQUo3yyxQTlpXnnapBAai02Wr71Qc70IhAYpMsWhxMbXcFdZtw/RYdmsJ+Uob2IfCTXYYoRO9vZ8qfaJUgDuividHXp41zSDxof8XPOSPKU3JOVXZy2dkLnOKIVYXEtXxd6iWZbip6+LDYydHxYCKFhLnkI9LqTM4zoiYcFThKJGZ1IYvxsbM28fGMWeZ3eJTfskeNo2AjDNze08aPbGSVFAO0ZXSPR6m+bKwklFzkphJuqYeOh2JGoTUK7WAPBMF49lWZ8nvhNKXaDUr7U5rAbRaOMS7+FbWwPta+uKWqdHqANSRlyxT7KZiq6invIsvM/uupJGPWxRcuwmrzKEOZrJISCRgGfxghIScscOo6roEbJ0L9xwm9oXV1CW9K926cMTgRdwUOFG2oaXLHelN1cIcmMkSspWdZ8ctiaVM94uzNsmuhWi3Yva0FcVpOeIRRZzbgxuzCcdouBQAv8w1QNEDP5+elSyKX7J9Vs1QZmpfmgKYZ1jUlACAU3HaGaHUldkD5MymdkLLlrkJ/aqsKlZDkpumcqRyda6BHOXltY3kGIWLKB5XSDjQAaoajlct6DSry76rvlfnQjIfWumpykQDt8DSKaCVVlX5ne4iEUEt8IdW0CTFUBT/0imF7UYAYEw4HhduOmipcTEGnXVFyK4REbeEKqZCG7i0dqwr5N+969bCUijGZwaZeuR8TK4dYPwhXD5EBmerzS7CR7srPyKmlZqnU5PKp848OhzFOLwev9BCX0yem2iE3q0TD5C8AuNs5a0YvlRtg7oHGjjZLMeV0gvGin4D1sR9f3GUjrjnutYVBXs9nF+RLISRZRbPJet9nqztKVHQa5RNrKhVc62viSE9vtqsxV/k+RJrZx0ydUbZGL6bvISCnk5GW7hnt2JIzijqfXQAndEpaiglibghNu92qrePrZ/VUXtl8FmiWA0Pki1xIza4Kst3J9Gxm26CNFtdAYcTwH4b1BiEXZWyoWyTux/pwkw54zaLdW1lna2RbWQovsJakHU8KoRv6lxs4l4KF+Y+lq0iZgPKdtx93eOeC3s7gmCMuWGLTDE2MmJDeE51DAMU1Wgeg4JoTCQ3h8R3L2i2hhuUzGyTHYXaMvsKRkFxNCm0+a5rZccsy+ONYNHnVzqmHWDxJ0uQ0AFweBgbH1mBoU0Qnobg1/MwYoQ5w/znDCVudap5oKbPOlnGh1qCgubCUVmUKYqmf7YRNH0U5Sw/XDcquQr0IozJblYKmjXMQR3MbVOymplS+UEdQO/h5ptpP0tbVSBONiiQraUMZWH28MbSSjKTSADkOuMJjZRM8r4cr+Khsk21TeVXdyUzHbxYFl/MW5MLJ9JyeJh0MlvTOofDcVYxxa2ZHNriZkyz/ujWF+1io2SlooirjkNgGtXJggPLzQklMMXL9luSG2QwMixTXWi2wm4wX+msNN1qZ+EM2VqbdXNvYDy1bmCQTcu9RqHszsvmceDcOoeTAbY3/PD5yY12NQzpC64C9GxgHB6ugicE308fLM/izvSbtEzgLqJfhXsqDnSS9zocJCBNQs9ufLzjL7fO+HQBRf+Uzwp7qhxOGeRkCwza/flFrw6IUa4OGPeOyRN6kCiYyiBa+t6G501lgPg6ob7HwvBglPt0YvAngOYJ5RJiTiPY5b2JwZrsgaOmHaOv2yzMbuylb9N+Xtlu26L0U+qKRPQtXhuWHDX8mgRdM8U1PzcTL0rHU0OT7sSx7jOIZGYgLkdm+X85SYaXSzAcEdwpRYbmKTZq9fmj2UwU93tSYmSX07t2kCXstQGbPz5MEyHnWtCLpDl+BmP36tbC8ANf0VxQsmUE9s7ErGpK43KD0dpG5YbZnApx7IJRiVgVwtTjlwZRMVpP7ox0M2iS9lHj+Bplj8NrBQXZQhxOuYJEPI3gqnk54Kag03ey8u5ISahfxClHOCzH3ARBVQvzCJPO57Gbr4N663CpeF4mO+NdspzNlPJ3vAxYdQyfznstccEJTZzmeQBzCYFE6oyQEqOkiffPyIslk1sHTb9LLb9HNiudnco9A142Nk7xcyaxdMAHY2ZfJZu1R/qmAqqxoi46V2Qyx3RLFlfNsiD14d6I61x73M4Ephz9dmbSKfmLupCNdpkvs65xy9b96Ivoq+ghGmerHYgbGC5lNCxnewtDbpUyCBldZ2L4VdnBzSFZFLOvXPtCKvHGNw3ptqFtPYd72Yp2SSnHeNJVP5aqXQhC2t0cAr9E3wy/OyAr2vhWv4ogYTgMn3XPFF3iJQZ2mZmcTkpYSU65l+w/YZ/MuBxvdQniKxK4xNBHp486sYw7rdS/IobfWzedKXV3HbZNXw7Pv0rOzd/a+91K3pCWHMiXIXnUFr7i4JPbdmHOfglKzlsUCJ99RJJ+ZQR20z+n6/CbHq6qOT7/5Ql73R4y+Ru95vSbC45kHpJ81ImMd3SkbNyEWQHVWo80341hN8kZFK26VE3wp1Rf9isjzLZWPmTePeNE7HU/egBhx3f07wM4x3dwhAexciyLUe7E844EdgwhoWf43faXvK6e4XYQBKm4M+tKdur+OF/wzbs7fkS/N4DuhyikysJqpuqlkD+D7V9EzWYlM9D864QGzPgjhBTZSQzdSp6vY+V6LjgkoKw7mL8Af4NXdYqse9krrlSwGRK8pFqlQqmIhUZrDn52vT02D7LTRcM63/O76fInZWUW2yOVo18T6m0XI73pIik8xjslFGPJa/h0TUgKIm8Ucw6HBmi5y8LFi2Fbsd8xioawnROVLLthXQQ2NqakQ6aLooHum+9ZE9xDTBkAs+30iHAnvZxXUZjnxH7+T6nsp98H9lPnk4zt3MzkT5874xVaJQqkSTdzSdv2W8m2J6zUEuVljFfNmMf8ipxBosQW21jrpSScp7KSNNjCko5oh4SLxnYv8nKNl9JyJVMvZPvoWFN/yde2OClFEU7miawBBw4zGzOxMM3P0vU5DlSCJoROIMd7GqzyKDetLW+cX2yDJs7JKRs5e7znKStxh1dSomclJ91amdRyRnxZFDUjtM/M87ZTcaOekgzuGGfJV00yYFIytEuaRtu6yM1CZJ03C3dOOnv5fKS342UtVnfc8xJNF2xXNZlHzfS5+fWA6l1PSbpk0UQ+q3Sry22/A4Yr6L6KqBDSlBMYx9g6D5foEHBGrJUlwduzMSpDHNK9UlZ6pGjmm8wOxdgWp1kwD3tHhMPpETXldPnQrIwbX0v5sH2rUTEZwpRHS+5jFEM30vQ1MjOa4LfyAHEUCP+MN6GVFKKyysVtu6KX3QfT9l5NvNOYMvIGefq0J89ncnemoLu6bZNf9JpgcqvdxSvZCSWzqdrklrzU0X0d/pA2ydVnl6zriKMEO9YNQh1alV46fUJ0rNH7aUbKnuyZPNELxhXymGFqZsb3Beyl3cSVN3akFx6aalXB8Gf1Rjxy5C4bb+ojH2sbGOsKBvnXsThGGRROvmWQlUTXeh1cD/2ex9w5lcPCJkxYyiXesl4+JRPREl7NXuWRYSBGw4TMp7E2EY4YQ6LCv44CQW2R2acWI0bX/gjj1ACGr7WSb5K6KbFuvajKHR+nGk2jMd5tyZSBjXVTbB3SBkn7iG8XVPbRE/bNsscSwqy0VMbrBtWB8/D9/7LtqiE=',
    'core/parallel.py':
        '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',
    'core/selfheal.py':
        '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',
}


def heal_new_files_3814():
    """Этап 0a-18 (v3.8.14): записать модули gui/manifest_memory/selfheal/parallel.

    Маркер v3.8.14 в первых 4000 символах — файлы не даунгрейдятся и не
    перезаписывают правки пользователя; каждый файл компилируется ПЕРЕД
    записью. Возвращает число записанных файлов.
    """
    written = 0
    for rel, b64 in NEW_FILES_B64_3814.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(b64)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.14 не читается ({e})?!')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.14 не компилируется '
                f'({e}) — запись отменена.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        if cur and 'v3.8.14' in cur[:4000]:
            continue
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src_new)
        written += 1
        say(f'Самолечение: {rel} — ЗАПИСАН (модуль 3.8.14: '
            f'GUI/манифест в памяти/самовосстановление/многопоточность).')
    if not written:
        say('Самолечение: модули 3.8.14 (gui/manifest_memory/selfheal/parallel) '
            'уже на месте.')
    return written


DOC_HEADER_3814 = r'''"""DeepClean — глубокая очистка Windows (v3.8.14: GUI — основной интерфейс, манифест в памяти, контейнер в контейнере, самовосстановление при первом запуске).'''
DOC_SEC_3814 = r'''Что нового в v3.8.14 (GUI, манифест в памяти, самовосстановление):
- ГРАФИЧЕСКИЙ ИНТЕРФЕЙС (core/gui.py, tkinter — только стандартная
  библиотека, без бинарных пакетов): двойной клик по DeepClean.exe без
  аргументов открывает ОКНО — выбор уровня L1/L2/L3 или отдельных
  модулей, журнал прогона, сухой прогон и авто-подтверждение, полная
  проверка всего, карантин/откат, настройки, отчёт; движок работает в
  ФОНОВОМ ПОТОКЕ (интерфейс не замерзает, вывод читается живьём);
  --console открывает прежнее меню; в исходниках без флагов — меню
  (режим разработки); --gui форсирует окно;
- МАНИФЕСТ В ПАМЯТИ (core/manifest_memory.py): SHA256SUMS вшит
  ВНУТРИ DeepClean.exe подписанным трейлером (HMAC-SHA256 от секрета
  контейнера — подделать нельзя); хэши всех файлов дистрибутива + хэш
  «чистого» тела exe (ловит ЛЮБУЮ правку exe вне привязки); сверка
  при старте — многопоточная; подменённый дисковый SHA256SUMS.json
  молча восстанавливается из памяти — подменять больше нечего;
  нарушение — самовосстановление, затем отказ (код 89);
- КОНТЕЙНЕР В КОНТЕЙНЕРЕ (core/payload.py): deepclean_data.dat — ДВА
  независимых слоя AES-256-GCM (внешний шифрует внутренний контейнер);
  подмена любого байта любого слоя ловится тегом;
- САМОВОССТАНОВЛЕНИЕ (core/selfheal.py): первый настоящий запуск
  создаёт шифрованные копии exe В РАЗНЫХ МЕСТАХ профиля
  (LOCALAPPDATA и APPDATA — dc_self_*.bin, ключ выводится из отпечатка
  ЭТОЙ машины — на чужой машине копии не читаются); при нарушении
  целостности exe восстанавливается из ближайшей здоровой копии;
  --remove-self удаляет все копии; нет записей автозапуска — запуск
  только явным действием пользователя;
- МНОГОПОТОЧНАЯ СИСТЕМА (core/parallel.py): единый пул воркеров —
  параллельная сверка хэшей дистрибутива, фоновые прогоны GUI;
- СБОРКА (BUILD.py): привязка дерева сборки к машине (build_machine.key,
  перенос дерева на другую машину не собирается — --rebind-build),
  трейлер манифеста в exe, вложенный контейнер, новые флаги
  --flat-container / --no-build-bind / --rebind-build.'''
GUI_FLAGS_3814 = r'''    # v3.8.14: GUI — основной интерфейс; консоль — канал восстановления
    p.add_argument('--gui', action='store_true',
                   help='открыть графический интерфейс (окно выбора уровня и модулей)')
    p.add_argument('--console', action='store_true',
                   help='консольное меню (безопасный режим Windows, расписания, диагностика)')
    p.add_argument('--remove-self', action='store_true',
                   help='удалить все защищённые копии самовосстановления (recovery)')'''
HOOK_SELFREMOVE_3814 = r'''    # v3.8.14: снятие самовосстановления — обслуживание на любой машине
    # (копии читаются только на своей машине, удаление честно везде).
    if getattr(args, 'remove_self', False):
        from core import selfheal
        return selfheal.cli_remove()'''
HOOK_GUARD_3814 = r'''    # v3.8.14: МАНИФЕСТ В ПАМЯТИ — подписанный трейлер внутри exe:
    # сверка ПОДОБНЫХ файлов и «чистого» тела exe многопоточно ДО
    # привязки первого запуска (подменённый exe не может перезакрепиться);
    # подменённый дисковый SHA256SUMS.json молча восстанавливается из
    # памяти; нарушение — самовосстановление из защищённых копий, затем
    # отказ (код 89). В исходниках — молча на месте.
    try:
        from core import manifest_memory
        manifest_memory.guard()
    except SystemExit:
        raise
    except Exception:
        pass  # манифест в памяти не должен мешать режиму разработки'''
HOOK_SELFHEAL_3814 = r'''    # v3.8.14: САМОВОССТАНОВЛЕНИЕ — первый настоящий запуск создаёт
    # шифрованные копии exe В РАЗНЫХ МЕСТАХ профиля (ключ — отпечаток
    # этой машины); далее копии тихо обслуживаются (обновление/ремонт);
    # носитель «только чтение» — молча без копий (как firstrun).
    try:
        from core import selfheal
        selfheal.startup()
    except SystemExit:
        raise
    except Exception:
        pass  # самовосстановление не должно мешать работе'''
GUI_BRANCH_3814 = r'''    # v3.8.14: GUI — основной интерфейс: двойной клик без аргументов в
    # собранном виде открывает окно (движок — в фоновом потоке);
    # --console оставляет прежнее меню (безопасный режим Windows,
    # расписания, автоматизация); любой другой флаг — сценарный CLI.
    if _wants_gui(args):
        code = launch_gui(app, args)
        maybe_save_report(app, args)
        return code
    code = interactive(app, args)
    maybe_save_report(app, args)
    return code'''
GUI_FUNCS_3814 = r'''def _wants_gui(args):
    """Открыть GUI? (v3.8.14): --console и DEEPCLEAN_GUI=0 — всегда меню;

    --gui — всегда окно; собранный exe БЕЗ аргументов (двойной клик) —
    окно; исходники и сценарные флаги — консоль/меню.
    """
    if getattr(args, 'console', False):
        return False
    if os.environ.get('DEEPCLEAN_GUI') == '0':
        return False
    if getattr(args, 'gui', False):
        return True
    try:
        from core import firstrun
        if firstrun.frozen() and not (sys.argv[1:] or []):
            return True
    except Exception:
        pass
    return False


def launch_gui(app, args):
    """Открыть графический интерфейс (tkinter, фоновый поток движка).

    Обработчики — те же функции автопилота, что и в консоли (run_auto_flow,
    fullcheck, rollback_quarantine, настройки, отчёт): GUI — только
    оболочка, логика одна. Сбой tkinter — честное сообщение и консольное
    меню (продукт остаётся работоспособен без GUI).
    """
    from core import gui
    opts = {'yes': bool(args.yes), 'dry': bool(getattr(app, 'dry_run', False))}

    def _run_level(lvl):
        try:
            # GUI — без виснущих консольных вопросов: либо авто-подтверждение
            # рискованного (галка), либо рискованное тихо пропускается.
            args.yes = bool(args.yes) or bool(opts.get('yes'))
            app.dry_run = bool(getattr(app, 'dry_run', False)) or bool(opts.get('dry'))
            if not args.yes and not args.silent and not app.dry_run:
                args.silent = True
            return run_auto_flow(app, args, lvl)
        except KeyboardInterrupt:
            return 0
        except Exception as e:
            print(f'Сбой уровня L{lvl} (изолирован): {type(e).__name__}: {e}')
            return 1

    def _run_diag():
        try:
            from core import fullcheck
            return fullcheck.cli(args)
        except Exception as e:
            print(f'Сбой полной проверки (изолирован): {type(e).__name__}: {e}')
            return 1

    def _run_modules(keys):
        try:
            mods = by_keys(keys)
            app.level = 3
            app.level_name = 'custom'
            app.begin_run('custom')
            return run(app, mods, args)
        except Exception as e:
            print(f'Сбой прогона модулей (изолирован): {type(e).__name__}: {e}')
            return 1

    def _rollback(sel):
        try:
            return rollback_quarantine(app, sel,
                                       assume_yes=bool(args.yes or opts.get('yes')))
        except Exception as e:
            print(f'Сбой отката (изолирован): {type(e).__name__}: {e}')
            return 1

    def _export_settings(path):
        ok, note = export_settings(app, path)
        print(f'Экспорт настроек: {"выполнен" if ok else "ОШИБКА записи"} — {note}')
        return 0 if ok else 2

    def _import_settings(path):
        ok, note = import_settings(app, path)
        print(f'Импорт настроек: {"выполнен" if ok else "ОШИБКА"} — {note}')
        return 0 if ok else 2

    def _reset_settings():
        reset_session_settings(app)
        print('Настройки: сброшены к заводским (текущая сессия).')
        return 0

    def _report(path):
        try:
            p = path or default_report_path()
            save_session_report(app, p)
            print(f'Отчёт сессии: {p}')
            return 0
        except Exception as e:
            print(f'Отчёт: ОШИБКА — {e}')
            return 2

    handlers = {
        'run_level': _run_level,
        'run_diag': _run_diag,
        'run_modules': _run_modules,
        'rollback': _rollback,
        'export_settings': _export_settings,
        'import_settings': _import_settings,
        'reset_settings': _reset_settings,
        'report': _report,
    }
    meta = {'version': VERSION, 'admin': bool(app.admin),
            'expert': bool(getattr(args, 'expert', False))}
    try:
        return gui.launch(handlers, modules=MODULES, meta=meta, opts=opts)
    except Exception as e:
        print(f'GUI недоступен: {type(e).__name__}: {e}')
        print('Продолжаю в консольном меню (--console — закрепить выбор).')
        return interactive(app, args)'''
INTEGRITY_SKIPNAMES_3814 = r'''# Файлы вне манифеста по имени: привязка дерева сборки к машине (v3.8.14)
# создаётся ЛОКАЛЬНО на машине сборки и в перенос проекта не входит.
SKIP_NAMES = {'build_machine.key'}


'''
INTEGRITY_ITER_SKIP_3814 = r'''            if fn in SKIP_NAMES:
                continue
'''
PAYLOAD_NESTED_3814 = r'''NESTED_OUTER_DOMAIN = b'DeepClean/nested-container/outer/v1'
NESTED_INNER_DOMAIN = b'DeepClean/nested-container/inner/v1'


def nested_outer_secret(secret):
    """Секрет ВНЕШНЕГО слоя контейнера-в-контейнере (v3.8.14).

    PBKDF2 от секрета сборки с отдельным доменом: знание открытой
    производной не раскрывает слой; оба слоя выводятся независимо.
    """
    import hashlib
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', secret, NESTED_OUTER_DOMAIN, 1, dklen=32)


def nested_inner_secret(secret):
    """Секрет ВНУТРЕННЕГО слоя контейнера-в-контейнере (v3.8.14)."""
    import hashlib
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', secret, NESTED_INNER_DOMAIN, 1, dklen=32)


def pack_nested(blob, secret):
    """Собрать КОНТЕЙНЕР В КОНТЕЙНЕРЕ: два независимых слоя AES-256-GCM.

    Внутренний слой: данные продукта; внешний слой: шифрует внутренний
    контейнер целиком. Извлечение без секрета даёт только шифротекст
    в шифротексте; подмена любого байта ЛЮБОГО слоя ловится тегом.
    """
    inner = crypter.encrypt(nested_inner_secret(secret), blob)
    return crypter.encrypt(nested_outer_secret(secret), inner)


def unpack(blob, secret):
    """Разобрать контейнер: вложенный (v3.8.14) или плоский (совместимость).

    Порядок честный: сначала внешний слой вложенной схемы; если байты —
    плоский контейнер (сборки до 3.8.14), внешний слой не расшифровывается
    и данные читаются старой схемой одним слоем. Подмена — ValueError.
    """
    try:
        outer = crypter.decrypt(nested_outer_secret(secret), blob)
        if outer[:len(crypter.MAGIC)] == crypter.MAGIC:
            return crypter.decrypt(nested_inner_secret(secret), outer)
    except ValueError:
        pass
    return crypter.decrypt(secret, blob)'''
PAYLOAD_LOAD_OLD_3814 = r'''    try:
        blob = crypter.decrypt_file(path, effective_secret(secret))
        out['data'] = json.loads(blob.decode('utf-8'))
        out['ok'] = True
'''
PAYLOAD_LOAD_NEW_3814 = r'''    try:
        with open(path, 'rb') as fh:
            blob = fh.read()
        data = unpack(blob, effective_secret(secret))
        out['data'] = json.loads(data.decode('utf-8'))
        out['ok'] = True
'''
TESTS_3814_SRC = r'''# --- 3.8.14: GUI, манифест в памяти, контейнер в контейнере, самовосстановление, многопоточность ---

@test
def t_version_3814():
    """Версия 3.8.14: константа + docstring-раздел новинок."""
    from core.consts import VERSION
    assert VERSION == '3.8.14', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert 'Что нового в v3.8.14' in doc, 'в docstring нет раздела 3.8.14'
    assert 'ГРАФИЧЕСКИЙ ИНТЕРФЕЙС' in doc and 'core/gui.py' in doc, 'GUI не описан'
    assert 'МАНИФЕСТ В ПАМЯТИ' in doc and 'КОНТЕЙНЕР В КОНТЕЙНЕРЕ' in doc, \
        'манифест в памяти / контейнер не описаны'
    assert 'САМОВОССТАНОВЛЕНИЕ' in doc and '--remove-self' in doc, \
        'самовосстановление не описано'


@test
def t_parallel_pool_map():
    """core/parallel: пул воркеров — порядок, прогресс, авт. размер."""
    from core import parallel
    items = list(range(50))
    seen = []
    out = parallel.map_workers(lambda x: x * 2, items, workers=4,
                               on_progress=lambda i, t: seen.append((i, t)))
    assert out == [x * 2 for x in items], 'порядок результата потерян'
    assert seen and seen[-1] == (50, 50), seen[-1]
    assert 1 <= parallel.default_workers() <= 8
    assert parallel.map_workers(lambda x: x, [], workers=4) == []
    # одна задача / один воркер — последовательный путь без пула
    assert parallel.map_workers(lambda x: x + 1, [7], workers=1) == [8]


@test
def t_parallel_hash_files():
    """core/parallel: параллельный SHA-256 набора файлов."""
    import hashlib as _hl
    from core import parallel
    tmp = tempfile.mkdtemp(prefix='dc_par_')
    try:
        paths = []
        for i in range(6):
            p = os.path.join(tmp, 'f%d.bin' % i)
            with open(p, 'wb') as fh:
                fh.write(os.urandom(4096))
            paths.append(p)
        got = parallel.hash_files(paths)
        assert set(got) == set(paths)
        for p in paths:
            assert got[p] == _hl.sha256(open(p, 'rb').read()).hexdigest()
        missing = os.path.join(tmp, 'no-such.bin')
        assert parallel.hash_files([missing]) == {missing: ''}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_manifest_trailer_roundtrip():
    """Манифест в памяти: трейлер — сборка/разбор/подпись HMAC."""
    from core import manifest_memory as mm
    files = {'python313.dll': 'a' * 64, 'deepclean_data.dat': 'b' * 64}
    tr = mm.build_trailer(files, 'sec-теста', '9.9.9', exe_base_sha256='c' * 64)
    assert tr.startswith(mm.TRAILER_MAGIC) and tr.endswith(mm.TRAILER_MAGIC)
    parsed = mm.parse_trailer(tr)
    assert parsed and parsed['files'] == files and parsed['version'] == '9.9.9'
    assert parsed['exe_base_sha256'] == 'c' * 64
    assert mm.verify_signature(parsed, 'sec-теста') is True
    assert mm.verify_signature(parsed, 'другой-секрет') is False
    assert mm.parse_trailer(b'MZ' + os.urandom(256)) is None
    assert mm.parse_trailer(None) is None


@test
def t_manifest_trailer_tamper():
    """Манифест в памяти: подмена тела трейлера и усечение."""
    from core import manifest_memory as mm
    tr = mm.build_trailer({'x.dll': 'a' * 64}, 's', '1')
    bad = tr[:-40] + bytes([tr[-40] ^ 0xFF]) + tr[-39:]
    parsed = mm.parse_trailer(bad)
    if parsed is not None:
        assert mm.verify_signature(parsed, 's') is False, 'подменённый трейлер подписан'
    assert mm.parse_trailer(tr[:-5]) is None
    # вырезание идемпотентно: strip возвращает «чистые» байты
    base = b'MZ' + os.urandom(512)
    assert mm.trailer_strip(base + tr) == base
    assert mm.trailer_strip(base) == base
    assert mm.base_bytes(base + tr) == base


@test
def t_manifest_trailer_with_binding():
    """Трейлер и блоб привязки firstrun соседствуют: трейлер ПЕРЕД блобом."""
    from core import firstrun, manifest_memory as mm
    base = b'MZ' + os.urandom(512)
    tr = mm.build_trailer({'x.dll': 'a' * 64}, 's', '1', exe_base_sha256='d' * 64)
    blob = firstrun.blob_build({'mode': 'pc', 'hwid': 'e' * 64, 'ts': 1, 'v': 1})
    data = base + tr + blob
    parsed = mm.parse_trailer(data)
    assert parsed and parsed['files'] == {'x.dll': 'a' * 64}
    assert mm.verify_signature(parsed, 's') is True
    assert mm.base_bytes(data) == base, '«чистые» байты — без трейлера и блоба'
    # firstrun по-прежнему читает свой блоб из самого конца
    assert firstrun.blob_parse(data) == {'mode': 'pc', 'hwid': 'e' * 64, 'ts': 1, 'v': 1}


@test
def t_manifest_verify_dist_and_restore():
    """Манифест в памяти: сверка файлов, подмена, реген дисковой проекции."""
    import hashlib
    from core import manifest_memory as mm
    from core import parallel, payload
    tmp = tempfile.mkdtemp(prefix='dc_mm_')
    try:
        base = b'MZ' + os.urandom(700000)
        exe = os.path.join(tmp, 'DeepClean.exe')
        dll = os.path.join(tmp, 'python313.dll')
        dat = os.path.join(tmp, 'deepclean_data.dat')
        dll_bytes = b'DLL' + os.urandom(4096)
        dat_bytes = b'DAT' + os.urandom(4096)
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)
        with open(dat, 'wb') as fh:
            fh.write(dat_bytes)
        files = {'python313.dll': hashlib.sha256(dll_bytes).hexdigest(),
                 'deepclean_data.dat': hashlib.sha256(dat_bytes).hexdigest()}
        secret = payload.effective_secret('')
        tr = mm.build_trailer(files, secret, '3.8.14',
                              exe_base_sha256=hashlib.sha256(base).hexdigest())
        with open(exe, 'wb') as fh:
            fh.write(base + tr)
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert checked == 2 and not problems, problems
        # 1) подмена файла дистрибутива ловится
        with open(dll, 'ab') as fh:
            fh.write(b'!')
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert problems and any('python313.dll' in p for p in problems), problems
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)
        # 2) подмена дискового SHA256SUMS.json — реген из манифеста в памяти
        with open(os.path.join(tmp, mm.DISK_MANIFEST), 'w', encoding='utf-8') as fh:
            fh.write('{"подменено": true}')
        assert mm.disk_manifest_stale(exe, secret=secret) is True
        assert mm.restore_disk_manifest(exe, secret=secret) is True
        assert mm.disk_manifest_stale(exe, secret=secret) is False
        with open(os.path.join(tmp, mm.DISK_MANIFEST), encoding='utf-8') as fh:
            disk = json.load(fh)
        assert disk.get('python313.dll') == files['python313.dll']
        assert disk.get('DeepClean.exe') == parallel.sha256_file(exe)
        # 3) правка ТЕЛА exe (вне привязки) ловится exe_base_sha256
        bad_base = bytearray(base)
        bad_base[100] ^= 0xFF
        with open(exe, 'wb') as fh:
            fh.write(bytes(bad_base) + tr)
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert any('тело DeepClean.exe' in p for p in problems), problems
        # 4) хвост после трейлера — трейлер не находится
        with open(exe, 'ab') as fh:
            fh.write(b'JUNK')
        checked, problems = mm.verify_dist(exe, secret=secret)
        assert problems and problems[0] == 'трейлер манифеста отсутствует'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_nested_container_cycle():
    """Контейнер в контейнере: pack/unpack + плоская совместимость + подмена."""
    from core import crypter, payload
    blob = payload.build_payload_blob('9.9.9', {'DeepClean.exe': 'a' * 64}, notes='тест')
    nested = payload.pack_nested(blob, 'sec-вложенный')
    assert nested.startswith(crypter.MAGIC), 'внешний слой — контейнер DeepClean'
    assert payload.unpack(nested, 'sec-вложенный') == blob
    # плоский контейнер (сборки до 3.8.14) читается той же функцией
    flat = crypter.encrypt('sec-вложенный', blob)
    assert payload.unpack(flat, 'sec-вложенный') == blob
    # чужой секрет не проходит ни один слой
    try:
        payload.unpack(nested, 'чужой')
        raise AssertionError('чужой секрет принят')
    except ValueError:
        pass
    # подмена байта внешнего слоя ловится тегом
    bad = nested[:-3] + bytes([nested[-3] ^ 0xFF]) + nested[-2:]
    try:
        payload.unpack(bad, 'sec-вложенный')
        raise AssertionError('подмена внешнего слоя не поймана')
    except ValueError:
        pass


@test
def t_nested_container_load_payload():
    """load_payload читает вложенный контейнер; подмена — ошибка; плоский — ок."""
    from core import crypter, payload
    tmp = tempfile.mkdtemp(prefix='dc_nc_')
    try:
        blob = payload.build_payload_blob('7.7.7', {'DeepClean.exe': 'f' * 64})
        p = os.path.join(tmp, payload.PAYLOAD_FILE)
        with open(p, 'wb') as fh:
            fh.write(payload.pack_nested(blob, payload.effective_secret('')))
        res = payload.load_payload(base=tmp)
        assert res['present'] and res['ok'], res
        assert res['data']['version'] == '7.7.7'
        # подмена байта — тег не сходится
        raw = bytearray(open(p, 'rb').read())
        raw[40] ^= 0xFF
        with open(p, 'wb') as fh:
            fh.write(bytes(raw))
        res2 = payload.load_payload(base=tmp)
        assert res2['present'] and not res2['ok'] and res2['error']
        # плоский контейнер (до 3.8.14) — обратная совместимость
        with open(p, 'wb') as fh:
            fh.write(crypter.encrypt(payload.effective_secret(''), blob))
        res3 = payload.load_payload(base=tmp)
        assert res3['ok'] and res3['data']['version'] == '7.7.7'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfheal_backup_cycle():
    """Самовосстановление: копии по разным местам, шифрование, идемпотентность."""
    from core import selfheal
    tmp = tempfile.mkdtemp(prefix='dc_sh_')
    try:
        os.makedirs(os.path.join(tmp, 'loc1'))
        os.makedirs(os.path.join(tmp, 'loc2'))
        r1 = os.path.join(tmp, 'loc1', 'DeepClean', 'recovery')
        r2 = os.path.join(tmp, 'loc2', 'DeepClean', 'recovery')
        env = {'LOCALAPPDATA': os.path.join(tmp, 'loc1'),
               'APPDATA': os.path.join(tmp, 'loc2')}
        assert selfheal.locations(env) == [r1, r2], selfheal.locations(env)
        exe = os.path.join(tmp, 'DeepClean.exe')
        exe_bytes = b'MZ' + os.urandom(2048)
        with open(exe, 'wb') as fh:
            fh.write(exe_bytes)
        n = selfheal.create_backups(exe, roots=[r1, r2], secret='машинный-ключ',
                                    version='3.8.14')
        assert n == 2, n
        backups = selfheal.collect_backups(roots=[r1, r2], secret='машинный-ключ')
        assert len(backups) == 2
        meta, data = backups[0][1], backups[0][2]
        assert data == exe_bytes, 'копия не совпадает байт-в-байт'
        assert meta['version'] == '3.8.14'
        assert meta['exe_sha256'] == selfheal.sha256_bytes(exe_bytes)
        # копия зашифрована: открытых байт exe в файле нет
        with open(os.path.join(r1, 'dc_self_1.bin'), 'rb') as fh:
            raw = fh.read()
        assert exe_bytes[:64] not in raw, 'копия хранит exe открытым текстом'
        # идемпотентность: свежая копия не перезаписывается
        assert selfheal.create_backups(exe, roots=[r1, r2],
                                       secret='машинный-ключ') == 0
        # чужая машина (другой ключ) копию не читает
        assert selfheal.read_backup(os.path.join(r1, 'dc_self_1.bin'),
                                    'чужой-ключ') is None
        # кадр: сборка/разбор — чистые функции
        frame = selfheal.backup_frame(exe_bytes, '1.0', 'a' * 64, ts=5)
        assert frame.startswith(selfheal.BACKUP_MAGIC)
        parsed = selfheal.backup_parse(frame)
        assert parsed and parsed[0]['ts'] == 5 and parsed[1] == exe_bytes
        assert selfheal.backup_parse(b'nope') is None
        # в исходниках стартовый крюк молча на месте
        assert selfheal.startup(exe_path=exe) is None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_selfheal_restore_and_remove():
    """Самовосстановление: восстановление exe из копии + --remove-self."""
    import hashlib
    from core import manifest_memory as mm
    from core import payload, selfheal
    tmp = tempfile.mkdtemp(prefix='dc_shr_')
    try:
        base = b'MZ' + os.urandom(150000)
        exe = os.path.join(tmp, 'DeepClean.exe')
        dll = os.path.join(tmp, 'python313.dll')
        dll_bytes = b'DLL' + os.urandom(1024)
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)
        files = {'python313.dll': hashlib.sha256(dll_bytes).hexdigest()}
        secret = payload.effective_secret('')
        tr = mm.build_trailer(files, secret, '3.8.14',
                              exe_base_sha256=hashlib.sha256(base).hexdigest())
        good = base + tr
        with open(exe, 'wb') as fh:
            fh.write(good)
        r1 = os.path.join(tmp, 'loc1', 'recovery')
        r2 = os.path.join(tmp, 'loc2', 'recovery')
        assert selfheal.create_backups(exe, roots=[r1, r2],
                                       version='3.8.14') == 2
        # повреждение exe → восстановление байт-в-байт из копии
        with open(exe, 'wb') as fh:
            fh.write(b'TAMPERED' + os.urandom(100))
        assert selfheal.attempt_restore(exe, 'тестовое повреждение',
                                        roots=[r1, r2]) is True
        with open(exe, 'rb') as fh:
            assert fh.read() == good, 'exe не восстановлен байт-в-байт'
        # без копий восстановление невозможно (честный False)
        assert selfheal.attempt_restore(exe, 'нет копий', roots=[]) is False
        # --remove-self: все копии и каталоги удалены
        n = selfheal.remove_all(roots=[r1, r2])
        assert n == 2, n
        assert selfheal.collect_backups(roots=[r1, r2]) == []
        assert not os.path.isdir(r1) and not os.path.isdir(r2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_gui_model_pure():
    """GUI: модель без дисплея — строки модулей, уровни, выбор ключей."""
    from core import gui
    mods = [{'key': 'k1', 'id': 'M01', 'level': 1, 'name': 'Один', 'risk': 'low', 'admin': False},
            {'key': 'k2', 'id': 'M02', 'level': 2, 'name': 'Два', 'risk': 'low', 'admin': True},
            {'key': 'k3', 'id': 'M03', 'level': 3, 'name': 'Три', 'risk': 'low', 'admin': False}]
    rows = gui.module_rows(mods)
    assert [r['key'] for r in rows] == ['k1', 'k2', 'k3']
    assert all(r['on'] is False for r in rows)
    assert gui.level_counts(rows) == {1: 1, 2: 1, 3: 1}
    assert gui.selected_keys(rows) == []
    rows[1]['on'] = True
    assert gui.selected_keys(rows) == ['k2']
    # реестр продукта: 95 модулей, все с ключами, выбор пуст
    from modules import MODULES
    real_rows = gui.module_rows(MODULES)
    assert len(real_rows) == 95, len(real_rows)
    assert all(r['key'] for r in real_rows)
    assert gui.selected_keys(real_rows) == []


@test
def t_gui_queue_log():
    """GUI: QueueLog — потокобезопасный журнал (write из потока → lines)."""
    import threading
    from core import gui
    q = gui.QueueLog()
    q.write('строка 1\n')
    q.write('строка 2\n')
    q.flush()
    assert q.lines() == ['строка 1\n', 'строка 2\n']
    assert q.lines() == [], 'забранное из очереди не удаляется'

    def _w():
        for i in range(50):
            q.write('t%d\n' % i)

    t = threading.Thread(target=_w)
    t.start()
    t.join()
    got = q.lines()
    assert len(got) == 50 and got[0] == 't0\n' and got[-1] == 't49\n'


@test
def t_gui_wiring_and_flags():
    """GUI: флаги --gui/--console/--remove-self и подключение в main()."""
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    assert "'--gui'" in src and "'--console'" in src and "'--remove-self'" in src
    assert '_wants_gui(args)' in src and 'launch_gui(app, args)' in src
    assert 'manifest_memory.guard()' in src, 'крюк манифеста в памяти не подключён'
    assert 'selfheal.startup()' in src, 'крюк самовосстановления не подключён'
    args = DC.build_parser().parse_args(['--gui', '--console'])
    assert args.gui is True and args.console is True and args.remove_self is False
    args2 = DC.build_parser().parse_args(['--remove-self'])
    assert args2.remove_self is True
    assert callable(DC._wants_gui) and callable(DC.launch_gui)
    # --console всегда меню; --gui всегда окно; исходники без флагов — меню
    assert DC._wants_gui(DC.build_parser().parse_args(['--console'])) is False
    assert DC._wants_gui(DC.build_parser().parse_args(['--gui'])) is True
    assert DC._wants_gui(DC.build_parser().parse_args([])) is False


@test
def t_build_flags_3814():
    """BUILD.py: флаги безопасности 3.8.14 + трейлер + вложенный контейнер."""
    src = open(os.path.join(HERE, 'BUILD.py'), encoding='utf-8').read()
    assert "'--flat-container'" in src, 'нет флага --flat-container'
    assert "'--no-build-bind'" in src and "'--rebind-build'" in src, 'нет флагов привязки'
    assert 'build_trailer' in src, 'финализация не вшивает трейлер манифеста'
    assert 'pack_nested' in src, 'сборка не использует контейнер в контейнере'
    assert 'build_machine_guard' in src and 'build_machine.key' in src
    assert 'def heal_new_files_3814' in src and 'def heal_tests_3814' in src
    # константа onefile-отключения манифеста в памяти вшивается в стайдинг
    assert 'MANIFEST_MEMORY_OFF' in src and 'inject_manifest_guard' in src


@test
def t_build_machine_guard_cycle():
    """BUILD.py: привязка дерева сборки — создание, подтверждение, отказ, rebind."""
    import importlib.util as _u
    spec = _u.spec_from_file_location('BUILD_bind_guard', os.path.join(HERE, 'BUILD.py'))
    bp = _u.module_from_spec(spec)
    spec.loader.exec_module(bp)
    tmp = tempfile.mkdtemp(prefix='dc_bb_')
    _say = bp.say
    bp.say = lambda m: None
    try:
        key = os.path.join(tmp, 'build_machine.key')

        class _A:
            no_build_bind = False
            rebind_build = False

        # 1) первый запуск — привязка создаётся
        assert bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-ONE',
                                      path=key) is True
        assert os.path.isfile(key)
        # 2) та же машина — сборка разрешена
        assert bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-ONE',
                                      path=key) is True
        # 3) другая машина (украденное дерево) — отказ SystemExit
        try:
            bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-TWO', path=key)
            raise AssertionError('перенос дерева не заблокирован')
        except SystemExit:
            pass
        # 4) подделанный жетон — отказ
        with open(key, 'w', encoding='utf-8') as fh:
            json.dump({'v': 1, 'fp': 'FP-ONE', 'salt': '00' * 16,
                       'token': 'nope', 'ts': 1}, fh)
        try:
            bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-ONE', path=key)
            raise AssertionError('подделанный жетон принят')
        except SystemExit:
            pass
        # 5) --rebind-build — новая машина закрепляется

        class _R:
            no_build_bind = False
            rebind_build = True

        assert bp.build_machine_guard(_R(), fingerprint_fn=lambda: 'FP-TWO',
                                      path=key) is True
        assert bp.build_machine_guard(_A(), fingerprint_fn=lambda: 'FP-TWO',
                                      path=key) is True
        # 6) --no-build-bind — без привязки

        class _N:
            no_build_bind = True
            rebind_build = False

        assert bp.build_machine_guard(_N(), fingerprint_fn=lambda: 'FP-X',
                                      path=key) is True
        # манифест исходников не включает ключ привязки
        from core import integrity
        with open(os.path.join(tmp, 'probe.py'), 'w', encoding='utf-8') as fh:
            fh.write('x = 1\n')
        rels = [rel for rel, _f in integrity.iter_files(tmp)]
        assert 'build_machine.key' not in rels and 'probe.py' in rels, rels
    finally:
        bp.say = _say
        shutil.rmtree(tmp, ignore_errors=True)


'''


def _3814_write(rel, src, what):
    """Записать файл 3.8.14 — только если новый текст компилируется."""
    path = os.path.join(ROOT, *rel.split('/'))
    if rel.endswith('.py'):
        try:
            compile(src, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение 3.8.14: {rel} — после правок не компилируется '
                f'({e}) — запись отменена.')
            return 0
    try:
        with open(path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src)
    except OSError as e:
        say(f'Самолечение 3.8.14: {rel} — записать не удалось ({e}).')
        return 0
    say(f'Самолечение 3.8.14: {rel} — {what}.')
    return 1


def _3814_patch(src, marker, anchor, insert, before=False, last=False):
    """Вставить insert у якоря, если маркера нет. (src, ok|'уже'|False)."""
    if marker in src:
        return src, 'уже'
    i = src.rfind(anchor) if last else src.find(anchor)
    if i < 0:
        return src, False
    pos = i if before else i + len(anchor)
    return src[:pos] + insert + src[pos:], True


def _3814_replace(src, marker, old, new):
    """Заменить old на new, если маркера нет. (src, ok|'уже'|False)."""
    if marker in src:
        return src, 'уже'
    i = src.find(old)
    if i < 0:
        return src, False
    return src[:i] + new + src[i + len(old):], True


def heal_3814_patches():
    """Этап 0a-19 (v3.8.14): подключить GUI, манифест в памяти, самовосстановление.

    Идемпотентные точечные патчи: версия consts, докстринг DeepClean,
    флаги --gui/--console/--remove-self, крюки manifest_memory.guard() и
    selfheal.startup(), GUI-ветка main(), функции _wants_gui/launch_gui,
    SKIP_NAMES в core/integrity.py. Патч не ложится — честное сообщение,
    проверка остаётся тестам ЭТАПА 0b. Возвращает число записанных файлов.
    """
    changed = 0
    # 1) core/consts.py — версия 3.8.14
    rel = 'core/consts.py'
    try:
        with open(os.path.join(ROOT, rel), encoding='utf-8') as fh:
            src = fh.read()
        if "VERSION = '3.8.14'" not in src:
            src2, k = re.subn(r"VERSION = '3\.8\.\d+'",
                              "VERSION = '3.8.14'", src, count=1)
            if k:
                changed += _3814_write(rel, src2, 'версия 3.8.14')
            else:
                say('Самолечение 3.8.14: consts.py — версия не найдена '
                    '(файл изменён вручную).')
    except OSError:
        say('Самолечение 3.8.14: core/consts.py не найден — версия не поднята.')
    # 2) DeepClean.py — GUI + манифест в памяти + самовосстановление
    rel = 'DeepClean.py'
    try:
        with open(os.path.join(ROOT, rel), encoding='utf-8') as fh:
            src = fh.read()
    except OSError:
        say('Самолечение 3.8.14: DeepClean.py не найден — патчи не применены.')
        src = None
    if src is not None:
        orig = src
        # 2a) докстринг: заголовок (заменой первой строки) + раздел 3.8.14
        if '(v3.8.14' not in src[:400]:
            first = src.split('\n', 1)[0]
            src = DOC_HEADER_3814 + '\n' + src[len(first) + 1:]
        src, res = _3814_patch(src, 'Что нового в v3.8.14',
                               '\nЧто нового в v3.8.13',
                               '\n' + DOC_SEC_3814 + '\n', before=True)
        # 2b) флаги --gui/--console/--remove-self
        src, res = _3814_patch(src, "'--remove-self'",
                               "    p.add_argument('--show-binding', action='store_true',\n"
                               "                   help='показать состояние привязки продукта (первый запуск)')\n",
                               '\n' + GUI_FLAGS_3814 + '\n')
        # 2c) снятие самовосстановления + манифест в памяти (после selfdeploy)
        src, res = _3814_patch(src, 'selfheal.cli_remove()',
                               '        from core import selfdeploy\n'
                               '        return selfdeploy.cli(args)\n',
                               '\n' + HOOK_SELFREMOVE_3814 + '\n' + HOOK_GUARD_3814 + '\n')
        # 2d) стартовый крюк самовосстановления (после firstrun)
        src, res = _3814_patch(src, 'selfheal.startup()',
                               '    # v3.8.8: АНТИ-ТАМПЕР — DLL-инъекции из user-каталогов и отладчики',
                               HOOK_SELFHEAL_3814 + '\n\n', before=True)
        # 2e) GUI-ветка в конце main()
        src, res = _3814_patch(
            src, '_wants_gui(args)',
            '    code = interactive(app, args)\n'
            '    maybe_save_report(app, args)\n'
            '    return code\n',
            GUI_BRANCH_3814 + '\n', last=True)
        # 2f) функции _wants_gui/launch_gui
        src, res = _3814_patch(src, 'def _wants_gui(', 'def _pause_after_work():',
                               GUI_FUNCS_3814 + '\n\n\n', before=True)
        if src != orig:
            changed += _3814_write(rel, src, 'GUI + манифест в памяти + самовосстановление')
        elif 'selfheal.startup()' not in src or 'def _wants_gui(' not in src:
            say('Самолечение 3.8.14: DeepClean.py — патчи не легли (файл '
                'изменён вручную); проверка остаётся тестам ЭТАПА 0b.')
    # 3) core/payload.py — контейнер в контейнере + загрузка двухслойного
    rel = 'core/payload.py'
    try:
        with open(os.path.join(ROOT, rel), encoding='utf-8') as fh:
            src = fh.read()
    except OSError:
        say('Самолечение 3.8.14: core/payload.py не найден — контейнер в контейнере не подключён.')
        src = None
    if src is not None:
        orig = src
        src, res = _3814_patch(src, 'def pack_nested',
                               "PAYLOAD_FILE = 'deepclean_data.dat'\n",
                               '\n' + PAYLOAD_NESTED_3814 + '\n')
        src, res = _3814_replace(src, 'data = unpack(blob, effective_secret(secret))',
                                 PAYLOAD_LOAD_OLD_3814, PAYLOAD_LOAD_NEW_3814)
        if src != orig:
            changed += _3814_write(rel, src, 'контейнер в контейнере + двухслойная загрузка')
        elif 'def pack_nested' not in src:
            say('Самолечение 3.8.14: core/payload.py — патч не лег (файл '
                'изменён вручную); проверка остаётся тестам ЭТАПА 0b.')
    # 4) core/integrity.py — SKIP_NAMES (файл привязки дерева сборки)
    rel = 'core/integrity.py'
    try:
        with open(os.path.join(ROOT, rel), encoding='utf-8') as fh:
            src = fh.read()
    except OSError:
        say('Самолечение 3.8.14: core/integrity.py не найден — SKIP_NAMES не добавлен.')
        src = None
    if src is not None:
        orig = src
        src, res = _3814_patch(src, 'SKIP_NAMES',
                               "             'dist_protected_test', 'build'}\n",
                               '\n' + INTEGRITY_SKIPNAMES_3814)
        src, res = _3814_patch(src, 'if fn in SKIP_NAMES:',
                               "fn.endswith(('.log', '.db', '.zip', '.pyz')):\n"
                               "                continue\n",
                               INTEGRITY_ITER_SKIP_3814)
        if src != orig:
            changed += _3814_write(rel, src, 'SKIP_NAMES — привязка дерева вне манифеста')
        elif 'SKIP_NAMES' not in src:
            say('Самолечение 3.8.14: core/integrity.py — патч SKIP_NAMES не '
                'лёг (файл изменён вручную).')
    return changed


def heal_tests_3814():
    """Этап 0a-20 (v3.8.14): блок из 16 тестов + пины версии 3.8.14.

    Блок дописывается перед хвостом if __name__ (маркер t_version_3814 —
    идемпотентность); пины версии обновляются на 3.8.14. Блок
    компилируется ПЕРЕД записью. Возвращает число дописанных тестов.
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.14 не дописан.')
        return 0
    src_t, k = re.subn(r"assert VERSION == '3\.8\.13'",
                       "assert VERSION == '3.8.14'", src_t)
    if 't_version_3814' in src_t:
        if k:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(src_t)
            say('Самолечение: пины версии тестов обновлены на 3.8.14.')
        return 0
    block = TESTS_3814_SRC
    try:
        compile(block, 'tests_3814_block', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: блок тестов 3.8.14 не компилируется ({e}) — не дописан.')
        return 0
    idx = src_t.rindex("if __name__ == '__main__':")
    src_t = src_t[:idx] + block + src_t[idx:]
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    say('Самолечение: блок тестов 3.8.14 дописан (16 тестов: GUI, манифест '
        'в памяти, контейнер в контейнере, копии, многопоточность, флаги сборки).')
    return 16


# ─── ЭТАП 0a-19 (v3.8.15): всеохватный контур + устойчивость манифеста ─────

NEW_FILES_B64_3815 = {
    'core/fastwalk.py':
        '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',
    'core/doctor.py':
        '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',
    'modules/omniscan.py':
        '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',
    'modules/univsearch.py':
        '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',
    'modules/threatscope.py':
        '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',
    'modules/bigfolders.py':
        'eNrVWm1z1NYV/r6/4o7zQauw1vKSMGGZpaXGaWgxZIDMtOPs7GhXslewKymS1thx3IGQlLbQBKcwpU4waTppOpN0al4MjjFmpr9A+xf4JX3OuXrfXYdMv7SZGGmv7j333PPynOdeaWJiIlwbXB5cDZ+HzwbXw02Bmw38bYdbuB1cDnfDzXB78CGuD2oC/XbCZ+HG4FOBRxvhk/AhD36C/huiPHPkSEUsHNLe0A68rmqlUngv/DJcD2+Ha+FX4d3w2/C2QNNN/K2Fd0S4imefh9+F/8D1T+G6QOeb4Z/DLzAAd+LF5VtylvvhLhTYEIMrApNvQYVYt8FH4ebgyuAKGndJr/Dp4Aauu7VSaVJA0E0IWmNx34qcMuvhZzXh6u2L+rypXfAdu+ouuZ5zwWwHWuD0utUp3Zt35C2uPceoloTQ2j51qmp+FwOcnraIx62+1TW0eU83umb152ZvzsK17fRcxzc9KXtqRr9onrL8wNcgJVgMqtq8FfACyXC0uPApVvBQLmsL9iQjrw4+xOI+Lfphh3y0K2CGDbRvwwJkpB1RxqDN6BkZaZOMpR4lS6zBEl/h73O29J1J2GIdDV/yv3fwdxuP7tSE7RhmE4vtd02/2my6S2293TGbzaq2YNoL1QBGMQO5YrZHtGqtd7Cq2W6vqnH/quYuBaYfNKNfvSV3Kb4PnMUqZBmOV33bMXyWEpiep885HsbbJhnH7uPftrNgenCPNNNzXiacDQM8CR9h6Z9E1kETBcjlwe+x6m2yRLhVgQUGH5OJdsPHFBCYZnANbVdgwS0MvEHRdxvBts4B+VdE5zoMSB0+xphHHGecA2RTDCAHPMzMGnWgRigjrXyPA/gzGPRzhC+Erodfc9NdTHUXzf+qCXY8yR2eiuOdHExBvE1eRNgPrlEYiHKUbjtkBgzGesIHZApqp1WpWDJNscYevkXzs+ZXST0EFwdDuHk0McPg09h+uSm3B38c/C7cqlJs4ckmMmyD4m5w/ahMqbsyWaMIWg+/4cT+i8Dtqkzdmmg7nlmd0/3gkt69KPYJw/KavvW+yRn8CLo8gkYb4ffkGQQuO5jUfBxu0sIeQlPYGoAEDck0WEg2MmEYuJxNgVUkHrk/uM4Lg6t4Ipk1D2XYcODs8BruwiNfQ91bhEI1zkDM/IhRLUG/jUlKJJa2icm2yBZkJVb2Tcs2LHueZvHMdle3enqra06SWoM/DFY57HYqWIrhLU16fVsmJYMnmfoarQ0iPyFncFiHT8gAD7DSx+ixjUh8zhZ6Jl789jMeHT6CBg+492M2IbuTHyeBDa0JdadOnayJycmWNT/ndA3T88UsvPU3eOu7hrR1GlcSLbL4QkgSPijgEmZCcuA+A7z0cxPzTUxMlEoW4M4LhOPHd4HVM0ulOc/pcTSIqDkOioqY89OnhK9mN+4TWbciOv2ebnPglEqnz4s6xGu23jNFvS4UO1BKpVcoIhMUHFwvLAUF6yOOs6fSUMj98Hmhj1Z6++yZX0xPnW/OHD/7y+mz5zDPMlwnhJKtD0oNU0JLpYL2XKmgJ8C7DvrgmWe+17c8s2faAHsgffaplOqbQd8FQubHtZN6Q+1e3w+oVZYeapl34vHzssTIbq0lHpytNiy343J7D3Wny3UnUqXturEcehYL4mahZEsZNV/QF/TJ6CetW1a85ElPB5JD3ErBhM0TJ9mMZYXQjkZqnXm++Au2oia93zx5aro5/avzUV9ZXLnfQiu5RamVTe1FblPZ62u56NwamazhVm2vusGZcJ9yD4+eE4oSHA3ho1aaOj711jStqXn6+Mw0KYvAfd+04chyWdoyi06kbaZ0SuVRPekmvkYXWU8Ty8eeaVm8ZKclLZA6AHWWLyi1fOUp+C5bcGMxmbrLfVB65Wh5lVVY+tXwZY+4EMt+qMWJLCrJMtRkVZb9+17LkfPrXtvsTiaTdYJeF135mWWYeiyHI3KSVztpmK3+fBKmUaNndk3dZxlOn2dcPPwaX944DCGq+vLer+SQkRCNaCQxhevgBsPVFpRLnDoEoNvIFI0tgC7CQh0Kgya65iJBMSxKWmg4c/J0U/b+2a/Pc8C8vl+8Kg7sP/hafBGvUBvAa1XGIbO1wQ2U3k1ZuDHxM66/MniJwtDUM9PHz71zFmpMHz9x6uTpacg++Lq2v1QqGeaciGCpeREIWvYcJ1BrbHZANNB/GPvGEEkJ/zAUa0LIKaHvgxivPnhx+e/iA6EoCedMpaoaFQSaNfCW5PT0H+G2T9Bqa13nkumVVYFAE7awbIJ1AimwBKn0Co8yF9umG4gz56Y9z/FSSR7w07MxObckQniCtJc1J5sL4J52yIgq9Jm1GzkxGhLFv2QFnfIQcKkj5SmGE9jI60RBY1gTxsicusaIVWSFAkqRHa4jxaZWkK63fJnpTbIiSamIrrlgduuHMjHwTwr4Qmkfx3PKkgoOEUH1J7F/4Uc41A/kfGrs11K0HnqMFRXSZsiP572+mQwhjcWxujgkdNsYIwGJN15I9PtNveubkWX8NkhElBkcX4llKgLIZHQt26yfdmwzY6j1DL/kzQLxdGRkLtI5MwyrHUxmiTrlXkWwL/xKlh5WBDxI/IwmwaabefZoKpuhhQmLLvPOm/BuV3oMf9cYmsawasazmM8Orh7leZN9Zw76cpuLcn5rE8HRNnNWMgLV0A+l9OLuQtViC0pnwNhRhHBecyPZB43DUBUHgY1B1Drk5GWJC9K0EDEr0zRwAr3bjAyN5v3c6qO2BibNREwULApiHdtqR/GZwyZwNc9ikb5Dg8pFQFJfBpAi9RiQiKQiciPBaVdXklhXDzraBceyo3jk/MlhjhMk/Syf9HALUNN27MCyo6hPs5Ek5RIxk4zEmpmQ5SX570MBIoII1ybFbjPwqLL5WrxtK7uZTCmaE9u7UYVJzWvLPtN01wWWlpcVWhhoJOQq5GomuJIp0nz4SUoprBR+RNrlJBb+UzKJhhGc/yvq3hazCqgJG8XQwP8WLI6ICihG4ozU6KZJd+VZt/Gj15tQpXjFJF5rEY/be6WxVeSAyHGF9RMeFpaP1WamIJAt0JTa0Kz5zNpXzwrIou2yQmGMaWU0x0uUSCgXSgpHmFjaw2+5GQs9e+CFfc80mr4JVxo+z9eHeYcicjLO/oo4CDIhy8ActInLgF9ugWNWRE9fbBrI6U79cAb87xKI0l4xh/a0uXxAGwZCSsmKZhOWtNVIWA9Ya4pNNE2EgHSrxtDUvkh9Ii32q7LzpQ58KZ+mvmj3PUo+6Mhy8ExzHTef3PLxsXQ5tR8M/Bz8Yo5CrGMRcfDSw5HiiMMSOR5cJfZARbLALbluPAPZRmlD644o5w9xYN9N3mndiI6d0nly8PxDEE0apkPHofRIS+wJ1iMBm/2Rx+vIpEW8ZgpDQM6YzBEpWaSiKepwsknfRkaXiEte3ScORIuLki1efx8VM0Nw0tOeMmSk0Txz5Agdcb3sET/HNRl2NjqFacREMDqgNLA/CxC0CZEgSuoFKeuXHK4OiwZlbG71ALEPjQAE/ASId0gVMPshNckQcmuTb1h3WUbl9Jk6T77ifIKvuHMt50YmG3g0nOdDJJ2cOpYVSugvOpf8iIHDbhsKqVifNimDIbMxADaGB0NwezYHgQ2OGjRyVWi8FExnzRUHUOS98thKIrOwriA+4BKCgboSmSPZxcvjiTq04frVGF+XKMTrcQKQzamhnAxUK4LWU0/WNV5SG5DOU8oyt0dPA8FldetzE2M2KkU8WmZncG1qrIx7qbA6+qUCHeeOOiwKtwscePDJxHiNPcu/WEcdM6w+nbDo7cBy7LoiU0pR1aGBZjcKvf/FKJGE7f8iRpToGIiK9Ra8O3ITlG7iKvl3J1S9ZFgoP+RbUMiMYyU0Knn8jn0QgXcG91IGskokg0+zod8WvwPZGPE2NnsUjyK6j5bAccll+Xq0bcuelMnXLM+4Kn88mrLkSi/xAHMxoFhxGdVcQjUoi1YXMWh6GsKB3NAkL/ogXyMqYW77NM0X2CezK9J9P4F4016gOcrKO+emz7599gydtRBNfuvMzHS2bkbUCnNhhOU5toY4LOOeq0t0OkT/dZyemaniUvG+jx2S8htFzdWQDs28LFkZDVupFetAhzMvv8DOiGpO0vx+S67Ed/peW56gR3WJ7g1zQb4wcB1fnqwaprIn9RfKCeeS3XV0eVx7wmn3+T3DKDoxkrx0KqSUOrLzOAbjMgDRKV0/qI3VLkMY3Vy4z2bihuJsxDSN2dqBg40oH9pdqwxI8dNsGPMmqzb8GivLcnYyr/L4R4HnlCWaC37ZLt+Vy0OM71MqE4VYwmKgFh3VJ9rACXxuFJ9ccH+ymaQpPluOtmIjgqZATGIaNEs3MhFNbGGHO0R40ZzqWsdd7APk5K5HdEt511aAAsqL2zcV8ao4fDj3MFwLv4Tt7o34EGPoy4g9v/NQcmILk0UFq0DQUhWG4OipfOuawTm5b+CTLH7RObiuZfI0iquDuaXdl4CJbTWtn146cLwPVZuW5mEvZrkw1btVADNBRUsyy4RWztYONyKzjj5aSnijnzTlJbwUMX05VvpfEtGMqti+HyjtubtnfpSjGfmtENt6buJdO3cImqNVNfyE1isT6mg+HG1ecrQYvMJcqnf1XsvQRbsmJhMGoM7W3hjBmgN9HqZSJO2TdTz7aYf8FqBI1ZSRZJtyjI+eJB/Mf+tBe1ZlaPbYDEIsp++ny6nOtWMH9q+Ifz8RyylBqR07vJK8imb4wfOJMWA6N7GMFUoRe9Cl2MaF1L91eTj1QZGHuMNyGho8FVOHB3wavSu/hqDlE6qO+E5m5Ccjai23JCwjY59csBV1D79JX9PRlwvxCQFY50t/CaEeHfVJDf6XH9yM/opH2xPKIqShl2tQ2/dFc8ayremI+KRs7V6WhaXEKzoZimJRAK2n6FMH/lyChv6UTtOsds8MOo5RkmyVD2aydKr2Y2lMXHapewMRMZsnAA69GPLluzdfspOURlSKBMP0LwaOq6jjSclQOR85ndpIbSgLV2q9L+i9Cr/D5S/fnnL4xZ+3RPVBFr3YkvRuPnw8WI2qyO6waWNySvUy67OyWvoP5SM7Yg==',
    'modules/appunload.py':
        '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',
    'core/manifest_memory.py':
        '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',
    'core/firstrun.py':
        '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',
    'core/selfheal.py':
        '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',
    'core/consts.py':
        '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',
    'modules/__init__.py':
        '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',
    'DeepClean.py':
        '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',
}


def heal_new_files_3815():
    """Этап 0a-19 (v3.8.15): всеохватный контур + обновления ядра защиты.

    Новые модули (fastwalk/doctor/omniscan/univsearch/threatscope/
    bigfolders/appunload) и обновления ядра (manifest_memory с лестницей
    деградации, firstrun/selfheal с откатом самопрошивки, реестр на 100
    модулей, DeepClean.py с новыми флагами). Маркер v3.8.15 в первых
    4000 символах — файлы не даунгрейдятся и не перезаписываются зря.
    Возвращает число записанных файлов.
    """
    # маркер «на месте» — по-файловый: у consts.py это сама строка версии
    # (старые самолечения 3.8.13/3.8.14 понижают VERSION, комментарий при
    # этом остаётся — версия обязана сверяться по VERSION, а не по комменту)
    # составные маркеры: файл перезаписывается, если ХОТЯ БЫ ОДИН отсутствует
    # (старые самолечения 3.8.13/3.8.14 возвращают заголовок DeepClean.py и
    # VERSION в consts — финальное состояние обязано восстанавливаться)
    markers = {
        'core/consts.py': ["VERSION = '3.8.15'"],
        'DeepClean.py': ['(v3.8.15:', 'Что нового в v3.8.15',
                         '5) Всеохватный анализ', 'appunload.cli(args)',
                         'всеохватный анализ и выход'],
    }
    n = 0
    for rel, b64 in NEW_FILES_B64_3815.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(b64)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.15 не читается ({e})?!')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.15 не компилируется '
                f'({e}) — НЕ записан.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        need = markers.get(rel, ['v3.8.15'])
        if cur and all(m in cur[:8000] for m in need):
            continue
        try:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(src_new)
        except OSError:
            say(f'Самолечение: {rel} — не записан (нет прав).')
            continue
        n += 1
        say(f'Самолечение 3.8.15: {rel} — записан (всеохватный контур/ядро защиты).')
    if n == 0:
        say('Самолечение: модули 3.8.15 (всеохватный контур) уже на месте.')
    return n


TESTS_3815_SRC = r'''
# --- 3.8.15: всеохватный контур — сканер всех файлов и форматов, поиск,
# скрытые угрозы, крупные папки проектов, выгрузка ПО, доктор продукта ---

@test
def t_version_3815():
    """Версия 3.8.15: константа + docstring-раздел новинок всеохватного контура."""
    from core.consts import VERSION
    assert VERSION == '3.8.15', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert 'Что нового в v3.8.15' in doc, 'в docstring нет раздела 3.8.15'
    assert 'ВСЕОХВАТНЫЙ СКАНЕР' in doc and 'core/fastwalk.py' in doc, \
        'всеохватный сканер не описан'
    assert 'УНИВЕРСАЛЬНЫЙ ПОИСК' in doc and 'СКРЫТЫЕ УГРОЗЫ' in doc, \
        'поиск/угрозы не описаны'
    assert 'ДОКТОР ПРОДУКТА' in doc and '--doctor' in doc, 'доктор не описан'
    assert 'ЛЕСТНИЦА ДЕГРАДАЦИИ' in doc or 'лестница деградации' in doc, \
        'устойчивость манифеста не описана'
    assert '--enable-plugin=tk-inter' in doc, 'исправление GUI-сборки не описано'


@test
def t_M96_M100_registered():
    """Реестр: M96-M100 зарегистрированы, вложенность уровней сохранена."""
    ids = [m['id'] for m in MODULES]
    assert ids[-5:] == ['M96', 'M97', 'M98', 'M99', 'M100'], ids[-5:]
    for key in ('M96', 'M97', 'M98', 'M99', 'M100'):
        m = get_mod(key)
        assert m and callable(m['scan']), key
        assert m['clean'] is None or callable(m['clean']), key
    assert get_mod('M96')['level'] == 2 and get_mod('M97')['level'] == 2
    assert get_mod('M98')['level'] == 3 and get_mod('M99')['level'] == 3
    assert get_mod('M100')['level'] == 3
    l1 = {m['id'] for m in by_level(1)}
    l2 = {m['id'] for m in by_level(2)}
    l3 = {m['id'] for m in by_level(3)}
    assert l1 < l2 < l3, 'вложенность уровней нарушена новыми модулями'
    assert 'M96' in l2 and 'M96' not in l1
    assert 'M98' in l3 and 'M98' not in l2


@test
def t_fastwalk_tree_and_stats():
    """core/fastwalk: многопоточный обход считает файлы/каталоги/байты."""
    from core import fastwalk
    tmp = tempfile.mkdtemp(prefix='dc_fw_')
    try:
        total_bytes = 0
        for d in range(5):
            sub = os.path.join(tmp, 'd%d' % d)
            os.makedirs(sub, exist_ok=True)
            for i in range(10):
                p = os.path.join(sub, 'f%d.bin' % i)
                data = os.urandom(64) + b'x' * i
                with open(p, 'wb') as fh:
                    fh.write(data)
                total_bytes += len(data)
        seen = []
        stats = fastwalk.fast_walk([tmp], on_file=lambda p, s: seen.append((p, s)))
        assert stats.snapshot()['files'] == 50, stats.snapshot()
        assert stats.snapshot()['dirs'] >= 6
        assert stats.snapshot()['bytes'] == total_bytes
        assert len(seen) == 50
        firsts = [s for p, s in seen if p.endswith('f0.bin')]
        assert len(firsts) == 5 and all(s == 64 for s in firsts), firsts
        d = stats.as_dict()
        assert d['files'] == 50 and 'speed_mbs' in d and 'seconds' in d
        assert stats.elapsed() >= 0 and stats.speed_mbs() >= 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_fastwalk_cancel_and_links():
    """core/fastwalk: отмена останавливает обход, репарсы не разворачиваются."""
    from core import fastwalk
    tmp = tempfile.mkdtemp(prefix='dc_fwc_')
    try:
        for d in range(4):
            sub = os.path.join(tmp, 'd%d' % d)
            os.makedirs(sub, exist_ok=True)
            for i in range(8):
                with open(os.path.join(sub, 'f%d' % i), 'wb') as fh:
                    fh.write(b'x' * 32)
        # корректная отмена: обход завершается без исключений, итог частичный
        stats = fastwalk.fast_walk([tmp], cancel=lambda: True)
        assert stats.snapshot()['files'] <= 32
        # симлинк не разворачивается (links считаются, в обход не попадают)
        try:
            os.symlink(os.path.join(tmp, 'd0'), os.path.join(tmp, 'd0_link'))
            made = True
        except (OSError, AttributeError):
            made = False
        if made:
            stats2 = fastwalk.fast_walk([tmp])
            snap = stats2.snapshot()
            assert snap['links'] >= 1, snap
            assert snap['dirs'] <= 5, snap  # сам линк-каталог не обошёлся как новый
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_omniscan_sniff_formats():
    """omniscan: сигнатуры всех основных форматов распознаются по magic bytes."""
    from modules import omniscan
    cases = [
        (b'MZ\x90\x00\x03\x00\x00\x00', 'pe'),
        (b'\x7fELF\x02\x01\x01\x00', 'elf'),
        (b'PK\x03\x04\x14\x00\x00\x00', 'zip'),
        (b'7z\xbc\xaf\x27\x1c\x00\x04', '7z'),
        (b'Rar!\x1a\x07\x01\x00', 'rar'),
        (b'\x1f\x8b\x08\x00\x00\x00', 'gz'),
        (b'BZh9\x31\x41\x59\x26', 'bz2'),
        (b'\xfd7zXZ\x00\x00\x00', 'xz'),
        (b'%PDF-1.7\n%\xe2\xe3', 'pdf'),
        (b'SQLite format 3\x00\x10', 'sqlite'),
        (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole'),
        (b'\x89PNG\r\n\x1a\n\x00', 'png'),
        (b'GIF89a\x01\x00\x01', 'gif'),
    ]
    for head, want in cases:
        fmt, cls = omniscan.sniff(head)
        assert fmt == want, (head[:6], want, fmt)
    fmt, _cls = omniscan.sniff(b'hello world without nulls')
    assert fmt == 'text', fmt
    fmt, _cls = omniscan.sniff(b'\x00\x01\x02binary')
    assert fmt == 'binary', fmt
    assert omniscan.sniff(b'') == ('', '')
    fmt, _cls = omniscan.sniff(b'whatever-bytes-here', 'bundle.tar')
    assert fmt == 'tar', fmt


@test
def t_omniscan_classify_and_duplicates():
    """omniscan: мусор/ловушки/маскировки классифицируются, дубликаты сходятся."""
    from modules import omniscan
    tmp = tempfile.mkdtemp(prefix='dc_omni_')
    try:
        with open(os.path.join(tmp, 'trash.tmp'), 'wb') as fh:
            fh.write(b'junk')
        with open(os.path.join(tmp, 'report.pdf.exe'), 'wb') as fh:
            fh.write(b'MZfake')
        with open(os.path.join(tmp, '.hidden.exe'), 'wb') as fh:
            fh.write(b'MZfake')
        fake_dir = os.path.join(tmp, 'games')
        os.makedirs(fake_dir, exist_ok=True)
        with open(os.path.join(fake_dir, 'csrss.exe'), 'wb') as fh:
            fh.write(b'MZfake')
        with open(os.path.join(tmp, 'broken.zip'), 'wb') as fh:
            fh.write(b'')
        blob = b'\x00BIN' + os.urandom(60) + b'A' * (1024 * 1024)
        for name in ('copy1.bin', 'copy2.bin'):
            with open(os.path.join(tmp, name), 'wb') as fh:
                fh.write(blob)
        sink, stats, fmts = omniscan.scan_tree([tmp], level=2)
        kinds_t = {why for _p, _s, why in sink['threats']}
        assert 'двойное расширение-ловушка' in kinds_t, kinds_t
        assert 'скрытый исполняемый файл' in kinds_t, kinds_t
        assert 'поддельное системное имя' in kinds_t, kinds_t
        junk_names = {os.path.basename(p) for p, _s in sink['junk']}
        assert 'trash.tmp' in junk_names and 'broken.zip' in junk_names, junk_names
        assert stats.snapshot()['files'] >= 7
        assert fmts.get('pe', 0) + fmts.get('binary', 0) >= 4
        groups = omniscan.find_duplicates(sink['dupcand'])
        assert len(groups) == 1 and len(groups[0]['paths']) == 2, groups
        findings = omniscan.findings_from_sink(sink, groups)
        kinds = {f.kind for f in findings}
        assert {'threat', 'junk', 'duplicate'} <= kinds, kinds
        dup = [f for f in findings if f.kind == 'duplicate']
        assert all(f.size == len(blob) for f in dup)
        # крупные файлы: прямой вызов классификатора на уровне 3
        sink2 = {'junk': [], 'threats': [], 'large': [], 'dupcand': {}, 'formats': {}}
        omniscan._classify_collect(os.path.join(tmp, 'huge.vhdx'), 3 * 1024 ** 3, 3, sink2)
        assert len(sink2['large']) == 1, sink2['large']
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_univsearch_name_content_archive():
    """univsearch: поиск по имени, содержимому и внутри архивов."""
    import zipfile as _zf
    from modules import univsearch
    tmp = tempfile.mkdtemp(prefix='dc_find_')
    try:
        with open(os.path.join(tmp, 'notes.txt'), 'w', encoding='utf-8') as fh:
            fh.write('здесь секретные данные по проекту альфа\n')
        with open(os.path.join(tmp, 'plain.log'), 'w', encoding='utf-8') as fh:
            fh.write('обычная строка журнала\n')
        zpath = os.path.join(tmp, 'bundle.zip')
        with _zf.ZipFile(zpath, 'w') as zf:
            zf.writestr('report_2024.docx', 'contents of report')
        res, truncated = univsearch.search_all([tmp], 'notes.txt', max_results=50)
        assert not truncated and any(r['kind'] == 'file' for r in res), res
        res, _t = univsearch.search_all([tmp], '*', content='секретные данные',
                                        max_results=50)
        hits = [r for r in res if r['kind'] == 'content']
        assert hits and 'секретные данные' in hits[0]['snippet'], hits
        res, _t = univsearch.search_all([tmp], 'report_*.docx', max_results=50)
        arch = [r for r in res if r['kind'] == 'archive']
        assert arch and arch[0]['member'] == 'report_2024.docx', arch
        # фильтр размера отсекает всё
        res, _t = univsearch.search_all([tmp], '*', size_min=10 ** 9, max_results=50)
        assert res == []
        # regex-режим по имени
        assert univsearch.match_name('backup-2024.tar', r'backup-\d{4}\.tar', regex=True)
        assert not univsearch.match_name('notes.txt', r'^\d+', regex=True)
        # кодировки: UTF-16-текст тоже находится
        with open(os.path.join(tmp, 'wide.txt'), 'wb') as fh:
            fh.write('шифрованная отметка'.encode('utf-16'))
        res, _t = univsearch.search_all([tmp], 'wide.txt', content='отметка',
                                        max_results=50)
        assert any(r['kind'] == 'content' for r in res), res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_threatscope_parsers():
    """threatscope: чистые парсеры служб/сидлоадов/маскировок."""
    from modules import threatscope
    _p, vuln0, _w0 = threatscope.parse_service_path('C:\\Windows\\system32\\svchost.exe')
    assert not vuln0
    _p, vuln, why = threatscope.parse_service_path(
        'C:\\Program Files\\Vendor App\\vendor.exe -run')
    assert vuln and 'пробел' in why, why
    _p, vuln2, _w = threatscope.parse_service_path(
        '"C:\\Program Files\\Vendor App\\vendor.exe" -run')
    assert not vuln2
    dll, risk = threatscope.classify_sideload(
        'C:\\Users\\u\\tools\\prog.exe', ['version.dll', 'data.dat'])
    assert dll == 'version.dll' and risk == 2
    dll2, risk2 = threatscope.classify_sideload(
        'C:\\Windows\\system32\\prog.exe', ['version.dll'])
    assert dll2 == '' and risk2 == 0
    finds = threatscope.fake_system_findings(
        ['C:\\Users\\u\\Downloads\\csrss.exe', 'C:\\Windows\\system32\\csrss.exe'])
    assert len(finds) == 1 and finds[0].risk == 'high', finds
    svc = threatscope.service_vulnerabilities(
        [('Good', '"C:\\Program Files\\g\\g.exe"'),
         ('Bad', 'C:\\Program Files\\b app\\b.exe')])
    assert len(svc) == 1 and svc[0].kind == 'vuln-service', svc


@test
def t_bigfolders_scan_project():
    """bigfolders: маркеры проектов, кэши против git, безопасные правила."""
    from modules import bigfolders
    tmp = tempfile.mkdtemp(prefix='dc_bf_')
    try:
        proj = os.path.join(tmp, 'myapp')
        for sub in ('node_modules/left-pad', 'build', 'src', '.git'):
            os.makedirs(os.path.join(proj, sub), exist_ok=True)
        with open(os.path.join(proj, 'package.json'), 'w', encoding='utf-8') as fh:
            fh.write('{"name":"myapp"}')
        with open(os.path.join(proj, 'src', 'main.js'), 'w', encoding='utf-8') as fh:
            fh.write('console.log(1)')
        with open(os.path.join(proj, '.git', 'config'), 'w', encoding='utf-8') as fh:
            fh.write('[core]')
        with open(os.path.join(proj, 'node_modules', 'left-pad', 'index.js'),
                  'w', encoding='utf-8') as fh:
            fh.write('module.exports=1')
        with open(os.path.join(proj, 'build', 'out.js'), 'w', encoding='utf-8') as fh:
            fh.write('out')
        assert bigfolders.project_kind(proj) == 'node'
        assert bigfolders.project_kind(tmp) == ''
        assert bigfolders.is_cache_dir('node_modules')
        assert bigfolders.is_cache_dir('dist', level=2) is False
        assert bigfolders.is_cache_dir('dist', level=3) is True
        rep = bigfolders.scan_project(proj)
        assert rep['kind'] == 'node'
        by_name = {os.path.basename(c['path']): c for c in rep['caches']}
        assert 'node_modules' in by_name and by_name['node_modules']['reclaimable']
        assert 'build' in by_name and by_name['build']['reclaimable']
        assert '.git' in by_name and not by_name['.git']['reclaimable']
        assert by_name['node_modules']['files'] == 1
        assert bigfolders.find_projects(tmp) == [proj]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_appunload_plan_and_match():
    """appunload: сопоставление каталогов, план выгрузки, сухой прогон."""
    from modules import appunload
    assert appunload.normalize_app_name('Super App (R) x64') == 'super app'
    tmp = tempfile.mkdtemp(prefix='dc_unload_')
    try:
        appdata = os.path.join(tmp, 'roaming')
        localdata = os.path.join(tmp, 'local')
        for base in (appdata, localdata):
            os.makedirs(base, exist_ok=True)
        for name in ('SuperApp', 'superapp data', 'OtherSoft'):
            d = os.path.join(appdata, name)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, 'file.bin'), 'wb') as fh:
                fh.write(b'x' * 128)
        saved = {k: os.environ.get(k, '') for k in ('APPDATA', 'LOCALAPPDATA',
                                                    'PROGRAMDATA', 'PUBLIC')}
        try:
            os.environ['APPDATA'] = appdata
            os.environ['LOCALAPPDATA'] = localdata
            os.environ['PROGRAMDATA'] = tmp
            os.environ['PUBLIC'] = tmp
            pairs = appunload.match_app_dirs('SuperApp', [appdata])
            names = {os.path.basename(p) for _r, p in pairs}
            assert {'SuperApp', 'superapp data'} <= names, names
            plan = appunload.build_unload_plan('SuperApp')
            dir_names = {os.path.basename(d['path']) for d in plan['dirs']}
            assert 'SuperApp' in dir_names and 'superapp data' in dir_names, dir_names
            assert plan['findings'] and all(f.module == 'M100' for f in plan['findings'])

            class _A:
                dry_run = True

            res = appunload.execute_unload(_A(), plan)
            assert res.skipped == len(plan['dirs']) and res.done == 0
            # каталоги на месте: сухой прогон ничего не меняет
            assert os.path.isdir(os.path.join(appdata, 'SuperApp'))
        finally:
            for k, v in saved.items():
                if v:
                    os.environ[k] = v
                else:
                    os.environ.pop(k, None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_manifest_degradation_disk_projection():
    """Манифест в памяти: лестница деградации — запасная проверка проекцией."""
    import hashlib
    from core import firstrun, manifest_memory as mm
    from core import payload
    tmp = tempfile.mkdtemp(prefix='dc_degr_')
    try:
        secret = payload.effective_secret('')
        body = b'MZ' + os.urandom(300_000)
        dll = os.path.join(tmp, 'a.dll')
        with open(dll, 'wb') as fh:
            fh.write(b'DLL' + os.urandom(2048))
        files = {'a.dll': hashlib.sha256(open(dll, 'rb').read()).hexdigest()}
        trailer = mm.build_trailer(files, secret, '3.8.15',
                                   exe_base_sha256=hashlib.sha256(body).hexdigest())
        exe_ok = os.path.join(tmp, 'DeepClean.exe')
        with open(exe_ok, 'wb') as fh:
            fh.write(body + trailer)
        # 1) валидный exe с трейлером: строгая проверка проходит
        res = mm.read_embedded(exe_ok, secret=secret)
        assert res['present'] and res['ok'], res
        # 2) трейлер срезан (экзотическая копия), дисковая проекция
        #    покрывает сам exe точным хэшем и все файлы → деградация легальна
        exe_stripped = os.path.join(tmp, 'DeepClean_stripped.exe')
        with open(exe_stripped, 'wb') as fh:
            fh.write(body)
        manifest = {'DeepClean_stripped.exe':
                    hashlib.sha256(body).hexdigest(), **files}
        with open(os.path.join(tmp, 'SHA256SUMS.json'), 'w',
                  encoding='utf-8') as fh:
            json.dump(manifest, fh)
        checked, problems = mm.disk_manifest_verify(exe_stripped)
        assert not problems and checked == 2, (checked, problems)
        # 3) проекция не покрывает изменённый файл → проблемы честные
        dll_bytes = open(dll, 'rb').read()
        with open(dll, 'wb') as fh:
            fh.write(b'TAMPERED')
        _c2, problems2 = mm.disk_manifest_verify(exe_stripped)
        assert problems2 and any('изменён' in p for p in problems2), problems2
        with open(dll, 'wb') as fh:
            fh.write(dll_bytes)  # вернуть файл: дальше проверяем ЖИВУЮ проекцию
        # 4) интеграция: guard при отсутствующем трейлере и живой проекции
        #    НЕ отказывает (возвращает None с уведомлением)
        saved_frozen = firstrun.frozen
        saved_diag = mm._diagnostic_run
        saved_selfheal = mm._try_selfheal_restore
        try:
            firstrun.frozen = lambda: True
            firstrun.exe_path = lambda: exe_stripped
            mm._diagnostic_run = lambda argv=None: False
            mm._try_selfheal_restore = lambda p, why: False
            import contextlib
            import io as _io
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = mm.guard(argv=[])
            assert rc is None, 'guard обязан продолжить при живой проекции'
            assert 'дисковой проекции' in buf.getvalue(), buf.getvalue()
        finally:
            firstrun.frozen = saved_frozen
            mm._diagnostic_run = saved_diag
            mm._try_selfheal_restore = saved_selfheal
        # 5) нет ни трейлера, ни проекции → честный отказ (код 89)
        empty = tempfile.mkdtemp(prefix='dc_degr2_')
        try:
            exe_alone = os.path.join(empty, 'DeepClean.exe')
            with open(exe_alone, 'wb') as fh:
                fh.write(body)
            saved2 = mm._diagnostic_run
            saved_frozen2 = firstrun.frozen
            saved_exepath2 = firstrun.exe_path
            try:
                mm._diagnostic_run = lambda argv=None: False
                firstrun.frozen = lambda: True
                firstrun.exe_path = lambda: exe_alone
                try:
                    mm.guard(argv=[])
                    raise AssertionError('guard не отказал без проверки проекции')
                except SystemExit as e:
                    assert e.code == mm.EXIT_TAMPERED, e.code
            finally:
                mm._diagnostic_run = saved2
                firstrun.frozen = saved_frozen2
                firstrun.exe_path = saved_exepath2
        finally:
            shutil.rmtree(empty, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_firstrun_write_binding_rollback():
    """firstrun: сбой замены откатывает exe на место (папка без потери exe)."""
    from core import firstrun
    tmp = tempfile.mkdtemp(prefix='dc_rb2_')
    try:
        exe = os.path.join(tmp, 'DeepClean.exe')
        body = b'MZ' + os.urandom(4096)
        with open(exe, 'wb') as fh:
            fh.write(body)
        data = {'mode': 'pc', 'hwid': 'FP-TEST-ROLLBACK', 'ts': 1, 'v': 1}
        real_replace = os.replace
        calls = {'n': 0}

        def flaky_replace(a, b):
            if calls['n'] == 0:
                calls['n'] += 1
                raise OSError('диск отвалился (имитация)')
            return real_replace(a, b)

        saved = firstrun.exe_path
        try:
            os.replace = flaky_replace
            firstrun.exe_path = lambda: exe
            assert firstrun.write_binding(exe, data) is False
        finally:
            os.replace = real_replace
            firstrun.exe_path = saved
        # ОТКАТ: exe на прежнем месте, содержимое прежнее, мусора нет
        assert os.path.isfile(exe), 'exe потерян после сбоя самопрошивки!'
        with open(exe, 'rb') as fh:
            assert fh.read() == body, 'содержимое exe изменилось при сбое'
        assert not os.path.exists(exe + firstrun.NEW_TMP_SUFFIX)
        # второй заход (замена починилась) — прошивка успешна и идемпотентна
        assert firstrun.write_binding(exe, data) is True
        assert firstrun.read_binding(exe) == data
        assert firstrun.write_binding(exe, data) is True
        assert firstrun.read_binding(exe) == data
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_doctor_state_and_report():
    """Доктор продукта: состояние читается, отчёт объясняет вердикт."""
    import hashlib
    import contextlib
    import io as _io
    from core import doctor, payload
    from core import manifest_memory as mm
    tmp = tempfile.mkdtemp(prefix='dc_doc_')
    try:
        secret = payload.effective_secret('')
        body = b'MZ' + os.urandom(256_000)
        dll = os.path.join(tmp, 'b.dll')
        with open(dll, 'wb') as fh:
            fh.write(b'DLL' + os.urandom(1024))
        files = {'b.dll': hashlib.sha256(open(dll, 'rb').read()).hexdigest()}
        trailer = mm.build_trailer(files, secret, '3.8.15',
                                   exe_base_sha256=hashlib.sha256(body).hexdigest())
        exe = os.path.join(tmp, 'DeepClean.exe')
        with open(exe, 'wb') as fh:
            fh.write(body + trailer)
        with open(os.path.join(tmp, 'SHA256SUMS.json'), 'w',
                  encoding='utf-8') as fh:
            json.dump({'DeepClean.exe':
                       hashlib.sha256(body + trailer).hexdigest(), **files}, fh)
        st = doctor.product_state(exe)
        assert st['exe'] == exe
        assert st['trailer']['present'] and st['trailer']['ok'], st['trailer']
        assert st['trailer']['version'] == '3.8.15'
        assert st['trailer']['files'] == 1
        assert not st['problems'], st['problems']
        assert st['dist_files'] >= 3
        text = doctor.report(st)
        assert 'ДОКТОР ПРОДУКТА' in text and 'манифест в памяти: ЗДОРОВ' in text
        assert 'проблем не найдено' in text
        # больной продукт: трейлер срезан — доктор объясняет, что именно не так
        with open(exe, 'wb') as fh:
            fh.write(body)
        st2 = doctor.product_state(exe)
        assert st2['problems'] and any('трейлер' in p for p in st2['problems'])
        text2 = doctor.report(st2)
        assert 'ТРЕЙЛЕРА НЕТ' in text2, text2[:200]
        buf = _io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = doctor.cli(None)
        assert rc in (0, 3) and 'ДОКТОР ПРОДУКТА' in buf.getvalue()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_deepclean_wiring_3815():
    """DeepClean.py: флаги всеохватного контура подключены и маршрутизированы."""
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    for flag in ("'--doctor'", "'--omni'", "'--find'", "'--find-content'",
                 "'--threatscope'", "'--bigfolders'", "'--appunload'",
                 "'--find-regex'", "'--find-size-min'", "'--find-max'"):
        assert flag in src, flag
    for route in ('doctor.cli(args)', 'omniscan.cli(args)', 'univsearch.cli(args)',
                  'threatscope.cli(args)', 'bigfolders.cli(args)',
                  'appunload.cli(args)'):
        assert route in src, route
    assert '5) Всеохватный анализ: каждый файл и формат' in src, 'нет пункта меню 5'
    assert 'if choice == \'5\':' not in src, 'ветка выбора 5 не должна быть'
    assert 'app.unload_name = args.appunload' in src, 'имя выгрузки не пробрасывается'
    import DeepClean as DC
    args = DC.build_parser().parse_args(['--doctor'])
    assert args.doctor is True and args.omni is False
    args2 = DC.build_parser().parse_args(['--find', 'report*.docx',
                                          '--find-content', 'итог'])
    assert args2.find == 'report*.docx' and args2.find_content == 'итог'
    args3 = DC.build_parser().parse_args(['--appunload', 'Super App'])
    assert args3.appunload == 'Super App'


@test
def t_build_flags_3815():
    """BUILD.py: версия 3.8.15, tk-inter вшит, самолечение 3.8.15, doctor в smoke."""
    src = open(os.path.join(HERE, 'BUILD.py'), encoding='utf-8').read()
    assert "VERSION = '3.8.15'" in src, 'версия BUILD.py не 3.8.15'
    assert "'--enable-plugin=tk-inter'" in src, 'GUI (tkinter) не вшивается в exe'
    assert 'def heal_new_files_3815' in src and 'def heal_tests_3815' in src, \
        'нет самолечения модулей/тестов 3.8.15'
    assert '--doctor' in src, 'smoke не проверяет защиту продукта доктором'
    assert 'fastwalk' in src and 'omniscan' in src, 'новые модули не в контуре сборки'
'''


def heal_tests_3815():
    """Этап 0a-21 (v3.8.15): блок тестов всеохватного контура + пины.

    Блок дописывается перед хвостом if __name__ (маркер t_version_3815 —
    идемпотентность); пины версии (3.8.14 → 3.8.15), реестра (95 → 100),
    умного набора (93 → 98) и GUI (95 → 100) обновляются при их наличии.
    Блок компилируется ПЕРЕД записью. Возвращает число дописанных тестов.
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.15 не дописан.')
        return 0
    pins = [
        (r"assert VERSION == '3\.8\.14'", "assert VERSION == '3.8.15'"),
        ('assert len(MODULES) == 95', 'assert len(MODULES) == 100'),
        ("assert len({m['id'] for m in MODULES}) == 95",
         "assert len({m['id'] for m in MODULES}) == 100"),
        ('range(1, 96)', 'range(1, 101)'),
        ('Всего 95 модулей с уникальными id', 'Всего 100 модулей с уникальными id'),
        ("'M93', 'M94', 'M95'):", "'M93', 'M94', 'M95',\n                'M96', 'M97', 'M98', 'M99', 'M100'):"),
        ("[-3:] == ['M93', 'M94', 'M95']", "[-5:] == ['M96', 'M97', 'M98', 'M99', 'M100']"),
        ('assert len(mods) == 93', 'assert len(mods) == 98'),
        ('assert len(real_rows) == 95, len(real_rows)',
         'assert len(real_rows) == 100, len(real_rows)'),
        ('assert n == 93', 'assert n == 98'),
    ]
    k_total = 0
    # пины — ТОЧНЫЕ строки (не regex): в них есть скобки/фигурные блоки
    # (len({m['id'] ...})), которые нельзя подавать в re.subn
    for old, new in pins:
        k = src_t.count(old)
        if k:
            src_t = src_t.replace(old, new)
            k_total += k
    if 't_version_3815' in src_t:
        if k_total:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(src_t)
            say('Самолечение: пины тестов обновлены под 3.8.15/100 модулей.')
        return 0
    block = TESTS_3815_SRC
    try:
        compile(block, 'tests_3815_block', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: блок тестов 3.8.15 не компилируется ({e}) — не дописан.')
        return 0
    idx = src_t.rindex("if __name__ == '__main__':")
    src_t = src_t[:idx] + block + '\n' + src_t[idx:]
    try:
        compile(src_t, 'tests_3815_full', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: файл тестов после блока 3.8.15 не компилируется '
            f'({e}) — не дописан.')
        return 0
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.15 ({n} тестов: '
        'всеохватный контур, лестница деградации манифеста, откат самопрошивки, '
        'доктор, флаги сборки)'
        + (f'; пины обновлены: {k_total}' if k_total else '') + '.')
    return n


# ─── ЭТАП 0a-20 (v3.8.16): умный выбор — мультивыбор, приближённый ввод ─────

NEW_FILES_B64_3816 = {
    'core/smartinput.py':
        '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',
    'core/smartbrowser.py':
        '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',
    'core/diag.py':
        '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',
    'core/gui.py':
        'eNrdfe1uHMeV6H8+RUPGoruj0VCkZMcZhVkktjcwoOz6Js69P2hiMJxpkr0c9gyneyQxXAKiFFvxymvFju01HFuOnEX2R7IATYkSLVEU4CcY'
        'voKeZM9HVXdVdXX3DEXb8RXs4Ux3fZ5z6tT5qlOnTp0a/eHo6mjn6Lej/aMbo72j7dHD0f7oKwc+Hh9dgwdX4dXe6KujbeflIOi/1A1akeMl'
        'q2GUBIOac+lc/cX6zAvO06sfOKMno8PRI6h2E+s/wbpQ8/Ho8Gjbr09NjT4Y7UKBr/AJFngIZfdHD6la1nY9uBI43uhLqPnAgXFdHd09uj46'
        'wIZgOIejXd+BBq+NHsLAbkKDO9DNNWd0e/TJ6LPR7QvQGvV6H3rZG+1NQS+HUHMbR3b0DnW954jm3sWWtqGtnaP3jq7Bt1s4qB0cEv55DP8/'
        'cnDM8IqKUfVdGDbOah+Ke2fOtHtR3OsGDAAaNZR5Ak1uMyCmxHD2RwfO/wujTu9yXHMI4ttQbB8+d7ixGsx2tEtzPIC316DGA/j7FnU02ncI'
        'GTCMo5t+XYK94Yz+MPrj6Pej93Hyow9TOEwxLo6uA04FhHahqz2aDrR7AJ/3GTXYE0PtcHQPQP0QZ8rTARA6NCAEHQAyGyGMHMAAeGhMTZ1x'
        'aABfQN+fjz6G4dwefdFwoOurBC2YnHNxZvri7PTFcw5V22cM3gO4EE4ATIQT7h/eA4C2of6bTCc8tLuIx9qUk47hDE3xHnzdJUq7Tw1Cb6O9'
        'WkqKAMBbsgUuBpiF1/dpeALDiJzdo3eO3hsdXMDZfACzuANw/NjB/z6H2X1OvxAmRIuCwr8kNF4HcELDCNkDxhAAqhMOHK/dGwTT8VprkCwO'
        'AO3BoN7f8Bs4hYeE4D2cFLSxjzMWs9mmYV7DEnLcXxLBHdRE3zQlKgflxXQOEG4wg2s0k5tQ5RBHdBfnB19vED0fjPahb09fd0RR2MvD0Z5f'
        'syD4jNqgQd+MFpgODu0edcYr412azw42Cq3RooOu9UJIW9u0EqBJnCOOYV9g6qGCelgCCFZcwrvQLi7869A6kw0wpx1gKY+ObhLRYGu7tPS5'
        'B+hwFymJ8Po5UCZhtoF0eECUgcOnlQHLEwrvE/8DWDlP33rfoaX7IIXtDi4+HLQd3rhwqdo4U1cXArEyamuP6z5BSIgh/wkG/ZfRhzDsO6O/'
        'Npxf/vQX0y+99usinDPciSZ3puWipqUARA7Df2ea+NIt+poMwjUutM90SCzmGnX8CVD9n+D/z2Bdfzz6rFHcXyF/HO1N56dNNQlNjxGDR2/W'
        'HCLQfWqBqJ7RAYSFe8YXCvdJO7mH+wJBl5b3l9D0l0TUh7SqsBW5Q/GivYH0inN2XnptI1npRcBCR7+HNt7kSSPTI46ww/zsUwD6BwD0P47+'
        '5nhydILeYE6PofxbvGwlV0bKhRbelfuI2L+Yop4gBI5u+Q1nrdcZdoMmsgPkZd3gUtBttnvDKIFdIQ66QTsJOs3VYAN+/p9hMAwu9pZrjmAf'
        'WK15qdUdBlS5vRK0V6F0mARr8bT81W8lK/F00ltehn7wVc1pDZNeP+z2kiYVwrr9Qa+tNuesD1tq+ynxfQhwuANYQA7/R/j1GVDDh8r+n+J2'
        'l3kirCtcVIgemG6SrNb/uZcEi73eKi2cJ0x6R+8iF9wlVrTDXAzZE9ICUMfbLIBoPDrdou7iokSCu5BuaUzgd5nADoXgscMY4o1sF/nEoSBP'
        'WKbY+xOiFmJ8glX3W4NWtxt064Nh1AyjZrIyCFod5Ip5WYj2RlxlxPSv0je5dj4AWH08+gj3YocIiRfQoSB8XDjXkKhwlQN5KRtlLccoxMZA'
        'fKlmMETgeXIzoQVFS/OxzyR/Dcd3P0exFg6PO8jRDdq28P2uo8pMwIfyzAs6QJ52Q0h4ROe78OY+gjMvS1Sy+f3cJBBJ9alTp05NTYVr/d4g'
        'AQKF1SB/MGbCaHlq6vVXX7/4ijPnuKkE6U5NPecIIrxFxPFQpTX6eZd+7GZbGI7qMfINIVn5knHsCwnxVgoWZkI0M2juEe7GkgnAnKZe/+nP'
        'fgXj8VxYMwak3ZrjAjnwJrPPRC3ZPb37XKKaf+nIpmef6HBy/ampqU6wpDIWj7/HJGo4DgBxdCfd5PedVO4kZptJXUDXGa9jIUOhHOJe85vA'
        'mWphp0Z8qxa11oLaIIxXa63OWhjVev0Els3WQh3xhl3jaAAU8wv0a6k3cNacMBJjjR34Pb/Ag5Sl661+P4g63mb6FP+50K3bcOJk4K3Vl4PE'
        'owcADtfHRuBPTS8fdvTi8LukNM0GKgBLkxX4Uc05R1XOmTVw5noP9KSkDwSTXoOelNQgmEIV4J1dWYef1Zx/anXjwDdrMPyNKuJhYR0sT6+y'
        'F1s+Yy9IhoPIiWHBBR2PtiwH4D7Xba0tdlrOoOF4g3kBqYWaA98BzAu+pEh1b6PaCj3+NxHgI1x4OgGyTJpyRFi/Bw1nc6bhRDVnlj7PwedW'
        'OaGm9NcbJkB+WP0sVT9L1c9upeQ4QHLEsWVU2L3UhToDkwzS9+ESFYF60HpDAyY8mId3C87pOWdGBSG8EEDRtngTKp8AM3kXJybYFf4ApUQI'
        'ShOt1WwJ8gjmATu4Zhb0aeNsxFSBEHynFXXkbyztL0whL336wVX4T/TPSpvURQT31DQhYCvTRSJyxmBrBTKS6K38PwZmXizyBlamR4ya96pd'
        '/GEMFwj56ad/qMlNijb0mlARaiyiHwilDEUUQ3lTob006K05KEvUgccFQCW8Xa0M11pRMw5/E1Ap0AhXkS+6zr85bv1fe2HkCaDTG2YI8wva'
        'KvTc066JrQBWreN+/QAINOtBNoXf4cVZc8UPTH5V4/HU5Jt2K2kmYdIVr/2UcluD9srksE6llyI4E4U8IdnmOsqGk0ITJNEOAjPdSndUQIVx'
        'E3TxFFhSXXS/EdjiUFI4oiCug9AQur1+zYnGg6GpBktIPv3tRzXntVdfrqFeWAPl5tf/IAl3UjAasOjbYYH7V+TzX1GkLzdXAxgK2ETJy7EA'
        'muNuNuozS1tuHbjRWiuRBdr9YbPfTrBUPQfcfm6jPQ2jdebJSgYqw9HbyCsX1NEDwBNit+kkMmQYCo+3NhYmTDG1iHfsUhXmH8ykUclF6fnh'
        'MyJmrZJI18qJVLxOQoUBiDYH4bJOsZqK6dGnAqbbgjHeIMVAmPEe0CrEFQ+6jX0XQEkSIF97evUvCyiKA4RxN5rHSS1IeCF0YX/Jb2TZDsYD'
        'EszSWMALxgxILc7N4HNkOdIMo00F99tsKns5cx+ZVzLWVjhV20ZMnEHZiW1QVqZDxdMJKZo9FyWhjD6auDbmRHllkoKAH0rxggwh6rZ2dF3H'
        'G5vFpARy/YK0Gu8SBN6WFmWpTqMhT1iSD0FiIx0xI3I5SwVZDVWa4lnK4fvO3BzORZesBoI25pyolyhollKtXpghTUKwqKhtpVQl3dWSJuj8'
        'EpK9yELe13KWM7I8HL1XhHTn67+yaeLrR/6YcMgmSMOGcYgBGrYbU2T8s5DC9shWefS7zND2ABVvJOdHbPrmDVjBuiCDvMtiz2bQ1QikPkUD'
        'UBjATmb5Qj/AH0d/A2n2tkMC42OiHbTV3ZBG27doXIJBEPFcnab+DmCvuzktpNqrPJgvj/6DDETwRlgeHCdvWs8A1Q/bq/4FpEnmJHsSRmSs'
        '3CcR9hC+vz/6VHDnN8U4ySLDU4NF8PHo4zOZzItPuMQhsawdYQI6tMHAcORkjrU6dptfSqlODnsO929lSCQhsfBP8jLsQ1Z7jrRLFHlIUF/Q'
        'SQOG6tclVembk9yWVGhTCYRzAPJOc3EjCVCeLcEH0a0q1nJlZsuoo1nYIhexKGvFi0fjmFkb3I1FqVVf44prd1txnBpeVRYqbYWHNh+fZqts'
        'OJcHsMY9HwUxUG+AiSJbYEUpMzrusKvgMLWi3YPViI9+/utXiWlQ58gCmqC/h0mz6YHyuORn08af9XWYNZnG6jRqz9dfN7u99ioUSQ1m9Yvw'
        'AEqlrfNgsXDNSYIridIBzvy/WF4WzjaaPk+Z6hEdSjfvDsmpO6oDAOTEDirhqX0Q5p2xRLEBYK86u+eZ1fvDxENBk4aVTUygsBtE9EZYT7IZ'
        'LXWH8YoJrNK5UA3Hi3pnen3TOfiYWdB1tPySpwT9QXu80H0dUd0wAkHS0vF/otWXFryyeVAHD4mQGF7Mxz3aRx5kvm3iKLoX9olCjgdIMDpM'
        '2ewhrG747/JK2A2c1wfDQIdzMjD2WVFbWuEEHmBNNaPe5VaYeL6+1QZX2kFf2Gbrr6z1E0t7mg2EF1hqqv35MFT2WzLBHjrCI/WIXNSCXzVS'
        '14Fhyq0pln3eLhR3MToFCzwKJUsMNLheLwGRuhV1usEAxAJhsJz7514UwK8gaYmvvX7CTxWESxO18D+1YviaviSuKl/JkskqKFTtQa/bDTpI'
        '0foSprf0JaGVDD8TpUV6hQNG9gd/9BdyDvCyE7YTL/0Ni2Zzy2AWODFZkL7bCuGUZSH6biskDL8WozSpMPJrTOIcwi9HNeY/UnWag2A5BI6w'
        '0RRNqPRIHXd7y9CvZOAmNxyGOXYJr57j3TajNyEE0TpkusI1xuxcpTbakpWluKv3tjiMN6A7Fje1N8EVILY26Hzw+mz66jmLGG1Qu9FBMzWw'
        'Z4B6TnXp71fY6Yq0FrMf3CDRxuLqL2LbAHAENr+5qi7pzfQLmjG9XcbOV1TL0NGNDXFxGHaBsynLTWwdmZ2TG8DP7dQx1NDdlfvO6UJf5TgG'
        'zPGMnCl7EoMm5qQNPWM7gi+gGGZyjTyvqJOBz1tyN8l9tuVspgyAJKhTl4BHhL3oVA04s7/l1mHRhf3caqOmloMe1BtseO7M2RfPXvnh2bNu'
        'VmwFpA5kWslq/Z8GoN55aT29TL3fArFkKex259wroNb1W50rcy/S3405D76cV/omLwiZ/H4/+mD0KbpXKa7jC4pYQP3jT2Qq0ecknCfSaiIC'
        'pN7hJS5MuvA7I/HgSj8YJGSn/RrkuP8BjeYOSIIfQi9f2Nrn8pmpKUMNzP5iazHoejhVFrPmliz+wYaIj2BJg1y4qS8EA9beEd5slh9E7JoS'
        '1+aWs9ElV9OJ0DErdJtUC9mh5zDdTYLW1iZPasv1GUNx2Anm3G6wlLgGLUTSzT+nef1tCNfKq5hf7JHJFPqEbWoO5RWTEs7qlMBLOmktNlN1'
        'w7O9FUqJ9R0btq2v0GAbW9+g9bAVJSDwKa+fK2QJp3PRC5k0u9i7UrVCsIwFTgwa30JnWEHQmTv6SBmIl8VMUBwD6YbowpAIbkXtld5gzr1s'
        '4pdE7TmN+9R/JX68Dj9EnytBuLySzP0ITcStBGilE8atRSjj1ir3eINae1Ey57kvUXxlC03HP/ItYyqnH6MCIHR5EMSxAPhr4udia5CBncQ9'
        'GHgYdQKQ0mAVwDzcgobsfCsrDC1XIReKlHO/8zXnRXPmi0nUHAwj0fbPhknSizxoKUX6HWFBuaYEmBALmVYDLf2xsNLura0hQJn8e9SzfTwl'
        'TKJgnJ/roZlK9BfAIddxJ2wtC0LVFcasRwG9Fyp7NiIppjkUDzeCp1f/YuscaX0Ruj6pAXwmgtKuUlA0yBQF/cZBAoxmOT6pfm9j9BFGPBfN'
        'M0C15KR6ex/lZKQ4sysSHjoBSBa9jeLOBshOXJvc0VqC1enNzJ4Vgk6zD/hRzADNtdVmMgikbaPfGgRRgmPoximbmjlvaOofpM6ewzOqUY6C'
        '1x5SQBSK/yJezZn39Iegjf6OgpvIN1Rjo+ldUQJN5Q/9BU1VVyU2RVBDSziJtu35s2wRa5OjAMaeafU4OcEAXoevl8LgsqfMcrgWxXPUEABo'
        'pXd5zl1hE1BcsegFbPiPjEpknsj7qIIOGlqvW3MuA8JRppTDNA0NQVAX3XtUnqiDavj5kjx6Lng57CQrc9C8bWe6FC8KCPBWhIxcgqA3COHv'
        'nAuibBK2W12F/qiTDQSYP2V0HC2Fy8NB4G3wRidrQEd1WIdGcZPb1ZzqfQhbKqq34easXNiPqZ9ocZPOTMNiA9bDClH+ULm+c3KaiS57Gbav'
        'cXQSaCC/Q0rhsEhmbHU6HlQUZIQRd7BOssLtRN91oaj2ciJtg+0KFMx0iXdzoDZQh6Ll/wvURt7jOXfGWBPdS0C6OFzyU3ozNce9OGM5JHMI'
        'vJGUD3TDerNYbJaL3cXTG2Q4xj3plhkepv/zzmHNc1zzAO2KKOnTN9YOuAUH5WfXjME2Dl+4vm8sXpjwL2Hp9haZuwMABeBxgjWHQYCGWpi1'
        'X85bAIIhioNzOlR9y5IgpOCAZ86a2OgMNjJc/KzXQ1NihgzyoKW2KtbNoAbMy2hmI4gnbAZqaM0gaF5Cv1wONG7BCZbsaNM+hwukhxW+KhPG'
        'dLiJ+ZdC7cXxhjnGaRqHlNFtNnEx0fBsxh6vAHSZDslxgoAKLWwwNSbalJxsFkun9Ni4hgOLbZPbmJ9Z2EKFFtaVfDLLT06VUurSKVhPssY5'
        'rpEJp84muh+y4W2dGl+EWQs7xdwJXk6kEZ/PqnZNTRLa0t8ea8PKAN5VtcpPM46hnCli+wT+nCY2A1+KjqqUqpwoQmAQtfDyn3uB+BY2R2yM'
        'A3qfR3756ss21pjGCc0+TyzvMUXnMPUCSXMjIgL3h1hC0rib0zFZymIRU4qUDAldlHzBUrG+CFqk5/6Y5eIzMz9xpbAKcjYWaLa76K3W9g7y'
        'c6akZfGMUcthFINg47kYsBNECI4w7MzJME/BlWMh1Ys4J4zZUyXk9LFwe+TcVuy0T33G24Vh5MLfzLZw3ltS340m8GKsIZrURMSd8NymgUym'
        '+ONh+TS2mL4QYvkrIXBBnZEGVjGtJnCUyPRrflJ0CK6RnVw1AmbMbfMrZduE955B97pPDoaSikGIPpaqQ2DGWmgx+kPgVcMS0JI+AgRzUyDz'
        'jE04DGwOAbZF2FiibPhXrpRCghiDRMFHxcRm1s6Q3rCyX10uQJnbc1WDcmo1GQSt1XLBeLZRdlozPet3Yvb6SjlZWiG/Qyl5RpGSQWgv3ofg'
        'ZaWUPOvbdokEfeipdYdCehvV5mP2MZVI2EoFWM1i4K9E6HhIe9SljqxJrWrhJnjFutGe1ysLhv5LWpLIzsVpiGbQyDi7DExf7nm+1UCiwUhw'
        'm69we7TZY7LW/PHsa0rrT//2JkYckUx39GZZ68N+oTh5vnIOtzGUgsRD4pVKPwweCRvZWbfX6nj5jU04GoGVkU99DKKJh9DNYEOQgyDAlORd'
        'ER9nnphmt+0tMVyK2HpAcb7bMPaiPoqWg018OVERb7ZYLEIB6Omnf2BxRgT8/miWxZk0HJnfSnmIpB0OEbcLTnwGAUqepZLa6Qduqt1C0iDL'
        'm5s/DeHmbdU2EQqgUCVBLVaKUIum/JSv93JvCBwhV69Dj4sN9RrGKk30s3l9y2541WMv2ZE37WSRpXaVKr9oMWjVn9zabvM4VkWEomdx/GFJ'
        'U1AhM6m2GP9ZRJ4acco3siApMlyPOaIOCFpJ8AzD+aQg38DYI+i2BsvPMoA7aVYDO0RoXN6sP/aA4BEaSccdUp6ratqeST9FMSU1jgK0JIDB'
        'Zspd1y5X5Fj93fTULIamA/s7nQYr8wjmchkY8keYK/qrOLIs5Zny3UBTSxSZwBIhqAkBNMVdctjdk+f/2Ix0XUB4X8Yj70htRRy/F1Ktrnv0'
        'JfPNJCIyZ/kyrMPUQPqG/tHrkWmGSagNrKcZb0RtD327q016a0joKOXj47yM3xdharGqvOCJHYueq4sL/QKADvs2gH6G4Q167ASFbP1OOZqg'
        'ROv14gxa5D+AYfbQu5us1DvhIEplbgZhfcCQc994Yxr2uzQYRAgwZgAIzo9bxQOWaDnin77zkzlQUypnzoXVeCD1tfRvJSsGDP6cKj9AEyKD'
        'Cx/uIAfWA4o3E+ebKEFRFqUsDqUDqaE6/x5l26ADBBz/pgS+pmO63Busen7ZZAaBmA6MdMoIqsCUC4vLHrVim6moO8lcx5idmM0FFSgiYYSW'
        'H0LGZBcGznZaFDqZrRAQxzAavtleCbsdQJ8rRm0ukzAOozgBrhF42Aaw2GEf5JKUUPAhnYk5Z9HX6Uh20ktaXZBtUkkYq0yZsZNj155fqDnC'
        'ZEaHfO5lqVpcm8QugvDwT6FAP0dzt1DGMPQE+oOoA1gW2PbzRbu95TqHqi+5CrIpiPsBorvhbGInW4S/TTGfrTciVW/kaOVX6E/YizA2N2hU'
        '9HVbdqAQTkMQGSc8ecB5MgSvwTMZlRvakruZbPQDD/bgJh17aja3YAIBj1cx0GlgKdk4hPlSRLIhs8uOLdriPvV48jy154xX2uaBVhnlmVX8'
        'ZrnL+4HyCOPI5XpQFWPddsUkZUHLYrndk4+PVMWzCEuV9ei4r4dplx5+seiHmfNYd5+VaaINx3VO6wdnRHNNPE3gKRDxzf1PM3JOZOO0nIA3'
        'xTj1tFvl2UbiZUmwlsoZjKkODClc2sDRezS++kZO1MBqpdbOHgU5KYceFZDUqLqV/NLzkbUSlGv9RhTEZiVGYbUUB5SAGVO3Cr00UVyITPyw'
        'jllmhbZnRGw4ReIu7VhC/5Dh0Zxwzn4OTTTIx7sKzNGLz2qPrl6+JvjYdq1mm5DH9Bt2c7Mu8KRt+QWHTUxE4H5s4Z0F+riQri3HPbOzWqkr'
        'FHQJHbKtaKPZW1oC6MI3Tz+u6lthpdJvko41JXHRoBmFamwNvjnlopgMnPhxzABjHQzFsJOCE6mGSkIH7xBIxvnWAriMJSygmE3t6lQ03jH7'
        'zPANAhGujeFaLt1DMXPIUFwlu+Rgr4F+9Ig9yzwPf8uChqM35flZPAhaIWZ4m0piAJqav+VzMr8Jjt3Wy7txR3eqj9qS6pE7bFt8iLaui245'
        'EdaAbIFtyzx+LHWAdP4UcpqJdnsOy711QxBTTEl2KazC3GCxYuE4PDlCpzj8Ql84tgNka0Ect5aDxd4VRYnlc7V6+gPr4pI6P5aoAHHKMEkU'
        'MJI9qJtNociQ5r2ko34E8sMqKnZtR5x18rDsSmJaGWzqrXh1I4ijnudW4mu8YPWlnK3yvdGHo/8Ear9Nn3wa5bPRbbGm6ZTxVtUpDTlp6wlw'
        '1Mb/nfNV4hb0j29EnnlK6kyq84ozLQDuMbtEPN0lc+f9sU6z++aGrW6/pYYBcfhN1Zd5dTGlCm05rmKmVXhscNDuPQzk6QRbOZqx2ic0zWZM'
        'M0Vm6LWxhyITsiNyj14/eltmP1MMLzJMmxiUcprEwhBKd7dqbOC2Fv8GYJ5ubQInNKM4aS6F3SCWDhQBGvMUfiGW1C0o/o3f+MnMzJYD2rqi'
        '7I4JYGG4toE4ZyRHW/Oe3VauWYCUCIF7RElicVGMAEVg0kb7LXDhjEc4Pzatggobw1juMFpCNnbHzHdMKSJNLp3GAR+mUNGT9AjG7dfLOWqr'
        '5iwKUw5ab8USnZ9ZGIPCBkHfWO4Cl+l6x9bzRuSgX0lgFjBIDIOy2wAiAw0b+z/tuDkGYDeNVffQEMnRJb9BNeydNKaTT+/hg5TS6mMSe1Ew'
        'y7mGcoC2NG/1txLKIg7NfYeRLLPfbiTLx5Qv3MsySftjBLXEbNuzBLVMHMySNfVtB7PI85GVQSAfMw1Kwi8g0DG9lNxrGYT/DmMsMP9fGlBK'
        'aQ3tIRYiNeDzL5ChXbj1cnET8bhxE8/bKpbGTcRm3MT3K/whPmb4w0lGFsTPHllwO8v9r+wVmIxt17TQ7o09KhZmy0alCVV2Rs4eNUrrTpFj'
        '2/IgibzaRd+I9sVBhv2yjclTXYfqQTdJ4hmLK/dOY6ljqh2DIDa9dJzWVAq4nIKOJNu8opCmu4BmxnBmCRZWqcJIWH79103sfuvrRw1ODvSV'
        'MAKI0wbQq79Vn0Ro1gYyifeoMoHHsTxIcd4xFE/gGIqLHEPxCTiG0gjmfJZbc8VM6HfJg/K6kRX3RH0v8Qn6XnJul9jqdqlGk81/UiB2xwXu'
        'GztmSsLCM3xZzP+TWOnjMit9PJaVPs0xYYzsBC2KbBjOERsuao3cTliPjU/OmmhnOuNYFf//Nwaq20GBKfD7aIsb3/gjBZsiP55djhKxcekl'
        'H1YjPN4OI71WBznBqzJa7NtYGpnBBieoLIlKyu8rFpt8iFsfByXj3MK4Ew68vshfZEa/9c2YN+CR/QJ1nZ3J3ozJDYuj2orMHucbuSxg3+B5'
        'nUmtIJwf6Ds0gpz7Jo0g1ec8tLy1Y2ooBLO/O70en5xHbfzpbz/iJ5zWnlT514rOmML4pDHglz/9hTgc0R/CM9LsMR2/dvji3Fn18IWZUui4'
        '6n6/Ut3vf6PqPkpLSB8gBLUTzndAuwHfQofieMxQEMl+tPvo8PVAvL6TmQEcd7Ui44H7+iBE6LuJ0rh2jx3na77PVvG+Na1BTimneUxV5EES'
        'VrLWHMxXMZTR9Q4tDqJp+bbz4PYcOnha/wX/mWLuyWnNJ/SlSlYkK12oDLXX7lNIXSYGExZ3g4rEBqmz0LVNe4IoeStHJf8OIfNAuWBMvw9D'
        '3ItYHrBslTZE8iDsWHgA1TGpzycf1/EjjKlfQyrDZyDBBukNMfnSIq01/tQua+o3HO+Mfg3HZPnYzuSv6PB9f77xgiJWGMk8KUVsH5Pqz3GW'
        'fuIU5GOkAS5UxPfwTjFVInHqNNlQkjLwKDB+Zlc9qb5XtwfYFpJdoYFEzQ1lxfvk5pF+3jzSrzSPhMJrG0TDtWDQEsqkmH/NmbEF5PdL7CV0'
        'scs87X4L/pjBtJZ7bULTatKfzGpi8JvrJ2wk6Z+gkaRP8greHZe3imQO9b7dKqLcoUNR/vDFcmZGO5ffL7/9gqyq6Typ1zqmMryCkv1pcS9Z'
        'EUnkrC7WK4vGMruouyEjHX6Yq4u2bGE7TsPWs7yUFHGI1PA+8NkPMYYs784/MJffTpmhQI9B7BCfkuSeYUy/kEVlKAs5bQ4amVSZy+2lz2Tj'
        'GPcUTraHCLS4hJIaTcEWFqNtfc/iu36+kUvK7PydaHBKHtfvUI07//1T4xBw3zPvrLjxauZ5kQRN3NBlV+3EXVjP8yF34wqvnO62flzdbb1S'
        'd1v/frtq14/pqn0/d6v4STht14GdxUlvEHyjx9PHHswJeJDlHaAqniaBR39YcThd29Rx1du1IEUazt2Rh1TDe/N+1ZHSEg2NL+zLKWjK42OM'
        '7Nj6Gd/ipetn2WbCkkNOTTPuLeCLNkwFaS29JKxKQSIeXKIfGRmOVf1oPdWPDDdCgYJUhPjx9CMb3CfXj9bz+tF6pX60lkrg60Xu4/UKdUjc'
        'jriOMvq4KlH+dklzJU2oDyloQseG5R7KE1WQ1k9QQapGAx6fNwFd7CZe09ShtWp1SJ1RTsOxYWoM9WZ9PK/ymuFVNuFQ4FVeH8urTIsyR1di'
        'h7Ot1nE3VTb5qSR3E5NOZId3pE2Qbs+sDo2O4W836IQtYE9pwXWhfgE611P1a61A/VovUL/Wj6F+6fM6GQcz5jHHtaNMFF3MMQV86tZQm2xT'
        '5GtGJs5+VDoSakUeMXWEg4Wb/yNe0IZHneiMKO1rhVhsuNrSphmFMWXiajy73qnsjYJAYb3iqGvUU/6CmawBdYefxGW8XhJeQcFtRzcISvcn'
        'WAV5xnuceIpviPQnCXowZIMJYhzygCujwHEDHPIigjj5qN48S6EFxw90KKBHphJBjidLgCRd20MWDMH9/dGHIKv+LUdgxyGvk0e8He9slqte'
        'IsfHWFSDOQd0UFgzYiFYFduNWxWbYkyar93cp1NXKBZHebqtOZvUM53A3cGz+PWC02OTUkdmJZOXBfH9yfDjJtHDre8ywqHYXIYCCl5pJ0TW'
        'pW5r2SDq94xUWTsshtrzaIlzAtk5UJnPKjXMaHnTDUarXrCHI8le4K1DmGA4vXcIlwMWEVmZIrxxvusWp/LR7rPJcnrwdUb0WZxRRm+p34rj'
        '4n7EsArCINMLhqBHUEtmz499bkmp2VOjp8cYq4LsjajdxLz3dp0a1tDRm4Scx3TmyUAqIPToLVL25fV5oPDZ8+FPy9OlvsO37fGSOMAl8Ui0'
        'efXovdFBHv04vHnK7J/em61mx+cgct9WB9P463VEhnpZR9F/MxME0HxkudhVylfME8UFm+R3TK+K5MAyVcP10htxSUHmS2azFcJXzOb14DTP'
        'GFB+hdj7EQXfX8O4O+WU6Q5l6RZxcTuIJHywh75+TnAtb6e4Ja+erRR9mdFlBOOPwdfF3gWrCw1Z3XDRnrBBlusDo+92g66F+6ZcSU9ab11x'
        '+O9ymKwo/dYHIK0PgnbS5JuKPQlH356eWsRKLqlpUhTk0GvlWtOSHNfqHaDoPKSvIAaetd6wW5azyrrlvRHNl+aoWnDKMlDp0RsRAH+jKDNL'
        'igBD+a5GonxQxzUWRk2+o9oqSUEJ+6FfcclZw8z1d3Fm+uLs9MVzab6B8jtPtEXWvZTmxskSkRNj0E7rYinYZ866OmRWgw1hFwSqAkkef9vu'
        'sVAENSwyxiHU942rIdUJmHEOypUMuexPfrVM7socOHao5nmChS/YJbGUY+LIjEs7NvG60fq/9sIIs8qDNlEgcQmerKeWZskQX4m7gV0KgIn9'
        'auZVOMDsDiXgkhc3AeX6kMYaDtEQmhNhkeMFOaYlEO+0s5tWiRMzy35SeE2e46XXru9Mi6uzd4F9P8By0yJTDGeJesx/yTQo0hjtTKdntPYt'
        'JleV/MYcz9Orf5kcRggD1wSMvG+vMOQbxQ2rKbTbihNn2nn1ZfiAPsjlIO4W3xW513aOabUSibPsdp6ySwXHvf/SHWduHgkT27Rw7onbg2o4'
        'X3fcTnh9M3DIaWTaf8bJ/GXJllg6drxleNIVJIiAXaKpmSh3ipGvSCzIBKtfs6i5o2Dn+A+6LQsBCjvJNAWkyB+4hXKStYmopWbTyjE4toRy'
        'csMcm2CCKzSAH8u8Ij8BqheD0p6BUhAkFixjFGtp3gcaOHzaDmTyY1BRYpSsPDkY12p6KcEz10sRybEp8z9sLCgoz5QfS8dixhN3zPUm65g2'
        'fgKnO2FvVCnrzC/LcGXP+WGhE1jO/0WBz5Sgp+HYCMKd7PZdt5CAzIhdvi3UriYekpK4o2UuFzltNJcwK0vUz/G4ssgyW7i40itPCVjiVpK0'
        'T9y/0pHBjwlhBdDKWdmlUmssNxpnmVF9AkJCaMB0PHllhuv6VvbYll4lPt1cc37QMt1CIFg+SLX3VIPdJ9aNx79/y0F5o50LpKqSPrFL+Lsm'
        'joTTpPl41ywp8sqBpaN3daSm0YmiJ75bj05em6wJx45WHE/TvK1bz7xMWCzvn/qScUq+Hdx76Gz1QoE268yaN0+BigeAMuDIec9LgakbR8SB'
        '+V2CMJrDJXQNB7i4PwtNgLS45RE/RVHP5SAaB47aZEhDVSDKFjGkRWWaIsgAjR04O/j/B6uX86KpsGQcWtJEavO1uPYdTy5p4xCBNDmQwirN'
        'JzsWsXQYrtf7oKx7OEYYIgzQtNkMw+b6MBja3aCZnUN1/Twi07bi+klncXSTx10atCBNXfp4L6+E3cBB40Sj2jiRTkdiFieK0Q1R73IrTDyr'
        'aYCmWX9lrZ/YrvTK62QFPXsprkvtD5boZN1yiLcwW9UZoX7uUAodAfQ0nyr+VFKccVZGYbfaZos8HSoVeGP9Fu+Yu0eompk9izkdt/3yLO3t'
        'lWFEt8+5rGWmTARzLcem9xFXC1YoUM3p8nnTPizNy35JHRlpwlEm1EVZ8TgIuKw/yThS8/fJGKuz/ShdWMdquPr67ikRdrQcwma2IZV5aUBE'
        'SlJvniTq2RMC0Y7US/HtQ9rKvdS1viu2Zul44yVuSUjK17PiehfOrj0n20/4pFNGZhqgSFwRA5biyi/+5eVfX3zlVyZDVh8Xg08Unl8QYOm2'
        'hlF7xZP8viY7m0MejkpH0hJf0RJLXxW4GcekpUoMM73gCFX+sZCMxFZOuzhngPldegtkpnrye9Ek3fTIfCBl74oqlVm1jfu2OHCJvAPX1Lj/'
        '7GrFWxJvQuAQRmy8aR2QAmyAOmVuDf/vEo7eJh/Sdcd7OQj6L+HNvvX+BtMHqsyPpBvTOXMG1k7c6wZ+XUJqSjFRy7m0YkcEfiP1cjqv11fF'
        'Imj1MWY77ennsIdiqZqTx5T4K5CFHwJZ+OGnHdTXWmHU7aUOHEEJ0FFmOJ76X2lu4Vo=',
    'DeepClean.py':
        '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',
    'core/consts.py':
        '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',
}


def heal_new_files_3816():
    """Этап 0a-20 (v3.8.16): умный выбор — мультивыбор + приближённый ввод.

    Новые модули (smartinput — мультивыбор «4,5»/«4-8»/«все» и приближённый
    ввод: опечатки, русская/латинская раскладка, слова; smartbrowser —
    умный браузер вместо dir: категории, подсветка проблем, автопилот-
    решение) и обновления ядра (diag — все меню на мультивыбор и пакетное
    удаление, gui — полный GUI с пятью вкладками и мультивыбором
    галочками, DeepClean.py — умное меню, consts — версия). Маркер v3.8.16
    в первых 8000 символах — файлы не даунгрейдятся и не перезаписываются
    зря. Возвращает число записанных файлов.
    """
    markers = {
        'core/consts.py': ["VERSION = '3.8.16'"],
        'DeepClean.py': ['(v3.8.16:', 'Что нового в v3.8.16', 'smartinput',
                         'smartbrowser', 'Мультивыбор: 1,4 / 2-3 / все'],
        'core/diag.py': ['v3.8.16 — УМНЫЙ ВЫБОР', 'delete_paths_interactive'],
        'core/gui.py': ['v3.8.16 — полный перенос', 'ttk.Notebook'],
    }
    n = 0
    for rel, b64 in NEW_FILES_B64_3816.items():
        path = os.path.join(ROOT, *rel.split('/'))
        try:
            src_new = zlib.decompress(base64.b64decode(b64)).decode('utf-8')
        except Exception as e:
            say(f'Самолечение: {rel} — встроенный блоб 3.8.16 не читается ({e})?!')
            continue
        try:
            compile(src_new, rel, 'exec')
        except SyntaxError as e:
            say(f'Самолечение: {rel} — файл 3.8.16 не компилируется '
                f'({e}) — НЕ записан.')
            continue
        cur = ''
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    cur = fh.read()
            except OSError:
                cur = ''
        need = markers.get(rel, ['v3.8.16'])
        if cur and all(m in cur[:8000] for m in need):
            continue
        try:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(src_new)
        except OSError:
            say(f'Самолечение: {rel} — не записан (нет прав).')
            continue
        n += 1
        say(f'Самолечение 3.8.16: {rel} — записан (умный выбор: мультивыбор, '
            'приближённый ввод, умный браузер, полный GUI).')
    if n == 0:
        say('Самолечение: модули 3.8.16 (умный выбор) уже на месте.')
    return n


TESTS_3816_SRC = r'''
# --- 3.8.16: умный выбор — мультивыбор, приближённый ввод, умный браузер, полный GUI ---

@test
def t_version_3816():
    """Версия 3.8.16: константа + docstring-раздел новинок умного выбора."""
    from core.consts import VERSION
    assert VERSION == '3.8.16', VERSION
    import DeepClean as DC
    doc = DC.__doc__ or ''
    assert 'Что нового в v3.8.16' in doc, 'в docstring нет раздела 3.8.16'
    assert 'УМНЫЙ ВВОД' in doc and 'smartinput' in doc, 'умный ввод не описан'
    assert 'УМНЫЙ БРАУЗЕР' in doc and 'smartbrowser' in doc, 'умный браузер не описан'
    assert 'ПОЛНЫЙ GUI' in doc and 'ПАКЕТНОЕ УДАЛЕНИЕ' in doc, 'GUI/пакет не описаны'


@test
def t_smartinput_norm_and_layout():
    """smartinput: нормализация и перевод русской/латинской раскладки."""
    from core import smartinput
    assert smartinput.norm('  Выход: ') == 'выход'
    assert smartinput.norm('ЁЛКИ зелёные') == 'елки зеленые'
    assert smartinput.norm('Q') == 'q'
    assert smartinput.swap_layout('й') == 'q' and smartinput.swap_layout('q') == 'й'
    assert smartinput.swap_layout('ds[jl') == 'выход'
    # нормализация + раскладка вместе понимают набор «не в той раскладке»
    assert smartinput.fuzzy_in(smartinput.swap_layout('выход'),
                               smartinput.EXIT_WORDS)


@test
def t_smartinput_fuzzy_tolerance():
    """smartinput: приближённое членство вместо «==» (опечатки/начала слов)."""
    from core import smartinput
    f = smartinput.fuzzy_in
    assert f('q', ('q',)) and f('й', ('q',))          # раскладка
    assert f('выход', smartinput.EXIT_WORDS)           # точное членство
    assert f('выхд', smartinput.EXIT_WORDS)            # опечатка (±1)
    assert f('выхо д', smartinput.EXIT_WORDS)          # пробел-опечатка (±1)
    assert f('вых', ('выход',)) and f('осм', ('осмотреть',))  # начало слова
    # однобуквенные команды не превращаются друг в друга (граница допуска)
    assert not f('b', ('c',)) and not f('bb', ('cc',))
    assert not f('4', ('5',))                          # цифры — только точные


@test
def t_smartinput_word_answers():
    """smartinput: словесные ответы (выход/назад/все/да/нет) с допуском."""
    from core import smartinput as si
    assert si.is_exit('q') and si.is_exit('й') and si.is_exit('выход')
    assert si.is_back('b') and si.is_back('и') and si.is_back('назад')
    assert si.is_all('все') and si.is_all('всё') and si.is_all('all')
    assert si.is_yes('да') and si.is_yes('ДА!') and si.is_yes('y') and si.is_yes('ок')
    assert si.is_no('нет') and si.is_no('n') and si.is_no('не')
    assert not si.is_yes('нет') and not si.is_no('да')


@test
def t_smartinput_parse_nums_multi():
    """smartinput: мультивыбор номеров — списки, диапазоны, «все», границы."""
    from core import smartinput as si
    assert si.parse_nums('4', 30) == [4]
    assert si.parse_nums('4,5', 30) == [4, 5]
    assert si.parse_nums('4-8', 30) == [4, 5, 6, 7, 8]
    assert si.parse_nums('4, 6-9', 30) == [4, 6, 7, 8, 9]
    assert si.parse_nums('9-4', 30) == [4, 5, 6, 7, 8, 9]
    assert si.parse_nums('4 - 8', 30) == [4, 5, 6, 7, 8]
    assert si.parse_nums('4,4,5', 30) == [4, 5]
    assert si.parse_nums('все', 5) == [1, 2, 3, 4, 5]
    assert si.parse_nums('*', 5) == [1, 2, 3, 4, 5]
    assert si.parse_nums('99', 30) == []          # за границей — молча нет
    assert si.parse_nums('', 30) == [] and si.parse_nums('мусор', 30) == []
    assert si.parse_nums('все', 0) == []


@test
def t_smartinput_split_cmd():
    """smartinput: разделение команды и номеров («x 4,5-7» → ('x','4,5-7'))."""
    from core import smartinput as si
    assert si.split_cmd('x 4,5-7') == ('x', '4,5-7')
    assert si.split_cmd('x4') == ('x', '4')
    assert si.split_cmd('удалить 4,5') == ('удалить', '4,5')
    assert si.split_cmd('4,5') == ('', '4,5')
    assert si.split_cmd('все') == ('все', '')
    assert si.split_cmd('r') == ('r', '')
    assert si.split_cmd('+') == ('', '+')
    assert si.split_cmd('') == ('', '')


@test
def t_smartinput_menu_choice():
    """smartinput: универсальный выбор пункта — номер, слово, опечатка."""
    from core import smartinput as si
    table = {'диагностика': ['диски', 'диагностика'], 'выход': ['q', 'выход']}
    assert si.menu_choice('3', table) == 3
    assert si.menu_choice('диски', table) == 'диагностика'
    assert si.menu_choice('диагностик', table) == 'диагностика'  # начало слова
    assert si.menu_choice('q', table) == 'выход'
    assert si.menu_choice('мимо кассы', table) is None
    assert si.menu_choice('', table) is None


@test
def t_smartinput_nums_from_cmd():
    """smartinput: «x 4,5-7» → номера при совпадении команды (мультивыбор)."""
    from core import smartinput as si
    assert si.nums_from_cmd('x 4,5-7', 30, si.DELETE_WORDS) == [4, 5, 6, 7]
    assert si.nums_from_cmd('ч 4', 30, si.DELETE_WORDS) == [4]   # русская «ч»
    assert si.nums_from_cmd('удалить 4,5', 30, si.DELETE_WORDS) == [4, 5]
    assert si.nums_from_cmd('j 4', 30, si.DELETE_WORDS) == []    # не та команда
    assert si.nums_from_cmd('x', 30, si.DELETE_WORDS) == []      # нет номеров


@test
def t_smartbrowser_classify():
    """smartbrowser: умное распределение по категориям (каталоги и файлы)."""
    from core import smartbrowser as sb
    assert sb.classify('Windows', True)[0] == 'system'
    assert sb.classify('PROGRAM FILES (X86)', True)[0] == 'system'
    assert sb.classify('Temp', True) == ('junk', 'clean')
    assert sb.classify('Old_Sys', True) == ('normal', 'never')     # не точное имя
    assert sb.classify('Setup', True)[0] == 'installer'
    assert sb.classify('video', True)[0] == 'video'
    assert sb.classify('VMware', True)[0] == 'vm'
    assert sb.classify('.git', True)[0] == 'dev'
    assert sb.classify('memory.dmp', False) == ('dump', 'clean')
    assert sb.classify('install.log', False) == ('dump', 'clean')
    assert sb.classify('setup_tool.exe', False) == ('installer', 'ask')
    assert sb.classify('win10.iso', False)[0] == 'image'
    assert sb.classify('pack.7z', False)[0] == 'archive'
    assert sb.classify('disk.vhdx', False)[0] == 'vm'
    assert sb.classify('movie.mp4', False)[0] == 'video'
    assert sb.classify('notes.txt', False) == ('normal', 'never')


@test
def t_smartbrowser_collect_and_marks():
    """smartbrowser: умный сбор (параллельно) + отметки проблем + свежесть."""
    import time as _time
    from core import smartbrowser as sb
    tmp = tempfile.mkdtemp(prefix='dc_sb_')
    try:
        old = _time.time() - 500 * 86400
        for d in ('Windows', 'Temp', 'Setup', 'video'):
            os.mkdir(os.path.join(tmp, d))
        for f, mt in (('memory.dmp', old), ('movie.mkv', old), ('readme.txt', _time.time())):
            p = os.path.join(tmp, f)
            with open(p, 'wb') as fh:
                fh.write(b'x' * 128)
            os.utime(p, (mt, mt))
        os.utime(os.path.join(tmp, 'Temp'), (old, old))
        rows, total = sb.collect(tmp, deadline_sec=10)
        cats = {r['name']: r['cat'] for r in rows}
        assert cats['Windows'] == 'system' and cats['Temp'] == 'junk'
        assert cats['video'] == 'video' and cats['memory.dmp'] == 'dump'
        r_temp = next(r for r in rows if r['name'] == 'Temp')
        assert 'МУСОР' in r_temp['marks'] and r_temp['stale_days'] >= 500
        r_win = next(r for r in rows if r['name'] == 'Windows')
        assert 'СИСТЕМА' in r_win['marks'] and r_win['advice'] == 'never'
        assert total >= 3 * 128
        assert sb.summary_line(rows)  # умная сводка не пуста
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_smartbrowser_order_and_render():
    """smartbrowser: умная сортировка (рекомендованное сверху) и показ."""
    from core import smartbrowser as sb
    rows = [
        {'path': 'C:/a', 'name': 'a', 'size': 10, 'is_dir': True,
         'cat': 'video', 'cat_title': 'видео', 'marks': [], 'advice': 'never'},
        {'path': 'C:/b', 'name': 'b', 'size': 9, 'is_dir': True,
         'cat': 'junk', 'cat_title': 'мусор', 'marks': ['МУСОР'], 'advice': 'clean'},
        {'path': 'C:/c', 'name': 'c', 'size': 8, 'is_dir': False,
         'cat': 'installer', 'cat_title': 'установщик', 'marks': [], 'advice': 'ask'},
    ]
    ordered = sb.smart_order(rows)
    assert [r['path'] for r in ordered] == ['C:/b', 'C:/c', 'C:/a']
    lines, shown = sb.render(rows, 27, grouped=True)
    joined = '\n'.join(lines)
    assert 'РЕКОМЕНДОВАНО К ОЧИСТКЕ' in joined and 'ПРИСМОТРИТЕСЬ' in joined
    assert 'ОСТАЛЬНОЕ' in joined and '<DIR> b' in joined
    assert len(shown) == 3
    lines2, shown2 = sb.render(rows, 27, grouped=False)
    assert len(lines2) == 3 and shown2[0]['path'] == 'C:/b'
    lines3, shown3 = sb.render(rows, 27, limit=2)
    assert any('ещё 1' in l for l in lines3) and len(shown3) == 2


@test
def t_smartbrowser_autopilot_safety():
    """smartbrowser: автопилот выбирает ТОЛЬКО безопасное (граница проекта)."""
    from core import smartbrowser as sb
    rows = [
        {'path': 'C:/Temp', 'name': 'Temp', 'size': 500, 'is_dir': True,
         'cat': 'junk', 'cat_title': 'мусор', 'marks': ['МУСОР'], 'advice': 'clean'},
        {'path': 'C:/Windows', 'name': 'Windows', 'size': 999, 'is_dir': True,
         'cat': 'system', 'cat_title': 'системное', 'marks': ['СИСТЕМА'], 'advice': 'never'},
        {'path': 'C:/video', 'name': 'video', 'size': 800, 'is_dir': True,
         'cat': 'video', 'cat_title': 'видео', 'marks': [], 'advice': 'never'},
        {'path': 'C:/proj', 'name': 'proj', 'size': 700, 'is_dir': True,
         'cat': 'dev', 'cat_title': 'исходники', 'marks': [], 'advice': 'never'},
        {'path': 'C:/setup.exe', 'name': 'setup.exe', 'size': 600, 'is_dir': False,
         'cat': 'installer', 'cat_title': 'установщик', 'marks': [], 'advice': 'ask'},
        {'path': 'C:/d.dmp', 'name': 'd.dmp', 'size': 5, 'is_dir': False,
         'cat': 'dump', 'cat_title': 'дампы', 'marks': [], 'advice': 'clean'},
    ]
    picked, total = sb.autopilot_pick(rows)
    assert [r['path'] for r in picked] == ['C:/Temp', 'C:/d.dmp']
    assert total == 505
    # системное/видео/исходники/спорные — НИКОГДА автоматически
    assert all(r['advice'] == 'clean' for r in picked)
    assert sb.autopilot_pick([]) == ([], 0)
    many = [dict(rows[0], path='C:/t%d' % i, size=1) for i in range(30)]
    assert len(sb.autopilot_pick(many, cap=20)[0]) == 20


@test
def t_diag_menu_multiselect():
    """diag: мультивыбор пунктов и действия по нескольким номерам (3.8.16)."""
    from core import diag
    from core import smartinput
    assert set(diag.FLOWS) == set(range(1, 9))
    assert all(callable(getattr(diag, name)) for name in diag.FLOWS.values())
    assert smartinput.parse_nums('1,3', len(diag.FLOWS)) == [1, 3]
    assert smartinput.parse_nums('все', len(diag.FLOWS)) == list(range(1, 9))
    assert smartinput.menu_choice('браузер', diag.MENU_WORDS) == 3
    assert smartinput.menu_choice('остатки', diag.MENU_WORDS) == 8
    assert 'Мультивыбор' in diag.MENU
    src = open(os.path.join(HERE, 'core', 'diag.py'), encoding='utf-8').read()
    assert 'delete_paths_interactive' in src, 'нет пакетного удаления'
    assert 'smartinput.parse_nums' in src, 'нет мультивыбора в действиях'
    assert 'x 4,5-7=удалить' in src, 'подсказка мультивыбора не показывается'
    assert 'autopilot_pick' in src, 'автопилот-решение не подключён'


@test
def t_diag_batch_delete_guard():
    """diag: пакетное удаление — проверки безопасности целей сохранены."""
    from core import diag
    from core.app import AppCore
    from core.progress import NullProgress
    app = AppCore(silent=True, progress=NullProgress(), admin=False)
    tmp = tempfile.mkdtemp(prefix='dc_bd_')
    try:
        sub = os.path.join(tmp, 'sub')
        os.mkdir(sub)
        ok, why = diag._can_delete(app, sub)
        assert ok, why
        ok2, why2 = diag._can_delete(app, os.path.join(tmp, 'missing'))
        assert not ok2 and why2 == 'не существует'
        for root_like in ('C:\\', 'D:\\'):
            ok3, _why3 = diag._can_delete(app, root_like)
            assert not ok3, 'корень диска не должен удаляться'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_gui_3816_full_tabs():
    """GUI 3.8.16: пять вкладок, мультивыбор-модель, автопилот-отметка."""
    from core import gui
    assert gui.TABS == ('Автопилот', 'Диски и папки', 'Поиск', 'Процессы', 'Карантин')
    rows = [
        {'path': 'C:/Temp', 'name': 'Temp', 'size': 5, 'is_dir': True,
         'marks': ['МУСОР'], 'cat_title': 'мусор', 'advice': 'clean', 'on': False},
        {'path': 'C:/video', 'name': 'video', 'size': 7, 'is_dir': True,
         'marks': [], 'cat_title': 'видео', 'advice': 'never', 'on': False},
    ]
    assert gui.checked_paths(rows) == []
    assert gui.toggle_item(rows, 'C:/Temp') is True
    assert gui.checked_paths(rows) == ['C:/Temp']
    vals = gui.browser_row_values(rows[0])
    assert vals[0] == '+' and 'МУСОР' in vals[3] and vals[4] == 'мусор'
    assert gui.autopilot_check(rows) == ['C:/Temp']
    assert rows[1]['on'] is False
    gui.set_all(rows, True)
    assert len(gui.checked_items(rows)) == 2
    srow = gui.search_row_values({'path': 'C:/x', 'size': 3, 'is_dir': True, 'on': True})
    assert srow[0] == '+' and srow[2] == 'папка' and srow[3] == 'C:/x'
    prow = gui.proc_row_values({'pid': 5, 'ws': 1024, 'cpu_pct': 1.5,
                                'name': 'app.exe', 'protected': False, 'on': False}, 2)
    assert prow[1] == '2' and prow[2] == '5' and 'app.exe' in prow[5]
    qrow = gui.quar_row_values({'qid': 'q1', 'size': 9, 'time': 't', 'orig': 'o', 'on': True})
    assert qrow[0] == '+'


@test
def t_deepclean_menu_3816():
    """DeepClean: главное меню — мультивыбор и приближённый ввод, тексты целы."""
    import DeepClean as DC
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    block = src[src.index('def interactive('):src.index('def main(')]
    assert 'Мультивыбор: 1,4 / 2-3 / все' in block, 'нет подсказки мультивыбора'
    assert 'smartinput.parse_nums(choice, 5)' in block, 'меню без мультивыбора'
    assert 'smartinput.is_exit(choice)' in block
    # прежние тексты меню (пины краткости) не изменены
    assert 'Автопилот: выберите уровень — всё остальное система сделает сама' in block
    assert 'Нет такого пункта: доступен полный охват, глубокая и максимальная очистка, диагностика, всеохватный анализ и выход' in src


@test
def t_deepclean_gui_handlers_3816():
    """DeepClean: полный GUI — обработчики умного браузера/поиска/процессов."""
    src = open(os.path.join(HERE, 'DeepClean.py'), encoding='utf-8').read()
    for key in ("'smart_children':", "'delete_paths':", "'search_files':",
                "'processes':", "'proc_action':", "'quarantine_items':",
                "'quarantine_restore':", "'quarantine_delete':",
                "'purge_quarantine':", "'compare_paths':", "'disk_roots':"):
        assert key in src, 'обработчик GUI не подключён: ' + key
    gsrc = open(os.path.join(HERE, 'core', 'gui.py'), encoding='utf-8').read()
    assert 'ttk.Notebook' in gsrc and '_tab_browser' in gsrc, 'нет вкладок'
    assert 'autopilot_check' in gsrc and 'checked_paths' in gsrc, 'нет мультивыбора GUI'
    assert "text=TABS[1]" in gsrc, 'вкладка умного браузера не создана'


@test
def t_build_flags_3816():
    """BUILD.py: версия 3.8.16, самолечение умного выбора, модули в контуре."""
    src = open(os.path.join(HERE, 'BUILD.py'), encoding='utf-8').read()
    assert "VERSION = '3.8.16'" in src, 'версия BUILD.py не 3.8.16'
    assert 'def heal_new_files_3816' in src and 'def heal_tests_3816' in src, \
        'нет самолечения модулей/тестов 3.8.16'
    assert 'smartinput' in src and 'smartbrowser' in src, \
        'модули умного выбора не в контуре сборки'
    assert "'--enable-plugin=tk-inter'" in src, 'GUI (tkinter) не вшивается в exe'
'''


def heal_tests_3816():
    """Этап 0a-22 (v3.8.16): блок тестов умного выбора + пины версии.

    Блок дописывается перед хвостом if __name__ (маркер t_version_3816 —
    идемпотентность); пины версии 3.8.15 → 3.8.16 обновляются при их
    наличии. Блок компилируется ПЕРЕД записью. Возвращает число
    дописанных тестов.
    """
    path = os.path.join(ROOT, 'tests', 'run_tests.py')
    try:
        with open(path, encoding='utf-8') as fh:
            src_t = fh.read()
    except OSError as e:
        say(f'Самолечение: tests/run_tests.py не читается ({e}) — блок 3.8.16 не дописан.')
        return 0
    pins = [
        ("assert VERSION == '3.8.15', VERSION", "assert VERSION == '3.8.16', VERSION"),
        ("assert VERSION == '3.8.15'", "assert VERSION == '3.8.16'"),
        ("version='3.8.15')", "version='3.8.16')"),
        ("assert meta['version'] == '3.8.15'", "assert meta['version'] == '3.8.16'"),
        ('"VERSION = \'3.8.15\'" in src, \'версия BUILD.py не 3.8.15\'',
         '"VERSION = \'3.8.16\'" in src, \'версия BUILD.py не 3.8.16\''),
    ]
    k_total = 0
    for old, new in pins:
        k = src_t.count(old)
        if k:
            src_t = src_t.replace(old, new)
            k_total += k
    if 't_version_3816' in src_t:
        if k_total:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(src_t)
            say('Самолечение: пины тестов обновлены под 3.8.16.')
        return 0
    block = TESTS_3816_SRC
    try:
        compile(block, 'tests_3816_block', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: блок тестов 3.8.16 не компилируется ({e}) — не дописан.')
        return 0
    idx = src_t.rindex("if __name__ == '__main__':")
    src_t = src_t[:idx] + block + '\n' + src_t[idx:]
    try:
        compile(src_t, 'tests_3816_full', 'exec')
    except SyntaxError as e:
        say(f'Самолечение: файл тестов после блока 3.8.16 не компилируется '
            f'({e}) — не дописан.')
        return 0
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(src_t)
    n = block.count('@test')
    say(f'Самолечение: tests/run_tests.py — дописан блок 3.8.16 ({n} тестов: '
        'мультивыбор, приближённый ввод, умный браузер, пакетное удаление, '
        'полный GUI)'
        + (f'; пины обновлены: {k_total}' if k_total else '') + '.')
    return n


def refresh_version():
    """Этап 0a-5 (v3.8.8-r2): перечитать VERSION ПОСЛЕ самолечения.

    BUILD.py импортирует core.consts.VERSION ДО того, как самолечение
    обновляет core/consts.py (3.8.7 → 3.8.8): при первом запуске с новым
    BUILD.py конвейер целиком жил со старой версией — баннер, флаги Nuitka
    --file-version/--product-version, имя ZIP-пакета и версия контейнера
    получались 3.8.7 при consts 3.8.8. Теперь версия перечитывается из
    core/consts.py сразу после самолечения, а баннер печатается после него.
    """
    global VERSION
    try:
        with open(os.path.join(ROOT, 'core', 'consts.py'), encoding='utf-8') as fh:
            src = fh.read()
        m = re.search(r"^VERSION\s*=\s*'([0-9][0-9A-Za-z.]*)'", src, re.M)
        if m and m.group(1) != VERSION:
            say(f'Версия после самолечения: {VERSION} → {m.group(1)} '
                '(core/consts.py: баннер, флаги Nuitka, ZIP-пакет и контейнер '
                'строятся одной версией).')
            VERSION = m.group(1)
    except OSError:
        pass


def syntax_gate():
    """Этап 0a+: синтаксический гейт — весь проект обязан компилироваться.

    Каждый .py проекта (кроме артефактов сборки, кэша и исторического
    бэкапа _backup_377) компилируется ТЕКУЩИМ интерпретатором. На Windows
    это Python 3.10 — синтаксис 3.11+/3.12+ (например, PEP 701: обратный
    слэш внутри {...}-выражения f-string, как в appaudit.py 3.8.0/3.8.1)
    ловится ДО запуска тестов с честным «файл:строка», а не выглядит как
    «тестовый процесс аварийно завершился без сводки».
    """
    skip = {'__pycache__', 'build_stage', 'build_nuitka', 'dist_protected', '_backup_377'}
    bad, checked = [], 0
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            if not name.endswith('.py'):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, ROOT)
            try:
                with open(path, 'rb') as f:
                    src = f.read()
                compile(src, rel, 'exec')
            except SyntaxError as e:
                bad.append(f'  {rel}:{e.lineno}: {e.msg}')
            except OSError as e:
                bad.append(f'  {rel}: не читается ({e})')
                continue
            checked += 1
    say(f'Синтаксический гейт: {checked} .py компилируются '
        f'(Python {sys.version.split()[0]}).')
    if bad:
        die('синтаксическая ошибка в исходнике — сборка остановлена ДО тестов:\n'
            + '\n'.join(bad)
            + '\nЭто SyntaxError уровня исходника, а не нативный сбой: строки '
              'вида f"{...\\...}" (обратный слэш внутри выражения f-string) '
              'легальны только в Python 3.12+ (PEP 701), а проект обязан '
              'работать на 3.10 — вынесите выражение в отдельную переменную.')


def preflight(args):
    """Этап 0: проверить окружение сборки и доустановить инструменты.

    Требования: Windows, Python 3.10+, Nuitka/Cython/zstandard/
    ordered-set (ставятся автоматически), MSVC — желательно (иначе Cython
    пропускается, Nuitka использует MinGW по --mingw).
    """
    if os.name != 'nt':
        die('Сборка exe выполняется только в Windows. Здесь доступны:\n'
            '  python BUILD.py --plan      (проверка проекта без сборки)\n'
            '  python BUILD.py --clean-only (уборка артефактов)\n'
            '  python tests/run_tests.py    (логические тесты)')
    if sys.version_info < (3, 10):
        die(f'нужен Python 3.10+ (сейчас {sys.version.split()[0]}).')
    say(f'Python {sys.version.split()[0]} · DeepClean {VERSION}')
    if sys.version_info >= (3, 13):
        say(f'ПРЕДУПРЕЖДЕНИЕ: Python {sys.version.split()[0]} — Nuitka может ещё не '
            'поддерживать настолько новый интерпретатор: при ошибке компиляции '
            'соберите на Python 3.10-3.12 (самолечение, тесты и --plan работают '
            'на любой версии 3.10+).')
    # 3.8.0: отчёт о разрядности — сборка честно поддерживает 32/64 бит
    try:
        from core import bitness
        s = bitness.summary()
        say(f"Разрядность: ОС {s['os_arch']} · Python {s['python_bits']} бит"
            f" · WOW64: {'да' if s['wow64'] else 'нет'}"
            f" · представления реестра: {'32+64' if s['reg_views'] == [64, 32] else 'нативное'}")
        if s['python_bits'] == 32:
            if getattr(args, 'allow_32bit', False):
                say('  ВНИМАНИЕ: 32-битный Python — 32-битный exe разрешён (--allow-32bit).')
                say('  Сам DeepClean поддерживает обе разрядности: честный System32 через')
                say('  Sysnative, реестр 32/64, битность PE — core/bitness.py/peinfo.py.')
            else:
                die('32-битный Python собирает 32-битный EXE. v3.8.8 («32 очистить»): '
                    'продукт по умолчанию ТОЛЬКО 64-бит — поставьте 64-битный Python '
                    '3.10+ и перезапустите сборку. Осознанно собрать 32-бит: '
                    '--allow-32bit (на свой риск).')
    except Exception:
        pass
    if args.mingw:
        args.use_msvc = False
        say('Компилятор: MinGW (Nuitka скачает его сам).')
    else:
        args.use_msvc = have_msvc()
        if args.use_msvc:
            say('Компилятор MSVC найден: Cython (.pyd) + Nuitka (--msvc=latest --lto=yes).')
        else:
            say('Компилятор: MSVC не найден — используется MinGW64 (Nuitka скачает его '
                'автоматически, ключ --assume-yes-for-downloads).')
            say('Cython-этап отключён, но это НЕ пропуск модулей: Nuitka сам '
                'компилирует ВЕСЬ код проекта (87+ модулей) в C и машинный код.')
    need = ['nuitka', 'cython', 'zstandard', 'ordered-set']
    missing = [m for m in need if not importlib_ok(m.replace('-', '_'))]
    if missing:
        say(f'Установка инструментов: {", ".join(missing)}...')
        run([child_python(), '-m', 'pip', 'install', '--quiet'] + missing)


def stage_tests(args):
    """Этап 0b: логические тесты перед сборкой.

    Тесты кроссплатформенные и не трогают систему; провал означает битую
    логику — сборка останавливается (--skip-tests обходится на свой риск).
    v3.7.4: распознаётся ЖЁСТКОЕ падение тестового процесса (когда нет
    итоговой сводки «Итого:») — с именем последнего прошедшего теста
    и кодом NTSTATUS, чтобы «молчаливое исчезновение» больше не
    оставалось без диагностики.
    """
    if args.skip_tests:
        say('Тесты пропущены (--skip-tests) — сборка без проверки логики.')
        return
    rc, lines = run([child_python(), os.path.join('tests', 'run_tests.py')], cwd=ROOT, check=False)
    fails = [l for l in lines if l.startswith('FAIL ')]
    summary = any(l.startswith('Итого:') for l in lines)
    if rc != 0 or fails:
        if fails:
            say(f'Проваленные тесты ({len(fails)}):')
            for f in fails[:15]:
                say_raw('  ' + f)
        if not summary:
            last = next((l.split(' ', 1)[1].split(' ')[0] for l in reversed(lines)
                         if l.startswith(('PASS ', 'FAIL ', 'SKIP '))), '—')
            if any('SyntaxError' in l for l in lines):
                die('тестовый процесс упал на ИМПОРТЕ с SyntaxError (трассировка '
                    'выше) — битый исходник, а НЕ нативный сбой: самолечение и '
                    'синтаксический гейт ЭТАПА 0a/0a+ укажут файл и строку; '
                    'после правки запустите BUILD.py ещё раз.')
            die('тестовый процесс аварийно завершился БЕЗ сводки '
                f'(код {rc} / 0x{rc & 0xFFFFFFFF:08x}) — жёсткий сбой на уровне '
                f'нативного кода сразу после теста {last}. Трассировка упавшего '
                'потока должна быть выше (faulthandler включён в run_tests.py); '
                'если её нет — процесс Terminated извне (антивирус/драйвер).')
        die('тесты провалены — сборка остановлена (исправьте тесты или --skip-tests).')


# ─── ЭТАП 1/10: уборка артефактов и следов в TEMP ─────────────────────────

def clean_temp_traces():
    """Удалить следы сборки в %TEMP%: onefile_*, nuitka_*, deepclean*.

    Zero-trace сборки: после конвейера в temporary-каталогах не остаётся
    артефактов компиляторов (Nuitka пишет туда при onefile/кеше). Возвращает
    число удалённых каталогов.
    """
    tmp = os.environ.get('TEMP') or os.environ.get('TMP')
    removed = 0
    if not tmp or not os.path.isdir(tmp):
        return removed
    prefixes = ('onefile_', 'nuitka_', 'deepclean_build', 'deepclean-onefile',
                'deepclean_stage', 'dc_stage', 'dc_shield', 'deepclean')
    now = time.time()
    for name in os.listdir(tmp):
        low = name.lower()
        p = os.path.join(tmp, name)
        try:
            if low.startswith(prefixes):
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.remove(p)
                removed += 1
            elif low.startswith('pip-') and os.path.isdir(p):
                # v3.8.8 («читается в temp сборщик»): следы pip-установок
                # инструментов — убираем только ЗАСТАРЕВШИЕ (старше 2 часов),
                # чтобы не мешать параллельным установкам.
                if now - os.path.getmtime(p) > 7200:
                    shutil.rmtree(p, ignore_errors=True)
                    removed += 1
        except OSError:
            pass
    return removed


def clean_artifacts():
    """Этап 1: удалить артефакты прежних сборок.

    Убирает build_stage/, build_nuitka/, dist_protected/, __pycache__ и
    временные .c/.pyd в исходном дереве + следы в %TEMP% — конвейер можно
    запускать сколько угодно раз, устаревшего ничего не останется.
    """
    removed = []
    for path in (STAGE, BUILD_DIR, DIST):
        if os.path.exists(path):
            shutil.rmtree(path, ignore_errors=True)
            removed.append(os.path.basename(path))
    for base in ('.',) + RUNTIME_DIRS:
        d = os.path.join(ROOT, base)
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            if name == '__pycache__':
                shutil.rmtree(os.path.join(d, name), ignore_errors=True)
                removed.append(f'{base}\\__pycache__')
            elif base in RUNTIME_DIRS and name.endswith(('.c', '.pyd')):
                os.remove(os.path.join(d, name))
                removed.append(f'{base}\\{name}')
    tmp_removed = clean_temp_traces()
    say(f'Очистка: {len(removed)} артефактов проекта'
        + (f' · {tmp_removed} следов в %TEMP%' if tmp_removed else ''))


# ─── ЭТАП 2: стайдинг рантайма ─────────────────────────────────────────────

def make_stage():
    """Этап 2: чистая копия рантайма в build_stage/.

    Копируются DeepClean.py, core/, modules/, requirements.txt — только то,
    что войдёт в exe; BUILD.py, tools/, tests/, native/ остаются вне
    продукта. Возвращает число скопированных .py-файлов.
    """
    os.makedirs(STAGE, exist_ok=True)
    py_count = 0
    shutil.copy2(os.path.join(ROOT, 'DeepClean.py'), STAGE)
    for fn in RUNTIME_FILES[1:]:
        src = os.path.join(ROOT, fn)
        if os.path.isfile(src):
            shutil.copy2(src, STAGE)
    for d in RUNTIME_DIRS:
        shutil.copytree(os.path.join(ROOT, d), os.path.join(STAGE, d),
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '*.c', '*.pyd'))
        for dirpath, _dirs, files in os.walk(os.path.join(STAGE, d)):
            py_count += sum(1 for f in files if f.endswith('.py'))
    say(f'Стайдинг: {py_count} .py-файлов рантайма скопировано в build_stage.')
    return py_count


# ─── ЭТАП 3: Cython — машинный код модулей ────────────────────────────────

CYTHON_SETUP = '''
"""Автогенератор расширений Cython: каждый .py рантайма → .pyd.

Файл создаётся и удаляется конвейером BUILD.py автоматически. Директивы
выбраны для максимальной защиты: без комментариев, без проверок границ,
MSVC /O2 /GL + линковка /LTCG (перемешивание машинного кода).
"""
import os

from Cython.Build import cythonize
from setuptools import Extension, setup

ROOT = os.path.dirname(os.path.abspath(__file__))
EXCLUDE = {"DeepClean.py", "_cython_setup.py"}
EXTS = []
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in ("__pycache__", "build")]
    for fn in filenames:
        if not fn.endswith(".py") or fn in EXCLUDE:
            continue
        rel = os.path.relpath(os.path.join(dirpath, fn), ROOT)
        mod = os.path.splitext(rel)[0].replace(os.sep, ".")
        EXTS.append(Extension(mod, [rel],
                              extra_compile_args=["/O2", "/GL"],
                              extra_link_args=["/LTCG", "/OPT:REF", "/OPT:ICF"]))

setup(
    script_args=["build_ext", "--inplace"],
    ext_modules=cythonize(
        EXTS,
        nthreads=max(1, (os.cpu_count() or 4) - 1),
        compiler_directives={
            "language_level": 3,
            "boundscheck": False,
            "wraparound": False,
            "always_allow_keywords": True,
            "emit_code_comments": False,
            "embedsignature": False,
            "linetrace": False,
        },
    ),
)
'''


def cythonize_stage(args):
    """Этап 3 (v3.8.8 — OPT-IN): скомпилировать модули рантайма в .pyd.

    ПО УМОЛЧАНИЮ ЭТАП ВЫКЛЮЧЕН: отдельные .pyd в дистрибутиве — «легко
    достающиеся файлы» (жалоба пользователя 3.8.8); теперь ВЕСЬ код
    рантайма компилируется Nuitka ВНУТРЬ DeepClean.exe — в дистрибутиве
    нет ни .py, ни .pyc, ни .pyd (проверяет dist-аудит ЭТАПА 8).
    --with-cython возвращает старую схему (.pyd рядом с exe) — dist-аудит
    честно предупредит о читаемых файлах. Возвращает число .pyd.
    """
    if (not getattr(args, 'with_cython', False) or args.no_cython
            or not getattr(args, 'use_msvc', True)):
        say('Cython-этап: пропущен (по умолчанию с v3.8.8) — ВЕСЬ код компилируется '
            'Nuitka внутрь DeepClean.exe; отдельных .pyd-файлов в продукте нет '
            '(«легко достающиеся файлы» устранены; --with-cython — старая схема).')
        return 0
    if not importlib_ok('cython'):
        run([child_python(), '-m', 'pip', 'install', '--quiet', 'cython'])
    with open(os.path.join(STAGE, '_cython_setup.py'), 'w', encoding='utf-8') as fh:
        fh.write(CYTHON_SETUP)
    run([child_python(), '_cython_setup.py'], cwd=STAGE)
    pyd = 0
    for dirpath, _dirs, files in os.walk(STAGE):
        pyd += sum(1 for f in files if f.endswith('.pyd'))
    if pyd == 0:
        die('Cython не создал ни одного .pyd — проверьте установку MSVC Build Tools '
            '(или --no-cython, чтобы Nuitka компилировал всё сам).')
    for dirpath, dirnames, filenames in os.walk(STAGE, topdown=False):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if fn.endswith('.py') and fn != 'DeepClean.py':
                os.remove(full)
            elif fn.endswith('.c'):
                os.remove(full)
        for dn in dirnames:
            if dn in ('build', '__pycache__'):
                shutil.rmtree(os.path.join(dirpath, dn), ignore_errors=True)
    say(f'Cython: {pyd} модулей → .pyd, исходники .py удалены из стайдинга.')
    return pyd


# ─── ЭТАП 5: шифрованные файлы данных продукта ────────────────────────────

def prepare_secret(args):
    """Этап 5a: вычислить секрет контейнера и вшить его в СТАЙДИНГ-константы.

    Вызывается ДО Cython/Nuitka (v3.8.4): раньше секрет внедрялся в
    build_stage/core/consts.py уже ПОСЛЕ компиляции — в готовый exe он не
    попадал, и сам exe физически не мог расшифровать собственный контейнер.
    Теперь порядок честный: секрет вшивается в стайдинг → компилируется в
    машинный код → тем же секретом шифруется контейнер. Значение секрет
    запоминается в _PAYLOAD_SECRET для build_payload/verify_product.
    v3.8.7 («ключи зашифрованы»): ПО УМОЛЧАНИЮ — уникальный случайный
    секрет (256 бит): раньше по умолчанию действовала производная от
    имени/версии (известная всем строка — контейнер сборки по умолчанию
    мог расшифровать кто угодно); явный --payload-secret VALUE задаёт
    своё значение. В стайдинг (и далее в exe) секрет попадает ТОЛЬКО
    ЗАШИФРОВАННОЙ обёрткой (соль+маска XOR-PBKDF2) — открытого текста
    ключа в exe нет ни в одном режиме.
    Возвращает эффективный секрет (при неудаче внедрения — производная).
    """
    sys.path.insert(0, ROOT)
    from core import crypter, payload
    secret = getattr(args, 'payload_secret', '') or ''
    if not secret:
        # v3.8.7: ключи шифруются ВСЕГДА — у сборки по умолчанию собственный
        # уникальный случайный секрет вместо общеизвестной производной.
        secret = 'random'
    if secret:
        if secret == 'random':
            secret = crypter.random_secret()
        if not inject_payload_secret(secret):
            say('ПРЕДУПРЕЖДЕНИЕ: секрет не внедрён — контейнер будет на производном секрете.')
            secret = ''
    _PAYLOAD_SECRET['value'] = payload.effective_secret(secret)
    say('Секрет контейнера: '
        + ('случайный (256 бит, уникальный для этой сборки) — вшит в exe '
           'ЗАШИФРОВАННОЙ обёрткой (случайная соль + маска XOR-PBKDF2, '
           'открытого текста ключа в exe нет)' if secret else
           'производная имени/версии (внедрение не удалось)') + '.')
    return _PAYLOAD_SECRET['value']


# Маркер блока зашифрованной обёртки секрета в стайдинге (v3.8.7).
KEYWRAP_MARK = '# --- BUILD.py: зашифрованная обёртка секрета (v3.8.7) ---'
KEYWRAP_ITERS = 120_000

# Блок, дописываемый В СТАЙДИНГ-КОПИЮ core/payload.py: ветка восстановления
# секрета из обёртки (выполняется скомпилированным кодом exe, только в RAM).
# Исходники проекта не меняются — патчится копия, из которой собирается exe.
KEYWRAP_UNWRAP = '''

''' + KEYWRAP_MARK + '''
# Секрет вшит в consts ТОЛЬКО как соль+маска (XOR-PBKDF2); открытого
# текста ключа в exe нет — восстановление выполняется здесь, в RAM.

def _payload_secret_unwrap(salt_hex, mask_hex):
    """Снять обёртку с секрета контейнера (только в RAM, ничего на диск).

    маска = секрет XOR PBKDF2(привязка-продукта, соль): exe хранит только
    соль и маску — сам ключ нигде не лежит открытым текстом.
    """
    import binascii
    import hashlib
    try:
        from core.consts import APP_NAME, VERSION
    except Exception:
        APP_NAME, VERSION = 'DeepClean', ''
    try:
        salt = binascii.unhexlify(str(salt_hex))
        mask = binascii.unhexlify(str(mask_hex))
    except Exception:
        return ''
    binding = (APP_NAME + '/' + VERSION + '/payload-keywrap/v1').encode('utf-8')
    stream = hashlib.pbkdf2_hmac('sha256', binding, salt, 120000, dklen=len(mask))
    raw = bytes(a ^ b for a, b in zip(mask, stream))
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return ''


def _effective_secret_wrapped(payload_secret=''):
    """effective_secret с веткой зашифрованной обёртки (v3.8.7)."""
    if payload_secret:
        return payload_secret
    try:
        from core.consts import PAYLOAD_SECRET
        if PAYLOAD_SECRET:
            return PAYLOAD_SECRET
    except Exception:
        pass
    try:
        from core.consts import PAYLOAD_SECRET_SALT, PAYLOAD_SECRET_MASK
        unwrapped = _payload_secret_unwrap(PAYLOAD_SECRET_SALT, PAYLOAD_SECRET_MASK)
        if unwrapped:
            return unwrapped
    except Exception:
        pass
    try:
        from core.consts import APP_NAME, VERSION
        return APP_NAME + '-' + VERSION + '-payload-v1'
    except Exception:
        return 'DeepClean-payload-v1'


effective_secret = _effective_secret_wrapped
'''


def _keywrap_binding():
    """Строка привязки обёртки (идентична ветке восстановления в exe)."""
    sys.path.insert(0, ROOT)
    from core.consts import APP_NAME, VERSION
    return f'{APP_NAME}/{VERSION}/payload-keywrap/v1'


def wrap_secret(secret):
    """Зашифровать секрет контейнера в обёртку для вшивания в exe.

    v3.8.7: раньше секрет писался в staged core/consts.py ОТКРЫТЫМ
    текстом (PAYLOAD_SECRET = '<hex>') — вытаскивался из exe поиском
    строк. Теперь exe хранит только случайную 16-байтную соль и маску
    (секрет XOR PBKDF2(привязка-продукта, соль)): восстановление —
    скомпилированный код в RAM. Возвращает (salt_hex, mask_hex).
    """
    import binascii
    raw = str(secret).encode('utf-8')
    salt = os.urandom(16)
    stream = hashlib.pbkdf2_hmac('sha256', _keywrap_binding().encode('utf-8'),
                                salt, KEYWRAP_ITERS, dklen=len(raw))
    mask = bytes(a ^ b for a, b in zip(raw, stream))
    return (binascii.hexlify(salt).decode('ascii'),
            binascii.hexlify(mask).decode('ascii'))


def inject_payload_secret(secret):
    """Вшить секрет контейнера в СТАЙДИНГ — только В ЗАШИФРОВАННОМ виде.

    v3.8.7 («ключи зашифрованы»): в build_stage/core/consts.py кладутся
    ТОЛЬКО случайная соль и маска (wrap_secret) — открытого текста
    ключа в стайдинге/exe нет; в build_stage/core/payload.py
    дописывается ветка восстановления (KEYWRAP_UNWRAP): exe снимает
    маску в RAM и расшифровывает контейнер. Исходники проекта НЕ
    меняются — правятся только копии стайдинга. Возвращает True при
    успехе.
    """
    if not secret:
        return True
    salt_hex, mask_hex = wrap_secret(secret)
    cpath = os.path.join(STAGE, 'core', 'consts.py')
    try:
        with open(cpath, encoding='utf-8') as fh:
            src = fh.read()
        if KEYWRAP_MARK in src:
            # повторная сборка в том же стайдинге — обёртка перезаписывается
            src = src[:src.index(KEYWRAP_MARK)].rstrip('\n') + '\n'
        src += ('\n\n' + KEYWRAP_MARK + '\n'
                '# Секрет контейнера ЗАШИФРОВАН обёрткой (соль+маска XOR-PBKDF2);\n'
                '# открытого текста ключа здесь нет, восстановление — в RAM.\n'
                f"PAYLOAD_SECRET_SALT = '{salt_hex}'\n"
                f"PAYLOAD_SECRET_MASK = '{mask_hex}'\n")
        with open(cpath, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src)
    except OSError as e:
        say(f'ПРЕДУПРЕЖДЕНИЕ: не удалось внедрить секрет в стайдинг ({e}).')
        return False
    ppath = os.path.join(STAGE, 'core', 'payload.py')
    try:
        with open(ppath, encoding='utf-8') as fh:
            psrc = fh.read()
        if KEYWRAP_MARK not in psrc:
            psrc = psrc.rstrip('\n') + '\n' + KEYWRAP_UNWRAP
            with open(ppath, 'w', encoding='utf-8', newline='') as fh:
                fh.write(psrc)
    except OSError as e:
        say(f'ПРЕДУПРЕЖДЕНИЕ: не удалось дописать ветку восстановления секрета ({e}).')
        return False
    return True


# ─── ЭТАП 5b: аппаратная привязка сборки (v3.8.9 — три режима) ───────────

_HWBIND_STATE = {'bound': False, 'mode': ''}
HWBIND_MODE_MARK = '# --- BUILD.py: режим аппаратной привязки (v3.8.9) ---'


def inject_hwbind(args):
    """Этап 5b (v3.8.9): режим привязки — adaptive (умолчание)/build/off.

    adaptive (по умолчанию): staged consts получает HWBIND_MODE='adaptive'
    БЕЗ отпечатка машины сборки — собранный exe закрепляется на ПЕРВОЙ
    машине настоящего запуска: core/firstrun.py вшивает отпечаток внутрь
    самого DeepClean.exe (отдельного файла-лицензии нет). Флешку
    разворачивает --install-usb (привязка к серийному номеру тома).
    Отправлять клиентам можно одну и ту же сборку — builder.py на
    клиенте больше не нужен. --smoke привязку не «сжигает» (--version —
    диагностический прогон, firstrun его игнорирует).
    build (--hwbind-build): прежнее поведение 3.8.8 — отпечаток МАШИНЫ
    СБОРКИ (MachineGuid+том+CPU+MAC, core/hwbind.py) шифруется обёрткой
    XOR-PBKDF2 (соль+маска; открытого текста в exe НЕТ) и вшивается в
    staged consts (HWBIND_SALT/HWBIND_MASK); копия/перенос на чужую
    машину — отказ с кодом 87.
    off (--no-hwbind): без привязки вовсе.
    Возвращает True, если вшита привязка машины сборки (режим build).
    """
    no = getattr(args, 'no_hwbind', False)
    as_build = getattr(args, 'hwbind_build', False)
    mode = 'off' if no else ('build' if as_build else 'adaptive')
    cpath = os.path.join(STAGE, 'core', 'consts.py')
    if mode == 'off':
        _HWBIND_STATE['mode'] = 'off'
        say('hwbind: привязка ОТКЛЮЧЕНА (--no-hwbind) — exe работает на '
            'любой машине без исключений.')
        return False
    if mode == 'adaptive':
        _HWBIND_STATE['mode'] = 'adaptive'
        try:
            with open(cpath, encoding='utf-8') as fh:
                csrc = fh.read()
            sys.path.insert(0, ROOT)
            from core import hwbind as _hwb
            if _hwb.HWBIND_MARK in csrc:
                csrc = csrc[:csrc.index(_hwb.HWBIND_MARK)].rstrip('\n') + '\n'
            csrc += ('\n\n' + HWBIND_MODE_MARK + '\n'
                     '# Режим привязки (v3.8.9): adaptive — первый настоящий\n'
                     '# запуск закрепляет машину клиента ВНУТРИ самого\n'
                     '# DeepClean.exe (core/firstrun.py; отдельного файла-лицензии нет).\n'
                     "HWBIND_MODE = 'adaptive'\n")
            with open(cpath, 'w', encoding='utf-8', newline='') as fh:
                fh.write(csrc)
        except (OSError, ImportError) as e:
            say(f'ПРЕДУПРЕЖДЕНИЕ: не удалось вшить режим привязки ({e}) — '
                'exe останется адаптивным (firstrun работает и без константы).')
        say('hwbind: режим ADAPTIVE — отпечатка машины сборки в exe НЕТ: '
            'первый настоящий запуск закрепляет машину клиента внутри '
            'самого DeepClean.exe (firstrun); флешку разворачивает '
            '--install-usb (привязка к тому флешки); --hwbind-build — '
            'вернуть прежнее поведение 3.8.8.')
        return False
    # --hwbind-build: прежнее поведение 3.8.8 (привязка к машине сборки)
    sys.path.insert(0, ROOT)
    from core import hwbind
    fp = hwbind.fingerprint_id()
    if not fp:
        say('ПРЕДУПРЕЖДЕНИЕ: отпечаток машины пуст — привязка НЕ вшита.')
        return False
    salt_hex, mask_hex = hwbind.wrap_expected(fp)
    try:
        with open(cpath, encoding='utf-8') as fh:
            csrc = fh.read()
        if hwbind.HWBIND_MARK in csrc:
            csrc = csrc[:csrc.index(hwbind.HWBIND_MARK)].rstrip('\n') + '\n'
        csrc += ('\n\n' + HWBIND_MODE_MARK + '\n'
                 "HWBIND_MODE = 'build'\n\n"
                 + hwbind.HWBIND_MARK + '\n'
                 '# Ожидаемый отпечаток машины сборки — ТОЛЬКО обёрткой (соль+маска\n'
                 '# XOR-PBKDF2); открытого текста в exe нет, сверка — в RAM при старте.\n'
                 f"HWBIND_SALT = '{salt_hex}'\n"
                 f"HWBIND_MASK = '{mask_hex}'\n")
        with open(cpath, 'w', encoding='utf-8', newline='') as fh:
            fh.write(csrc)
    except OSError as e:
        say(f'ПРЕДУПРЕЖДЕНИЕ: не удалось вшить hwbind ({e}) — привязки нет.')
        return False
    _HWBIND_STATE['bound'] = True
    _HWBIND_STATE['mode'] = 'build'
    say(f'hwbind: привязка к МАШИНЕ СБОРКИ вшита (--hwbind-build, как в '
        f'3.8.8) — exe работает только на этой машине (отпечаток '
        f'{fp[:12]}…, обёртка соль+маска, отказ на чужой машине — код 87).')
    return True


README_PROTECTED_NAME = 'README_PROTECTED.txt'


def protected_readme_text():
    """Текст README_PROTECTED — едет В КОНТЕЙНЕР (зашифрованным), не файлом.

    v3.8.7: раньше README лежал в дистрибутиве открытым текстом; теперь
    его байты зашифрованы в deepclean_data.dat вместе с иконкой —
    открытых файлов данных в продукте не осталось вообще.
    """
    return (f'DeepClean {VERSION} — защищённая сборка (Cython .pyd + Nuitka C + LTO)\n\n'
            'Запуск: DeepClean.exe (права администратора запросятся стандартным UAC).\n'
            f'Состав: один exe + зашифрованный контейнер данных {PAYLOAD_NAME}\n'
            '(AES-256-GCM/PBKDF2, расшифровка только в RAM) + манифест самопроверки\n'
            'SHA256SUMS.json. Этот README и иконка продукта зашифрованы ВНУТРИ\n'
            'контейнера — открытых файлов данных в дистрибутиве нет. Секрет\n'
            'контейнера вшит в exe только зашифрованной обёрткой (соль+маска\n'
            'XOR-PBKDF2) — открытого текста ключа в exe нет.\n'
            'VMProtect/подпись кода — опциональные этапы (--vmp/--sign).\n'
            'Zero-trace: состояние только в RAM, отчёты только в консоль, следов в\n'
            'системе не остаётся. Самозащита: программа никогда не удаляет себя.\n')


def build_payload(args, dist_dir):
    """Этап 5: создать зашифрованный контейнер deepclean_data.dat.

    Состав: версия/дата/алгоритм + манифест SHA-256 файлов дистрибутива +
    ВСТРОЕННЫЕ файлы (v3.8.7): README_PROTECTED и иконка продукта едут
    ВНУТРЬ контейнера зашифрованными (b64 внутри AES-256-GCM-блоба) —
    открытых файлов данных в дистрибутиве нет, и ни один файл не
    переносится из исходников как есть (иконка в exe — ресурс Nuitka,
    её байты здесь — в шифрованном контейнере). Контейнер пишется В
    ДИСТРИБУТИВ; runtime читает его только в RAM. Секрет (v3.8.4):
    берётся ЭФФЕКТИВНЫЙ секрет, подготовленный prepare_secret() до
    компиляции — тот же, что вшит в exe; при прямом вызове (тесты)
    переводится сам: 'random' → os.urandom + внедрение в стайдинг.
    v3.8.14: по умолчанию — КОНТЕЙНЕР В КОНТЕЙНЕРЕ (payload.pack_nested:
    два независимых слоя AES-256-GCM, внешний шифрует внутренний);
    --flat-container — прежняя однослойная схема (совместимость).
    Возвращает путь к контейнеру.
    """
    sys.path.insert(0, ROOT)
    from core import crypter, payload
    secret = getattr(args, 'payload_secret', '') or ''
    if not _PAYLOAD_SECRET['value']:
        if secret == 'random':
            secret = crypter.random_secret()
            inject_payload_secret(secret)
        elif secret:
            inject_payload_secret(secret)
        _PAYLOAD_SECRET['value'] = payload.effective_secret(secret or '')
    eff = _PAYLOAD_SECRET['value']
    # Иконка не должна остаться в дистрибутиве файлом (v3.8.7: открытых
    # переносов из исходников нет): если попала сюда — убираем, байты
    # уезжают в контейнер. Манифест считается ПОСЛЕ этого.
    icon_dist = os.path.join(dist_dir, ICON_NAME)
    if os.path.isfile(icon_dist):
        os.remove(icon_dist)
    # манифест ещё не посчитан (финализация позже) — в контейнер кладём
    # метаданные сборки и перечень файлов дистрибутива на текущий момент
    # (без самого контейнера — свой хэш он получить не может)
    files = {}
    for dirpath, _dirs, names in os.walk(dist_dir):
        for fn in names:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, dist_dir).replace(os.sep, '/')
            if rel == PAYLOAD_NAME:
                continue
            files[rel] = sha256_file(full)
    # Внедрение: README + иконка — зашифрованными ВНУТРЬ контейнера.
    embedded = {README_PROTECTED_NAME: protected_readme_text().encode('utf-8')}
    icon_stage = os.path.join(STAGE, ICON_NAME)
    if os.path.isfile(icon_stage):
        with open(icon_stage, 'rb') as fh:
            embedded[ICON_NAME] = fh.read()
    extra = {'embedded': {name: {'sha256': hashlib.sha256(data).hexdigest(),
                                 'size': len(data),
                                 'data_b64': base64.b64encode(data).decode('ascii')}
                          for name, data in embedded.items()}}
    blob = payload.build_payload_blob(VERSION, files, notes='Защищённая сборка: Cython .pyd + Nuitka C + LTO; '
                                      'данные расшифровываются только в RAM (zero-trace); '
                                      'README и иконка зашифрованы в контейнер (v3.8.7).',
                                      extra=extra)
    out = os.path.join(dist_dir, PAYLOAD_NAME)
    if getattr(args, 'flat_container', False):
        with open(out, 'wb') as fh:
            fh.write(crypter.encrypt(eff, blob))
        say(f'Контейнер данных: {PAYLOAD_NAME} ({crypter.algorithm_name()}, '
            f'ОДИН слой (--flat-container), {len(files)} файлов в манифесте, '
            f'{len(embedded)} встроенных ({", ".join(sorted(embedded))})).')
    else:
        with open(out, 'wb') as fh:
            fh.write(payload.pack_nested(blob, eff))
        say(f'Контейнер данных: {PAYLOAD_NAME} — КОНТЕЙНЕР В КОНТЕЙНЕРЕ: '
            f'два независимых слоя {crypter.algorithm_name()} (внешний '
            f'шифрует внутренний), {len(files)} файлов в манифесте, '
            f'{len(embedded)} встроенных ({", ".join(sorted(embedded))}).')
    return out


# ─── ЭТАП 3a: Defender-щит — исключения антивируса для сборки ──────────────

# Признаки того, что антивирус съел свежий exe прямо при линковке Nuitka:
# os.rename() падает с WinError 225 («файл содержит вирус…»), затем
# shutil.copyfile() — с Errno 22 (файла уже нет — карантин забрал).
AV_KILL_MARKS = ('WinError 225', 'вирус', 'potentially unwanted',
                 'потенциально нежелательн', '_nuitka_temp', 'Invalid argument')


def _mp_present():
    """Есть ли на машине Windows Defender (командлет Get-MpPreference).

    Проверка НЕ требует прав администратора: командлет существует ⇔
    Defender установлен. Сторонний антивирус вместо Defender → командлета
    нет → щит молча не нужен (его исключения делаются в его собственном
    GUI, конвейер туда лезть не должен).
    """
    if os.name != 'nt':
        return False
    try:
        p = subprocess.run(
            ['powershell', '-NoProfile', '-Command',
             'if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) '
             '{ exit 0 } else { exit 3 }'],
            capture_output=True, text=True, timeout=90)
        return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _mp_exclusions():
    """Текущие исключения-пути Defender (list, может быть пустым) или None.

    Чтение работает и без администратора; None = прочитать не удалось
    (жёсткие политики) — тогда «уже покрыто?» просто не проверяется.
    """
    if os.name != 'nt':
        return None
    try:
        p = subprocess.run(
            ['powershell', '-NoProfile', '-Command',
             '(Get-MpPreference).ExclusionPath'],
            capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return [ln.strip() for ln in (p.stdout or '').splitlines() if ln.strip()]


def _mp_paths():
    """Каталоги под исключения: корень проекта (в нём build_stage/,
    build_nuitka/, dist_protected/) и кеш Nuitka (%LOCALAPPDATA%\\Nuitka —
    там живут скачанные gcc/depends.exe, их Defender тоже ест)."""
    paths = [ROOT]
    nuitka_cache = os.path.join(os.environ.get('LOCALAPPDATA') or '', 'Nuitka')
    if nuitka_cache and os.path.isdir(nuitka_cache):
        paths.append(nuitka_cache)
    return paths


def _mp_ps_add(paths, ok_action='exit 0', fail_action='exit 3'):
    """Собрать PowerShell-блок: добавить исключения путей и процессов сборки.

    $ok сбрасывается при любой неудаче (ErrorAction Stop + catch) — блок
    сообщает успех только целиком, а не «частично добавилось». Апострофы
    в путях удваиваются по правилам PowerShell-строк в одинарных кавычках.
    """
    plist = ', '.join("'" + p.replace("'", "''") + "'" for p in paths)
    return (
        '$ok = $true; '
        'foreach ($p in @(%s)) { '
        'try { Add-MpPreference -ExclusionPath $p -ErrorAction Stop } '
        'catch { $ok = $false } }; '
        "foreach ($x in @('gcc.exe', 'ld.exe')) { "
        'try { Add-MpPreference -ExclusionProcess $x -ErrorAction Stop } '
        'catch { $ok = $false } }; '
        'if ($ok) { %s } else { %s }'
    ) % (plist, ok_action, fail_action)


def _is_admin():
    """Права администратора у текущего процесса (Add-MpPreference их требует)."""
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _mp_add_direct(paths):
    """Добавить исключения текущим процессом (нужен администратор)."""
    try:
        p = subprocess.run(
            ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command',
             _mp_ps_add(paths)],
            capture_output=True, text=True, timeout=180)
        return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _mp_add_elevated(paths):
    """Поднять ОДНО окно UAC и добавить исключения от администратора.

    Elevated-PowerShell (ShellExecuteW 'runas') пишет маркер-файл в корень
    проекта только если ВСЕ Add-MpPreference прошли; родитель ждёт маркер
    до 4 минут (пока пользователь подтверждает UAC). Отказ от UAC → сразу
    False (ShellExecuteW возвращает ≤ 32). Окно PowerShell скрыто (SW_HIDE).
    """
    try:
        import ctypes
    except ImportError:
        return False
    marker = os.path.join(ROOT, '.dc_shield_ok.marker')
    try:
        os.remove(marker)
    except OSError:
        pass
    ps = _mp_ps_add(paths,
                   ok_action="Set-Content -Path '%s' -Value ok -Force" % marker,
                   fail_action='exit 3')
    params = '-NoProfile -ExecutionPolicy Bypass -Command "%s"' % ps
    rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', 'powershell.exe',
                                             params, None, 0)
    if not isinstance(rc, int) or rc <= 32:
        return False
    deadline = time.time() + 240.0
    while time.time() < deadline:
        if os.path.isfile(marker):
            try:
                os.remove(marker)
            except OSError:
                pass
            return True
        time.sleep(1.0)
    try:
        os.remove(marker)
    except OSError:
        pass
    return False


def defender_shield():
    """Этап 3a: исключения Windows Defender для каталогов сборки.

    Свежескомпилированный DeepClean.exe — «клинер Windows» (правит ACL,
    службы, файрвол, hosts) — Defender эвристически признаёт его PUP и
    съедает _nuitka_temp.exe прямо при линковке: WinError 225 → Errno 22,
    Nuitka падает, сборка бракуется. Лечение: ДО компиляции добавить в
    Defender исключения для папок сборки (Add-MpPreference
    -ExclusionPath) и процессов линковки (gcc/ld). Без прав администратора
    поднимается одно окно UAC; успех подтверждается маркером от
    elevated-процесса. Возвращает True, если щит активен (или Defender
    не нужен вовсе — сторонний/отсутствующий антивирус).
    """
    if os.name != 'nt':
        return True
    if not _mp_present():
        say('Defender-щит: Windows Defender не обнаружен — щит не нужен.')
        return True
    paths = _mp_paths()
    current = _mp_exclusions()
    if current is not None:
        have = {os.path.normcase(os.path.normpath(e)) for e in current}
        missing = [p for p in paths
                   if os.path.normcase(os.path.normpath(p)) not in have]
        if not missing:
            say('Defender-щит: исключения уже на месте — свежему exe ничего не грозит.')
            return True
    else:
        missing = paths
    say('Defender-щит: свежий exe — «клинер» (ACL/службы/hosts) — Defender считает его '
        'PUP и съедает _nuitka_temp.exe при линковке (WinError 225). Добавляю исключения:')
    for p in missing:
        say(f'  папка: {p}')
    if _is_admin():
        ok = _mp_add_direct(missing)
        if not ok:
            say('ПРЕДУПРЕЖДЕНИЕ: Add-MpPreference не сработал даже с правами администратора '
                '(групповая политика?). Продолжаю без щита.')
    else:
        say('Defender-щит: нужны права администратора — подтвердите ОДНО окно UAC («Да»).')
        ok = _mp_add_elevated(missing)
        if not ok:
            say('ПРЕДУПРЕЖДЕНИЕ: UAC отклонён/не подтверждён — щит НЕ установлен, '
                'риск WinError 225.')
    if not ok:
        say('Добавьте исключения вручную и перезапустите сборку:')
        say('  «Безопасность Windows» → «Защита от вирусов и угроз» → '
            '«Управление настройками» → «Исключения» → «Добавить исключение» → «Папка»:')
        for p in missing:
            say(f'    {p}')
        say('  или PowerShell от имени администратора:')
        for p in missing:
            say(f"    Add-MpPreference -ExclusionPath '{p}'")
        return False
    say('Defender-щит: исключения активны — компиляция под защитой.')
    return True


# ─── ЭТАП 4: Nuitka — компиляция входа в exe ──────────────────────────────

def nuitka_build(args):
    """Этап 4: собрать защищённый DeepClean.exe компилятором Nuitka.

    --standalone (все зависимости в папку, БЕЗ распаковки в %TEMP% при
    каждом запуске), --msvc=latest и --lto=yes при наличии MSVC (иначе
    --mingw64 + автоскачивание компилятора), --assume-yes-for-downloads
    (без интерактивных вопросов при захвате вывода), --jobs (параллельная
    компиляция). --onefile опционален и честно предупреждает.
    Возвращает (каталог дистрибутива, путь к exe).
    """
    cmd = [child_python(), '-m', 'nuitka',
           '--standalone',
           '--assume-yes-for-downloads',
           '--jobs=%d' % max(2, min(os.cpu_count() or 4, 8)),
           '--output-dir=' + BUILD_DIR,
           '--output-filename=DeepClean.exe',
           '--windows-console-mode=force',
           '--enable-plugin=tk-inter',  # v3.8.15: tkinter/TCL вшиваются — окно GUI собирается
           f'--file-version={VERSION}',
           f'--product-version={VERSION}',
           '--remove-output',
           ]
    # v3.8.8 СКРЫТНОСТЬ МЕТАДАННЫХ («полная скрытность, компания не
    # разглашается»): в ресурсах exe — нейтральные строки, без имени
    # компании/продукта и описания назначения; --no-stealth возвращает
    # полные (для себя/поддержки).
    if getattr(args, 'no_stealth', False):
        cmd += ['--company-name=DeepClean', '--product-name=DeepClean',
                '--file-description=DeepClean - глубокая очистка Windows',
                '--copyright=DeepClean project']
        say('Метаданные exe: ПОЛНЫЕ (--no-stealth) — скрытность выключена.')
    else:
        cmd += ['--company-name=Local', '--product-name=Utility',
                '--file-description=System utility', '--copyright=Local']
        say('Метаданные exe: СКРЫТНОСТЬ — компания/продукт/назначение не '
            'разглашаются (нейтральные строки; --no-stealth — вернуть полные).')
    # Иконка продукта: вшивается в ресурсы exe (видна в проводнике/панели
    # задач) и едет рядом с exe в дистрибутиве + в контейнер данных.
    icon_stage = os.path.join(STAGE, ICON_NAME)
    if os.path.isfile(icon_stage):
        cmd.append(f'--windows-icon-from-ico={ICON_NAME}')
        say(f'Иконка: {ICON_NAME} вшивается в DeepClean.exe.')
    else:
        say(f'Иконка: {ICON_NAME} не найден в проекте — exe без кастомной иконки '
            '(положите favicon.ico рядом с BUILD.py).')
    if args.onefile:
        say('ВНИМАНИЕ: --onefile распаковывает содержимое в %TEMP% при каждом запуске — '
            'медленнее и против zero-trace; продукт это компенсирует уборкой следов при выходе.')
        cmd.append('--onefile')
    if getattr(args, 'use_msvc', True) and not args.mingw:
        cmd += ['--msvc=latest', '--lto=yes']
    else:
        cmd.append('--mingw64')
    cmd.append('DeepClean.py')
    say('Компиляция может занять 10–40 минут (при первом запуске Nuitka скачивает '
        'компилятор MinGW64 — это нормально, не закрывайте окно).')
    if args.onefile:
        exe_check = os.path.join(BUILD_DIR, 'DeepClean.exe')
    else:
        exe_check = os.path.join(BUILD_DIR, 'DeepClean.dist', 'DeepClean.exe')
    # До 2 попыток (v3.8.6, WinError 225): если антивирус съел промежуточный
    # exe прямо при линковке — Defender-щит переустанавливается и компиляция
    # повторяется с чистого листа (недоделанные .build/.dist откатываются).
    attempts = 2
    for attempt in range(1, attempts + 1):
        if attempt > 1:
            say(f'Nuitka: откат артефактов сорванной попытки и повтор '
                f'({attempt} из {attempts}).')
            shutil.rmtree(BUILD_DIR, ignore_errors=True)
            for stale in (os.path.join(STAGE, 'DeepClean.build'),
                          os.path.join(STAGE, 'DeepClean.onefile-build')):
                shutil.rmtree(stale, ignore_errors=True)
        rc, lines = run(cmd, cwd=STAGE, check=False)
        if rc == 0 and os.path.isfile(exe_check):
            break
        joined = '\n'.join(lines)
        av_kill = (any(m in joined for m in AV_KILL_MARKS)
                   or (rc == 0 and not os.path.isfile(exe_check)))
        if attempt >= attempts or not av_kill:
            # Последняя попытка или обычная (неантивирусная) ошибка — повтор
            # бессмыслен: показываем хвост вывода и честную причину.
            tail = '\n'.join(lines[-12:])
            extra = ''
            if av_kill:
                extra = ('\nАнтивирус съедает свежий exe. Добавьте исключения Defender '
                         'и запустите сборку снова:\n'
                         '  «Безопасность Windows» → «Защита от вирусов и угроз» → '
                         '«Управление настройками» → «Исключения» → «Папка»:\n'
                         f'    {ROOT}\n'
                         '  или PowerShell от имени администратора:\n'
                         f"    Add-MpPreference -ExclusionPath '{ROOT}'")
            die(f'Nuitka не собрал exe (код {rc}): смотрите вывод выше.'
                + (f'\nПоследние строки вывода:\n{tail}' if tail else '') + extra)
        # Сюда попадаем только если exe съеден антивирусом не на последней
        # попытке: чиним щит и пробуем ещё раз.
        say('АНТИВИРУС: свежий exe съеден при линковке (WinError 225) — '
            'переустанавливаю Defender-щит и пробую ещё раз.')
        defender_shield()
    if args.onefile:
        # Чистый каталог продукта: только сам exe (иначе копирование
        # дистрибутива потянуло бы за собой промежуточные папки Nuitka).
        one = os.path.join(BUILD_DIR, 'dist_onefile')
        os.makedirs(one, exist_ok=True)
        exe = os.path.join(BUILD_DIR, 'DeepClean.exe')
        if os.path.isfile(exe):
            shutil.move(exe, os.path.join(one, 'DeepClean.exe'))
        dist_dir = one
        exe = os.path.join(one, 'DeepClean.exe')
    else:
        dist_dir = os.path.join(BUILD_DIR, 'DeepClean.dist')
        exe = os.path.join(dist_dir, 'DeepClean.exe')
    if not os.path.isfile(exe):
        die(f'Nuitka не создал {exe} — смотрите вывод выше.')
    # v3.8.7: favicon.ico больше НЕ копируется в дистрибутив файлом
    # (переносов из исходников в продукте нет): иконка уже вшита в exe
    # ресурсом (--windows-icon-from-ico), а её байты уезжают в дистрибутив
    # ЗАШИФРОВАННЫМИ — внутри контейнера данных (этап 5 ниже).
    say(f'Nuitka: exe готов → {os.path.relpath(exe, ROOT)}.')
    return dist_dir, exe


# ─── ЭТАП 6/7: VMProtect и подпись (опционально) ──────────────────────────

def vmprotect_step(args, dist_dir, exe):
    """Этап 6 (опционально): применить VMProtect к exe.

    Генерирует DeepClean.vmp-проект и вызывает VMProtect_Con; полный
    набор защит (виртуализация, анти-отладка, анти-дамп) включается в GUI
    протектора. Возвращает путь к защищённому exe (или исходному).
    """
    vmp = args.vmp or os.environ.get('VMPCONSOLE') or shutil.which('VMProtect_Con')
    if not vmp:
        say('VMProtect: пропущен (нет --vmp). Базовая защита уже есть: '
            'Cython .pyd + Nuitka C + LTO — Python-код невосстановим.')
        return exe
    if not os.path.isfile(str(vmp)):
        die(f'VMProtect_Con.exe не найден: {vmp}')
    out_exe = os.path.join(dist_dir, 'DeepClean_vmp.exe')
    project = os.path.join(dist_dir, 'DeepClean.vmp')
    with open(project, 'w', encoding='utf-8') as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n<Document>\n'
                 f'  <Input FileName="{os.path.basename(exe)}" />\n'
                 f'  <Output FileName="{os.path.basename(out_exe)}" />\n'
                 '</Document>\n')
    run([str(vmp), project], cwd=dist_dir)
    if os.path.isfile(out_exe):
        say('VMProtect: защищённый exe → DeepClean_vmp.exe.')
        return out_exe
    say('VMProtect: выходной файл не создан (проверьте лицензию); используется обычный exe.')
    return exe


def sign_step(args, exe):
    """Этап 7 (опционально): подписать exe (signtool SHA-256 + timestamp).

    Подпись снижает ложные срабатывания SmartScreen/антивирусов. Возвращает
    True при успехе.
    """
    if not args.sign:
        say('Подпись кода: пропущена (нет --sign <отпечаток>).')
        return False
    st = shutil.which('signtool')
    if not st:
        for base in (r'C:\Program Files (x86)\Windows Kits\10\bin', r'C:\Program Files\Windows Kits\10\bin'):
            if os.path.isdir(base):
                for dirpath, _dirs, files in os.walk(base):
                    if 'signtool.exe' in files:
                        st = os.path.join(dirpath, 'signtool.exe')
                        break
    if not st:
        say('signtool.exe не найден (Windows SDK) — подпись пропущена.')
        return False
    run([st, 'sign', '/fd', 'SHA256', '/td', 'SHA256',
         '/tr', 'http://timestamp.digicert.com', '/sha1', args.sign, exe])
    say('Подпись кода: exe подписан (SHA-256 + таймстамп).')
    return True


# ─── ЭТАП 8: верификация продукта ─────────────────────────────────────────

def sha256_file(path):
    """SHA-256 файла блоками по 1 МБ (потоково, без расхода памяти)."""
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(2 ** 20), b''):
            h.update(chunk)
    return h.hexdigest()


def verify_product(args, dist_dir, final_exe):
    """Этап 8: полная проверка собранного продукта (ошибки = стоп).

    Проверяет: (1) exe существует и не пуст; (2) контейнер данных
    расшифровывается тем же секретом и содержит корректный JSON;
    (3) манифест SHA256SUMS.json покрывает все файлы дистрибутива;
    (4) состав дистрибутива полный (exe + контейнер + манифест);
    (5) при --smoke: `DeepClean.exe --version` завершается кодом 0.
    Возвращает True (иначе die()).
    """
    problems = []
    if not os.path.isfile(final_exe) or os.path.getsize(final_exe) < 500_000:
        problems.append('exe отсутствует или подозрительно мал (<500 KB)')
    # v3.8.14: эффективный секрет — один для контейнера И трейлера манифеста
    # (в памяти): тем же ключом вшита подпись HMAC трейлера в хвосте exe.
    asec = getattr(args, 'payload_secret', '') or ''
    want = asec if (asec and asec != 'random') else _PAYLOAD_SECRET['value']
    payload_file = os.path.join(dist_dir, PAYLOAD_NAME)
    if not os.path.isfile(payload_file):
        problems.append(f'нет контейнера данных {PAYLOAD_NAME}')
    else:
        sys.path.insert(0, ROOT)
        from core import payload as _pl
        # v3.8.4: секрет верификации = секрет, которым контейнер реально
        # зашифрован (prepare_secret/build_payload запомнили его). Раньше при
        # --payload-secret random верификация расшифровывала производным от
        # версии секретом и браковала собственную сборку «целостность
        # контейнера нарушена».
        res = _pl.load_payload(base=dist_dir, secret=want)
        if not res['ok']:
            problems.append(f'контейнер не расшифровывается: {res["error"]}')
        elif not isinstance(res['data'], dict) or res['data'].get('version') != VERSION:
            problems.append('контейнер расшифрован, но версия в нём не совпадает')
        else:
            say(f'Верификация: контейнер OK (v{res["data"].get("version")}, '
                f'{res["data"].get("files")} файлов в манифесте).')
    # v3.8.14: МАНИФЕСТ В ПАМЯТИ — подписанный трейлер внутри exe:
    # подпись HMAC, хэши всех файлов и «чистое» тело exe сверяются
    # многопоточно; дисковый SHA256SUMS.json — только проекция.
    sys.path.insert(0, ROOT)
    from core import manifest_memory as _mm
    _tres = _mm.read_embedded(final_exe, secret=want)
    if not _tres['present']:
        problems.append('в exe нет трейлера манифеста в памяти')
    elif not _tres['ok']:
        problems.append(f'трейлер манифеста: {_tres["error"]}')
    else:
        _tchk, _tprob = _mm.verify_dist(final_exe, secret=want)
        if _tprob:
            problems.append('манифест в памяти: ' + '; '.join(_tprob[:3]))
        else:
            say(f'Верификация: манифест в памяти — подпись и {_tchk} файлов '
                f'в порядке (трейлер в exe, диск — проекция).')
    manifest_path = os.path.join(dist_dir, 'SHA256SUMS.json')
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, encoding='utf-8') as fh:
                manifest = json.load(fh)
            on_disk = set()
            for dirpath, _dirs, files in os.walk(dist_dir):
                for fn in files:
                    on_disk.add(os.path.relpath(os.path.join(dirpath, fn), dist_dir).replace(os.sep, '/'))
            no_hash = on_disk - set(manifest) - {'SHA256SUMS.json', 'README_PROTECTED.txt'}
            if no_hash:
                problems.append(f'файлы без хэша в манифесте: {sorted(no_hash)[:5]}')
            # v3.8.8 («проверка сум улучшить»): сверяется ВЕСЬ манифест
            # (до 2000 файлов), а не первые 200 — подмена любого файла
            # продукта ловится верификацией.
            for rel, want in list(manifest.items())[:2000]:
                full = os.path.join(dist_dir, *rel.split('/'))
                if os.path.isfile(full) and sha256_file(full) != want:
                    problems.append(f'хэш не сходится: {rel}')
                    break
            # v3.8.8 ДИСТ-АУДИТ: в продукте нет читаемого кода (.py/.pyc/
            # __pycache__), .pyd допустимы только в осознанной схеме
            # --with-cython; python3xx.dll — рантайм CPython, не наш код.
            code_leak = [rel for rel in sorted(on_disk)
                         if rel.endswith(('.py', '.pyc', '.pyo'))
                         or rel.endswith('__pycache__')]
            # v3.8.8-r2: .pyd разделяются на НАШИ (есть двойник .py в
            # исходниках проекта — читаемая копия нашего кода) и РАНТАЙМ
            # (_asyncio/_bz2/_ctypes/_decimal/_cffi_backend…pyd — расширения
            # CPython/зависимостей, которые Nuitka обязан положить рядом с
            # exe): рантайм-.pyd — НЕ наш код и НЕ брак (раньше аудит
            # браковал собственную сборку на ровном месте).
            pyd_all = [rel for rel in sorted(on_disk) if rel.endswith('.pyd')]
            pyd_leak = [rel for rel in pyd_all
                        if os.path.isfile(os.path.join(ROOT, *rel[:-4].split('/')) + '.py')]
            pyd_rt = [rel for rel in pyd_all if rel not in set(pyd_leak)]
            if code_leak:
                problems.append(f'в дистрибутиве читаемый код: {code_leak[:5]}')
            if pyd_rt:
                say(f'Дист-аудит: {", ".join(pyd_rt[:5])}'
                    + ('…' if len(pyd_rt) > 5 else '')
                    + ' — рантайм-расширения CPython/зависимостей (НЕ наш код: '
                      'весь код проекта — машинный код внутри DeepClean.exe).')
            if pyd_leak:
                if getattr(args, 'with_cython', False):
                    say(f'Дист-аудит: ПРЕДУПРЕЖДЕНИЕ — {len(pyd_leak)} .pyd в продукте '
                        '(--with-cython): файлы читаемы и легко извлекаются; '
                        'надёжнее сборка по умолчанию (весь код в exe).')
                else:
                    problems.append(f'в дистрибутиве .pyd без --with-cython: {pyd_leak[:5]}')
            py_dlls = sorted(rel for rel in on_disk
                             if os.path.basename(rel).lower().startswith('python')
                             and rel.lower().endswith('.dll'))
            if py_dlls:
                say(f'Дист-аудит: {", ".join(py_dlls)} — рантайм CPython (НЕ наш код: '
                    'весь код проекта — машинный код внутри DeepClean.exe).')
            if _HWBIND_STATE.get('mode') == 'adaptive':
                say('Дист-аудит: hwbind АДАПТИВНЫЙ — первый настоящий запуск '
                    'закрепит exe за машиной клиента (firstrun) или томом '
                    'флешки (--install-usb); --smoke привязку не сжигает '
                    '(диагностический прогон).')
            elif _HWBIND_STATE['bound']:
                say('Дист-аудит: hwbind активен — на чужой машине/носителе exe откажет '
                    '(код 87); на машине сборки это подтверждает --smoke.')
        except Exception as e:
            problems.append(f'манифест не читается: {e}')
    if problems:
        for p in problems:
            say('ПРОБЛЕМА: ' + p)
        die('верификация продукта НЕ пройдена — сборка бракована')
    say('Верификация: exe, контейнер данных и манифест в порядке.')
    if getattr(args, 'smoke', False) and os.path.isfile(final_exe):
        rc, _lines = run([final_exe, '--version'], cwd=dist_dir, check=False)
        if rc != 0:
            die(f'smoke-тест: DeepClean.exe --version вернул код {rc}')
        say('Smoke-тест: DeepClean.exe --version — код 0, продукт запускается.')
        # v3.8.15: доктор — защита продукта (трейлер манифеста, дисковая
        # проекция, привязка, копии) проверяется ПРИ СБОРКЕ: класс отказов
        # «манифест в памяти отсутствует» ловится до выдачи продукта.
        rc2, _lines2 = run([final_exe, '--doctor'], cwd=dist_dir, check=False)
        if rc2 != 0:
            die(f'smoke-тест: DeepClean.exe --doctor вернул код {rc2} — '
                'защита продукта не в порядке, сборка бракована.')
        say('Smoke-тест: DeepClean.exe --doctor — защита продукта в порядке '
            '(трейлер манифеста, проекция, привязка, копии).')
    return True


# ─── ЭТАП 9: финализация и упаковка ───────────────────────────────────────

def human(n):
    """Человекочитаемый размер (B/KB/MB/GB) для итогового отчёта."""
    for u in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or u == 'GB':
            return f'{n:.1f} {u}'
        n /= 1024.0


def finalize(dist_dir, final_exe, args=None):
    """Этап 9: манифест SHA-256 и ZIP-пакет готового продукта.

    v3.8.7 («внедрение полностью, ничего из оригинала»): README_PROTECTED.txt
    больше НЕ пишется открытым файлом — его текст зашифрован в контейнер на
    этапе 5; favicon.ico тоже не переносится в дистрибутив (ресурс exe +
    байты в контейнере). Состав пакета: DeepClean.exe (+ зависимости
    Nuitka), deepclean_data.dat (все данные продукта — зашифрованы) и
    манифест самопроверки SHA256SUMS.json (его читает exe через
    --verify-integrity). Возвращает путь к zip.

    v3.8.14: ПЕРЕД манифестом/ZIP в хвост exe вшивается ПОДПИСАННЫЙ
    трейлер манифеста в памяти (core/manifest_memory.py): HMAC-SHA256
    от секрета контейнера; хэши ВСЕХ файлов дистрибутива + хэш «чистого»
    тела exe (без трейлера/привязки). Повторная финализация идемпотентна:
    старый трейлер вырезается. Onefile-сборки не трогаем (у Nuitka
    onefile свой формат хвоста); продукт знает об этом через константу
    MANIFEST_MEMORY_OFF в стайдинге (inject_manifest_guard). Блоб
    привязки firstrun в собранном на этой машине exe быть не должно;
    если вдруг есть — трейлер не вшивается (привязку ломать нельзя).
    """
    out_dir = os.path.join(DIST, 'DeepClean')
    if os.path.abspath(out_dir) != os.path.abspath(dist_dir):
        if os.path.exists(out_dir):
            shutil.rmtree(out_dir)
        os.makedirs(DIST, exist_ok=True)
        shutil.copytree(dist_dir, out_dir)
    # v3.8.8-r2: ключ exe в манифесте — его путь ВНУТРИ дистрибутива
    # (relpath от dist_dir), а не путь до исходного exe сборщика.
    exe_key = os.path.relpath(final_exe, dist_dir).replace(os.sep, '/')
    if exe_key not in _dist_files_rel(out_dir):
        exe_key = os.path.basename(final_exe)
    out_exe = os.path.join(out_dir, *exe_key.split('/'))
    onefile = bool(args is not None and getattr(args, 'onefile', False))
    if onefile:
        say('Манифест в памяти: onefile-сборка — трейлер не вшивается '
            '(свой формат хвоста Nuitka; проверка отключается константой).')
    else:
        _embed_manifest_trailer(out_dir, out_exe, exe_key)
    manifest = {}
    for dirpath, _dirs, files in os.walk(out_dir):
        for fn in sorted(files):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, out_dir).replace(os.sep, '/')
            if rel == 'SHA256SUMS.json':
                continue
            manifest[rel] = sha256_file(full)
    with open(os.path.join(out_dir, 'SHA256SUMS.json'), 'w', encoding='utf-8') as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=1, sort_keys=True)
    zip_path = shutil.make_archive(os.path.join(DIST, f'DeepClean_{VERSION}_protected'), 'zip',
                                   root_dir=DIST, base_dir='DeepClean')
    say(f'Финал: {len(manifest) + 1} файлов · манифест SHA256SUMS.json (дисковая '
        f'проекция манифеста в памяти) · пакет '
        f'{os.path.relpath(zip_path, ROOT)} ({human(os.path.getsize(zip_path))}).')
    say(f'Главный exe: {exe_key} · SHA-256 {manifest.get(exe_key, "?")[:16]}…')
    say('Внедрение: README и иконка зашифрованы В КОНТЕЙНЕРЕ данных; открытых '
        'файлов данных и переносов из исходников в дистрибутиве нет.')
    return zip_path


def _dist_files_rel(out_dir):
    """Множество относительных путей файлов в каталоге (для поиска exe)."""
    out = set()
    for dirpath, _dirs, names in os.walk(out_dir):
        for fn in names:
            out.add(os.path.relpath(os.path.join(dirpath, fn), out_dir).replace(os.sep, '/'))
    return out


def _embed_manifest_trailer(out_dir, out_exe, exe_key):
    """Вшить подписанный трейлер манифеста в хвост exe (идемпотентно).

    Возвращает True при успехе (отсутствие трейлера при особых случаях —
    False, сборка продолжается: продукт честно сообщит при верификации).
    """
    sys.path.insert(0, ROOT)
    from core import firstrun as _fr
    from core import manifest_memory as _mm
    from core import payload as _pl
    if not os.path.isfile(out_exe):
        say('ПРЕДУПРЕЖДЕНИЕ: манифест в памяти — exe не найден в финале.')
        return False
    if _fr.read_binding(out_exe):
        say('ПРЕДУПРЕЖДЕНИЕ: в exe уже есть блоб привязки — трейлер не '
            'вшивается (привязку нельзя ломать).')
        return False
    eff = _PAYLOAD_SECRET['value'] or _pl.effective_secret('')
    files = {}
    for rel in sorted(_dist_files_rel(out_dir)):
        if rel in ('SHA256SUMS.json', exe_key):
            continue
        full = os.path.join(out_dir, *rel.split('/'))
        d = sha256_file(full)
        if d:
            files[rel] = d
    with open(out_exe, 'rb') as fh:
        raw = fh.read()
    base = _mm.base_bytes(raw)  # без старого трейлера и блоба (идемпотентно)
    base_sha = hashlib.sha256(base).hexdigest()
    trailer = _mm.build_trailer(files, eff, VERSION, exe_base_sha256=base_sha,
                                build_id=base_sha[:16])
    tmp = out_exe + '.dcnew'
    with open(tmp, 'wb') as fh:
        fh.write(base + trailer)
    os.replace(tmp, out_exe)
    say(f'Манифест в памяти: трейлер вшит в exe и подписан (HMAC-SHA256, '
        f'{len(files)} файлов + «чистое» тело exe) — дисковый '
        f'SHA256SUMS.json теперь только проекция.')
    return True


# ─── ЭТАП 5c: привязка дерева сборки к машине (v3.8.14) ───────────────────

BUILD_BIND_FILE = 'build_machine.key'
BUILD_BIND_ITERS = 120_000


def _build_bind_path(path=None):
    """Путь файла привязки дерева сборки (в корне проекта)."""
    return path or os.path.join(ROOT, BUILD_BIND_FILE)


def _build_bind_token(fp, salt):
    """HMAC-жетон привязки: HMAC-SHA256(PBKDF2(отпечаток, соль), домен).

    Жетон невозможно подделать без отпечатка машины, которой дерево
    закреплено: копирование файла на другую машину жетон не подтверждает.
    """
    key = hashlib.pbkdf2_hmac('sha256', str(fp).encode('utf-8'), bytes(salt),
                              BUILD_BIND_ITERS, dklen=32)
    return hmac.new(key, b'DeepClean/build-bind/v1', hashlib.sha256).hexdigest()


def _current_fingerprint(fingerprint_fn=None):
    """Отпечаток ТЕКУЩЕЙ машины (hwbind); недоступен — '' (не Windows)."""
    if fingerprint_fn is not None:
        try:
            return str(fingerprint_fn())
        except Exception:
            return ''
    try:
        sys.path.insert(0, ROOT)
        from core import hwbind
        return hwbind.fingerprint_id()
    except Exception:
        return ''


def build_machine_guard(args=None, fingerprint_fn=None, path=None):
    """Привязка дерева сборки к машине (v3.8.14, по умолчанию ВКЛ).

    Первый запуск BUILD.py на машине закрепляет за ней ПРАВО собирать
    этот проект: пишется локальный build_machine.key (отпечаток hwbind +
    соль + HMAC-жетон; в манифест исходников и дистрибутив не входит —
    core/integrity.py пропускает имя). Перенос дерева на другую машину —
    честный отказ до явного --rebind-build; --no-build-bind отключает.
    Это защита от копирования проекта, а не от злоумышленника с правами
    на файлы (удаление ключа даёт новую привязку — об этом честно
    сказано в шапке). Возвращает True, если сборка разрешена.
    """
    if args is not None and getattr(args, 'no_build_bind', False):
        say('Привязка дерева сборки: отключена (--no-build-bind).')
        return True
    fp = _current_fingerprint(fingerprint_fn)
    if not fp:
        say('Привязка дерева сборки: отпечаток машины недоступен — '
            'пропущена (не мешает сборке).')
        return True
    key_path = _build_bind_path(path)
    rebind = args is not None and getattr(args, 'rebind_build', False)
    if rebind:
        if os.path.isfile(key_path):
            try:
                os.remove(key_path)
            except OSError as e:
                say(f'ПРИВЯЗКА: удалить старую не удалось ({e}).')
    if not os.path.isfile(key_path):
        salt = os.urandom(16)
        data = {'v': 1, 'fp': fp, 'salt': salt.hex(),
                'token': _build_bind_token(fp, salt),
                'ts': int(time.time())}
        try:
            with open(key_path, 'w', encoding='utf-8', newline='') as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=True)
        except OSError as e:
            say(f'Привязка дерева сборки: записать не удалось ({e}) — '
                'продолжаю без привязки.')
            return True
        say('Привязка дерева сборки: дерево закреплено за ЭТОЙ машиной '
            '(локальный build_machine.key; перенос дерева — честный отказ, '
            '--rebind-build — закрепить заново).')
        return True
    try:
        with open(key_path, encoding='utf-8') as fh:
            data = json.load(fh)
        ok = (isinstance(data, dict) and str(data.get('fp', '')) == fp
              and str(data.get('token', '')) == _build_bind_token(
                  str(data.get('fp', '')),
                  bytes.fromhex(str(data.get('salt', '')))))
    except (OSError, ValueError, TypeError):
        ok = False
    if not ok:
        say('ПРИВЯЗКА ДЕРЕВА СБОРКИ: этот проект закреплён за другой машиной '
            '(build_machine.key).')
        say('Сборка на этой машине запрещена: перенесите проект обратно или '
            'закрепите заново: python BUILD.py --rebind-build.')
        die('сборка на этой машине не разрешена (привязка дерева)', code=2)
    say('Привязка дерева сборки: эта машина подтверждена (build_machine.key).')
    return True


# ─── ЭТАП 5d: константа отключения манифеста в памяти (onefile) ────────────

MM_GUARD_MARK = '# --- BUILD.py: onefile — манифест в памяти отключён (v3.8.14) ---'


def inject_manifest_guard(args):
    """Onefile-сборка: отключить проверку манифеста в памяти в стайдинге.

    Трейлер в хвост onefile-exe не вшивается (у Nuitka onefile свой формат
    хвоста) — строгий guard без трейлера браковал бы продукт: в staged
    core/consts.py пишется MANIFEST_MEMORY_OFF = True; обычные сборки не
    трогаются (guard строгий). Возвращает True, если константа на месте.
    """
    if not (args is not None and getattr(args, 'onefile', False)):
        return True
    cpath = os.path.join(STAGE, 'core', 'consts.py')
    try:
        with open(cpath, encoding='utf-8') as fh:
            src = fh.read()
        if MM_GUARD_MARK in src:
            return True
        src += ('\n\n' + MM_GUARD_MARK + '\n'
                '# Onefile-сборка: трейлер манифеста в памяти не вшивается\n'
                '# (формат хвоста Nuitka onefile) — guard отключён.\n'
                'MANIFEST_MEMORY_OFF = True\n')
        with open(cpath, 'w', encoding='utf-8', newline='') as fh:
            fh.write(src)
        return True
    except OSError as e:
        say(f'ПРЕДУПРЕЖДЕНИЕ: onefile-константа не записана ({e}).')
        return False


# ─── Режим --plan: проверка проекта без сборки (кроссплатформенно) ────────

def plan_check(args):
    """Режим --plan: проверить проект целиком, ничего не собирая.

    Работает на любой ОС: структура файлов, реестр 88 модулей, импорты
    всех модулей, round-trip шифрования и загрузки контейнера, логические
    тесты. Это «проверь сборку на ошибки» до фактической компиляции.
    Возвращает 0 при успехе.
    """
    heal_sources()
    heal_new_files()      # v3.8.8: новые модули (hwbind/antitamper/M93/M94)
    heal_tests_388()       # v3.8.8: блок тестов новинок
    heal_tests_388_r2()    # v3.8.8-r2: тест dist-аудита рантайм-.pyd
    heal_new_files_389()   # v3.8.9: antitamper-2/hwbind-2/firstrun/selfdeploy
    heal_tests_389()       # v3.8.9: блок тестов первого запуска
    heal_new_files_3810()  # v3.8.10: анти-тампер-3 + M95 сверка всего диска
    heal_tests_3810()      # v3.8.10: блок тестов сверки диска и снимка данных
    heal_registry_tail_3810()  # v3.8.10: хвост реестра M93/M94/M95 (после блобов)
    heal_new_files_3811()  # v3.8.11: полная проверка + уровни L1/L2/L3
    heal_tests_3811()      # v3.8.11: блок тестов полной проверки и уровней
    heal_new_files_3812()  # v3.8.12: герметичный детектор ВМ (selfguard)
    heal_vm_test_3812()     # v3.8.12: герметичный тест t_selfguard_vm_extended
    heal_new_files_3813()  # v3.8.13: selflog + pathindex (тихий запуск)
    heal_3813_patches()    # v3.8.13: тихий запуск + умные дубликаты + меню
    heal_tests_3813()      # v3.8.13: блок из 19 тестов (без лишних файлов)
    heal_new_files_3814()  # v3.8.14: gui + manifest_memory + selfheal + parallel
    heal_3814_patches()    # v3.8.14: флаги GUI/крюки манифеста в памяти/самовосстановление
    heal_tests_3814()      # v3.8.14: блок тестов GUI/манифеста/контейнера/копий
    heal_new_files_3815()  # v3.8.15: всеохватный контур + устойчивость манифеста
    heal_tests_3815()      # v3.8.15: блок тестов всеохватного контура + пины
    heal_new_files_3816()  # v3.8.16: умный выбор — мультивыбор/приближённый ввод
    heal_tests_3816()      # v3.8.16: блок тестов умного выбора + пины
    refresh_version()     # v3.8.8-r2: VERSION после самолечения
    say(f'── Проверка проекта DeepClean {VERSION} (без сборки) ──')
    syntax_gate()
    problems = []
    must = ['DeepClean.py', 'requirements.txt', 'BUILD.py'] \
        + [os.path.join('core', f) for f in ('consts.py', 'app.py', 'actions.py', 'scanner.py',
                                             'selfguard.py', 'zerotrace.py', 'crypter.py',
                                             'payload.py', 'threatdb.py',
                                             'hwbind.py', 'antitamper.py',
                                             'firstrun.py', 'selfdeploy.py',
                                             'fullcheck.py', 'selflog.py',
                                             'pathindex.py', 'manifest_memory.py',
                                             'selfheal.py', 'parallel.py', 'gui.py',
                                             'smartinput.py', 'smartbrowser.py',
                                             'fastwalk.py', 'doctor.py')] \
        + [os.path.join('modules', f) for f in ('__init__.py', 'hibernate.py', 'onlinethreat.py',
                                                'vmhosts.py', 'orphans.py', 'adsscan.py',
                                                'threatsig.py', 'evasion.py', 'bootshield.py',
                                                'crossos.py', 'asyncprobe.py',
                                                'diskverify.py', 'omniscan.py',
                                                'univsearch.py', 'threatscope.py',
                                                'bigfolders.py', 'appunload.py')] \
        + [os.path.join('tests', 'run_tests.py'), os.path.join('tools', 'build_protected.py')]
    for rel in must:
        if not os.path.isfile(os.path.join(ROOT, rel)):
            problems.append(f'нет файла: {rel}')
    if os.path.isfile(os.path.join(ROOT, 'BUILD.py')):
        say('Структура: ключевые файлы проекта на месте.')
    # Реестр модулей
    try:
        sys.path.insert(0, ROOT)
        from modules import MODULES
        ids = [m['id'] for m in MODULES]
        if len(MODULES) != 100 or len(set(ids)) != 100:
            problems.append(f'реестр модулей: {len(MODULES)} вместо 100')
        if ids != ['M%02d' % i for i in range(1, 101)]:
            problems.append('нумерация модулей непрерывной не является')
        for m in MODULES:
            if not callable(m['scan']) or (m['clean'] is not None and not callable(m['clean'])):
                problems.append(f'модуль {m["id"]}: scan/clean не callable')
        say(f'Реестр: {len(MODULES)} модулей M01-M{ids[-1][1:]}, все scan/callable.')
    except Exception as e:
        problems.append(f'импорт реестра модулей: {e}')
    # v3.8.8: защита сборки и новинки M93/M94 — на месте и импортируются
    # v3.8.9: + firstrun (первый запуск) и selfdeploy (само-установщик)
    try:
        from core import hwbind, antitamper, firstrun, selfdeploy, fullcheck
        from core import selflog, pathindex
        from core import manifest_memory, parallel, selfheal, gui
        from modules import asyncprobe, crossos, diskverify
        from core import fastwalk, doctor
        from modules import omniscan, univsearch, threatscope, bigfolders, appunload
        from core import smartinput, smartbrowser
        assert callable(hwbind.fingerprint) and callable(hwbind.guard)
        assert callable(antitamper.guard) and callable(antitamper.suspect_modules)
        assert callable(firstrun.ensure_first_run) and callable(firstrun.write_binding)
        assert callable(selfdeploy.cli) and callable(selfdeploy.install)
        assert callable(fullcheck.full_check)
        assert callable(fullcheck.on_elevation_refused)
        assert callable(selflog.startup_log) and callable(selflog.note)
        assert callable(pathindex.path_class) and callable(pathindex.PathIndex)
        assert callable(crossos.scan_cross_os) and callable(asyncprobe.scan_async_probe)
        assert callable(diskverify.scan_disk_verify) and callable(diskverify.manifest_diff)
        assert callable(manifest_memory.build_trailer) and callable(manifest_memory.guard)
        assert callable(manifest_memory.verify_dist) and callable(manifest_memory.restore_disk_manifest)
        assert callable(selfheal.create_backups) and callable(selfheal.attempt_restore)
        assert callable(selfheal.remove_all) and callable(selfheal.cli_remove)
        assert callable(parallel.map_workers) and callable(parallel.hash_files)
        assert callable(parallel.run_in_thread) and callable(parallel.default_workers)
        assert callable(gui.launch) and callable(gui.module_rows)
        assert callable(smartinput.parse_nums) and callable(smartinput.fuzzy_in)
        assert callable(smartinput.split_cmd) and callable(smartinput.menu_choice)
        assert callable(smartbrowser.collect) and callable(smartbrowser.render)
        assert callable(smartbrowser.autopilot_pick) and callable(smartbrowser.classify)
        assert callable(fastwalk.fast_walk) and callable(doctor.product_state)
        assert callable(doctor.report) and callable(doctor.cli)
        assert callable(omniscan.scan_omni) and callable(omniscan.sniff)
        assert callable(univsearch.search_all) and callable(univsearch.archive_members)
        assert callable(threatscope.scan_threatscope) and callable(threatscope.parse_service_path)
        assert callable(bigfolders.scan_project) and callable(bigfolders.find_projects)
        assert callable(appunload.build_unload_plan) and callable(appunload.scan_appunload)
        assert callable(gui.level_counts) and callable(gui.selected_keys)
        say('Защита сборки: hwbind (привязка) + antitamper (инъекции/отладка) + '
            'firstrun (первый запуск) + selfdeploy (само-установщик) + '
            'fullcheck (полная проверка всего) + selflog (скрытый '
            'лог самосборки) + pathindex (умные адреса) + manifest_memory '
            '(манифест в памяти) + selfheal (самовосстановление) + '
            'parallel (многопоточность) + gui (графический интерфейс); '
            'M93 (кросс-ОС остатки) + M94 (асинхронный пробив) + '
            'M95 (сверка всего диска, уровень 1) — в реестре; v3.8.15: '
            'fastwalk (ускоренный обход) + doctor (доктор продукта) + '
            'M96-M100 (всеохватный сканер, универсальный поиск, скрытые '
            'угрозы, крупные папки проектов, выгрузка ПО); v3.8.16: '
            'smartinput (мультивыбор, приближённый ввод) + smartbrowser '
            '(умный браузер вместо dir: категории, подсветка, '
            'автопилот-решение) + полный GUI (пять вкладок).')
    except Exception as e:
        problems.append(f'hwbind/antitamper/firstrun/selfdeploy/fullcheck/selflog/pathindex/'
                        f'manifest_memory/selfheal/parallel/gui/M93-M95: {e}')
    # Шифрование: round-trip в обеих схемах + tamper-детект
    try:
        from core import crypter, payload
        blob = crypter.encrypt('secret-теста', b'payload-test-data')
        if crypter.decrypt('secret-теста', blob) != b'payload-test-data':
            problems.append('crypter: round-trip не сходится')
        bad = blob[:-1] + bytes([blob[-1] ^ 0xFF])
        try:
            crypter.decrypt('secret-теста', bad)
            problems.append('crypter: подмена контейнера НЕ обнаружена')
        except ValueError:
            pass
        data = json.loads(payload.build_payload_blob('тест', {'a': 'x'}).decode('utf-8'))
        if data.get('version') != 'тест':
            problems.append('payload: блоб собирается неверно')
        say(f'Шифрование: round-trip OK ({crypter.algorithm_name()}), подмена ловится.')
    except Exception as e:
        problems.append(f'crypter/payload: {e}')
    # Самозащита: щит движка
    try:
        from core import selfguard
        assert callable(selfguard.detect_vm) and callable(selfguard.analyze_environment)
        if not selfguard.is_self_path(os.path.abspath(__file__)):
            problems.append('selfguard: собственный путь не распознаётся')
        if selfguard.is_self_path('относительное-имя'):
            problems.append('selfguard: относительное имя ложно признаётся своим')
        say(f'Самозащита: щит активен ({selfguard.describe()[:60]}…).')
    except Exception as e:
        problems.append(f'selfguard: {e}')
    # Логические тесты
    if not args.skip_tests:
        rc, _lines = run([child_python(), os.path.join('tests', 'run_tests.py')], cwd=ROOT, check=False)
        if rc != 0:
            problems.append('логические тесты провалены (см. вывод выше)')
    # v3.8.8: самолечение правит исходники — манифест исходников ОБЯЗАН
    # обновиться и в --plan, иначе следующий запуск DeepClean.py ложно (а с
    # v3.8.8 уже строго — return 3) откажет из-за «нарушенной целостности».
    try:
        sys.path.insert(0, ROOT)
        from core.integrity import build_manifest as _bm
        _n_src = _bm(ROOT)
        say(f'Манифест исходников: SHA256SUMS.json перегенерирован ({_n_src} файлов).')
    except Exception as e:
        say(f'ПРЕДУПРЕЖДЕНИЕ: не удалось обновить манифест исходников ({e}).')
    if problems:
        for p in problems:
            say('ПРОБЛЕМА: ' + p)
        die('проверка проекта НЕ пройдена')
    say('── Проверка проекта пройдена: ошибок нет ──')
    return 0


# ─── CLI и главный поток конвейера ────────────────────────────────────────

def build_parser():
    """Собрать CLI-парсер конвейера сборки.

    Флаги покрывают все варианты: полный прогон, план-проверку, onefile,
    обход Cython/MSVC, секрет контейнера, VMProtect, подпись, smoke-тест,
    очистку и пропуск тестов.
    """
    p = argparse.ArgumentParser(prog='BUILD',
                                 description='DeepClean: единый конвейер защищённой сборки '
                                             '(главная папка проекта)')
    p.add_argument('--plan', action='store_true',
                   help='проверить проект без сборки (структура/реестр/шифрование/тесты)')
    p.add_argument('--onefile', action='store_true',
                   help='один exe-файл (ВНИМАНИЕ: распаковывается в %%TEMP%% при запуске)')
    p.add_argument('--no-cython', action='store_true',
                   help='(совместимость) без Cython — с v3.8.8 это поведение по умолчанию')
    p.add_argument('--with-cython', action='store_true',
                   help='СТАРАЯ схема .pyd (opt-in): по умолчанию весь код компилируется '
                        'Nuitka внутрь exe — читаемых .pyd в дистрибутиве нет')
    p.add_argument('--no-stealth', action='store_true',
                   help='полные метаданные exe (компания/продукт) — по умолчанию скрытные')
    p.add_argument('--no-hwbind', action='store_true',
                   help='собрать БЕЗ аппаратной привязки')
    p.add_argument('--hwbind-build', action='store_true',
                   help='привязать exe к МАШИНЕ СБОРКИ (как в 3.8.8); по умолчанию '
                        'adaptive — первый запуск закрепляет машину клиента')
    p.add_argument('--allow-32bit', action='store_true',
                   help='разрешить 32-битный exe (по умолчанию продукт только 64-бит)')
    p.add_argument('--mingw', action='store_true',
                   help='MinGW вместо MSVC (слабее защита, если нет VS Build Tools)')
    p.add_argument('--payload-secret', metavar='VALUE|random', default='',
                   help='секрет контейнера deepclean_data.dat (по умолчанию — random: '
                        'уникальный для сборки, вшит только зашифрованной обёрткой)')
    p.add_argument('--flat-container', action='store_true',
                   help='прежний ОДНОслойный контейнер данных (по умолчанию с v3.8.14 — '
                        'контейнер в контейнере: два независимых слоя AES-256-GCM)')
    p.add_argument('--no-build-bind', action='store_true',
                   help='без привязки дерева сборки к машине (build_machine.key)')
    p.add_argument('--rebind-build', action='store_true',
                   help='закрепить ЭТУ машину за деревом сборки заново (после переноса '
                        'проекта/замены железа)')
    p.add_argument('--vmp', metavar='VMProtect_Con.exe', help='применить VMProtect')
    p.add_argument('--sign', metavar='THUMBPRINT', help='подписать exe (SHA1-отпечаток)')
    p.add_argument('--smoke', action='store_true',
                   help='верификация + запуск DeepClean.exe --version (код должен быть 0)')
    p.add_argument('--skip-tests', action='store_true', help='не гонять логические тесты')
    p.add_argument('--clean-only', action='store_true', help='только убрать артефакты сборки')
    p.add_argument('--keep-stage', action='store_true', help='не удалять build_stage после сборки')
    return p


def main(argv=None):
    """Запустить конвейер: от предпроверки до ZIP-пакета и уборки.

    Порядок: парсер → перезапуск с консолью (pythonw) → журнал →
    --plan/--clean-only (ранние выходы) → предпроверка → тесты → очистка →
    стайдинг → Cython → Defender-щит → Nuitka (с повтором при съеденном
    антивирусом exe) → контейнер данных → VMProtect → подпись →
    манифест/верификация → ZIP → уборка следов → пауза перед закрытием.
    Журнал пишется в build_log.txt при любом исходе; в finally окно не
    закрывается молча (Enter в интерактивных запусках).
    """
    args = build_parser().parse_args(argv)
    utf8_stdio()
    relaunch_with_console()
    open_log()
    try:
        if args.plan:
            return plan_check(args)
        if args.clean_only:
            clean_artifacts()
            say('Готово (только очистка).')
            return 0
        heal_sources()
        heal_new_files()      # v3.8.8: новые модули (hwbind/antitamper/M93/M94)
        heal_tests_388()       # v3.8.8: блок тестов новинок
        heal_tests_388_r2()    # v3.8.8-r2: тест dist-аудита рантайм-.pyd
        heal_new_files_389()   # v3.8.9: antitamper-2/hwbind-2/firstrun/selfdeploy
        heal_tests_389()       # v3.8.9: блок тестов первого запуска
        heal_new_files_3810()  # v3.8.10: анти-тампер-3 + M95 сверка всего диска
        heal_tests_3810()      # v3.8.10: блок тестов сверки диска и снимка данных
        heal_registry_tail_3810()  # v3.8.10: хвост реестра M93/M94/M95 (после блобов)
        heal_new_files_3811()  # v3.8.11: полная проверка + уровни L1/L2/L3
        heal_tests_3811()      # v3.8.11: блок тестов полной проверки и уровней
        heal_new_files_3812()  # v3.8.12: герметичный детектор ВМ (selfguard)
        heal_vm_test_3812()     # v3.8.12: герметичный тест t_selfguard_vm_extended
        heal_new_files_3813()  # v3.8.13: selflog + pathindex (тихий запуск)
        heal_3813_patches()    # v3.8.13: тихий запуск + умные дубликаты + меню
        heal_tests_3813()      # v3.8.13: блок из 19 тестов (без лишних файлов)
        heal_new_files_3814()  # v3.8.14: gui + manifest_memory + selfheal + parallel
        heal_3814_patches()    # v3.8.14: флаги GUI/крюки манифеста в памяти/самовосстановление
        heal_tests_3814()      # v3.8.14: блок тестов GUI/манифеста/контейнера/копий
        heal_new_files_3815()  # v3.8.15: всеохватный контур + устойчивость манифеста
        heal_tests_3815()      # v3.8.15: блок тестов всеохватного контура + пины
        heal_new_files_3816()  # v3.8.16: умный выбор — мультивыбор/приближённый ввод
        heal_tests_3816()      # v3.8.16: блок тестов умного выбора + пины
        # v3.8.8-r2: баннер печатается ПОСЛЕ самолечения, а VERSION
        # перечитывается из core/consts.py: раньше при первом запуске с
        # новым BUILD.py конвейер жил со старой версией (баннер, флаги
        # Nuitka, ZIP и контейнер собирались как 3.8.7 при consts 3.8.8).
        refresh_version()
        build_machine_guard(args)  # v3.8.14: дерево закреплено за машиной сборки
        say(f'═══ DeepClean {VERSION}: единый конвейер сборки (главная папка) ═══')
        syntax_gate()
        preflight(args)
        stage_tests(args)
        clean_artifacts()
        make_stage()
        prepare_secret(args)          # вшить секрет контейнера ДО компиляции
        inject_hwbind(args)           # ЭТАП 5b: привязка к машине сборки (v3.8.8)
        inject_manifest_guard(args)   # ЭТАП 5d: onefile — манифест в памяти off
        pyd = cythonize_stage(args)
        defender_shield()          # ЭТАП 3a: анти-AV щит ДО Nuitka (WinError 225)
        dist_dir, exe = nuitka_build(args)
        build_payload(args, dist_dir)
        final_exe = vmprotect_step(args, dist_dir, exe)
        sign_step(args, final_exe)
        finalize(dist_dir, final_exe, args)
        # Верификация — по итоговому дистрибутиву dist_protected/DeepClean
        # (там лежат манифест и README, созданные финализацией).
        out_dir = os.path.join(DIST, 'DeepClean')
        verify_product(args, out_dir, os.path.join(out_dir, os.path.basename(final_exe)))
        # ЭТАП 10: zero-trace сборки — убрать всё временное
        if not args.keep_stage:
            shutil.rmtree(STAGE, ignore_errors=True)
            shutil.rmtree(BUILD_DIR, ignore_errors=True)
            tmp_removed = clean_temp_traces()
            say('Уборка: build_stage/ и build_nuitka/ удалены'
                + (f', следов в %TEMP% вычищено: {tmp_removed}' if tmp_removed else '')
                + ' (остался только dist_protected/).')
        say('═══ СБОРКА ЗАВЕРШЕНА ═══')
        say(f'Продукт: dist_protected/DeepClean_{VERSION}_protected.zip '
            f'(exe с вшитой иконкой + шифрованный контейнер данных — README, иконка '
            'и все подписи манифеста внутри, зашифрованы + манифест самопроверки).')
        if _HWBIND_STATE.get('mode') == 'adaptive':
            say('Защита продукта: hwbind АДАПТИВНЫЙ — первый запуск закрепит '
                'машину клиента ВНУТРИ самого exe (firstrun; после этого '
                'копия/перенос исключены — код 87); флешку разворачивает '
                '--install-usb (привязка к тому); скрытные метаданные exe; '
                'ноль читаемых файлов кода (dist-аудит пройден).')
        elif _HWBIND_STATE['bound']:
            say('Защита продукта: hwbind — только этот физический носитель/машина '
                '(копия и перенос исключены); скрытные метаданные exe; ноль '
                'читаемых файлов кода в дистрибутиве (dist-аудит пройден).')
        else:
            say('Защита продукта: шифрование контейнера + манифест самопроверки '
                '(hwbind отключён — exe не привязан к машине).')
        say(f'Полный журнал сборки: {LOG_PATH}')
        if os.name == 'nt':
            say('Defender: папка проекта в исключениях — сборка не бракуется. При переносе '
                'ZIP на другую машину добавьте папку распаковки в исключения — '
                'exe это тот же «клинер» (эвристика AV).')
        if pyd:
            say(f'Защита: {pyd} модулей — машинный код .pyd (Cython/MSVC), вход — Nuitka C с LTO.')
        else:
            say('Защита: весь код проекта скомпилирован Nuitka в машинный код (C без байткода).')
        # Обновляем манифест целостности ИСХОДНИКОВ в главной папке: после
        # правок кода старый SHA256SUMS.json ложно сообщал «целостность
        # нарушена» при каждом запуске DeepClean.py. Свежий манифест = чистый
        # `--verify-integrity` до следующей правки файлов.
        try:
            sys.path.insert(0, ROOT)
            from core.integrity import build_manifest as _bm
            n_src = _bm(ROOT)
            say(f'Манифест исходников: SHA256SUMS.json перегенерирован ({n_src} файлов).')
        except Exception as e:
            say(f'ПРЕДУПРЕЖДЕНИЕ: не удалось обновить манифест исходников ({e}).')
        return 0
    finally:
        close_log()
        final_pause()


if __name__ == '__main__':
    sys.exit(main())
