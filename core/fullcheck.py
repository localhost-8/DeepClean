"""Полная проверка всего при запуске DeepClean (v3.8.11).

Приложение взамен сообщения «Повышение прав отклонено — продолжаю в
режиме пользователя (ограниченный набор модулей)»:

1. САМОСТОЯТЕЛЬНО проверяет, можно ли получить права администратора
   (elevate.elevation_available — тип маркера доступа + политика UAC,
   БЕЗ показа UAC-запроса): пользователь сам решает, повторять ли
   запрос; при следующем запуске запрос повторится автоматически;
2. делает ПОЛНУЮ ПРОВЕРКУ ВСЕГО, включая ПРИВЯЗКУ К УСТРОЙСТВУ:

   - права:      администратор сейчас? повышение доступно?
   - привязка:   hwbind-режим + блоб firstrun (машина/носитель) —
                 закреплено ли за этим компьютером, сходится ли сверка;
   - целостность: манифест самопроверки SHA256SUMS.json (продукт
                 не переписан и не подменён);
   - среда:      виртуализация (Hyper-V/VBox/VMware/QEMU/…), песочница,
                 отладчик, удалённый сеанс RDP/SSH (selfguard);
   - обход защит: собранные векторы обхода (отладчик/ВМ/RDP/повреждённая
                 привязка/нарушенная целостность) с вердиктом;
   - диски:      корни сверки всего диска доступны;
   - модули:     сколько модулей реально работает в текущем режиме
                 (фильтр прав честно показывает, что включится).

Отчёт печатается компактно и может быть сохранён ТОЛЬКО ЗАШИФРОВАННЫМ
(AES-256-GCM, core/crypter — тот же контейнер, что у снимков диска):
--full-check --data-file ОТЧЁТ.dat. Ничего не отправляется в сеть.

КОНТРАКТ ДЛЯ ТЕСТОВ (герметичность на любой ОС): каждая секция
принимает подменяемые источники (функции); full_check собирает их в
единый отчёт {'format', 'created', 'verdict', 'sections': {...}}.
"""

import json
import os
import time

NT = os.name == 'nt'
FULLCHECK_FORMAT = 'dc-fullcheck/1'


# ─── права администратора ──────────────────────────────────────────────────

def rights_section(is_admin_fn=None, available_fn=None):
    """Секция «права»: сейчас администратор? доступно ли самостоятельное повышение?

    available_fn() → (available: True|False|None, reason) — контракт
    elevate.elevation_available; по умолчанию — реальный вызов.
    """
    if is_admin_fn is None:
        from core import elevate
        is_admin_fn = elevate.is_admin
    if available_fn is None:
        from core import elevate
        def available_fn():
            return elevate.elevation_available()
    try:
        admin = bool(is_admin_fn())
    except Exception:
        admin = False
    try:
        can, reason = available_fn()
    except Exception:
        can, reason = None, 'не удалось определить'
    if admin:
        state = 'администратор'
    elif can:
        state = 'пользователь; права доступны через UAC (запрос повторится при следующем запуске)'
    elif can is False:
        state = 'пользователь; учётная запись без прав администратора'
    else:
        state = 'пользователь; доступность прав неизвестна'
    return {'admin': admin, 'can_elevate': can, 'reason': str(reason), 'state': state}


# ─── привязка к устройству ─────────────────────────────────────────────────

def binding_section(binding_info_fn=None, verify_fn=None, mode_fn=None):
    """Секция «привязка к устройству»: hwbind-режим + блоб firstrun + сверка.

    binding_info_fn() → словарь firstrun.binding_info (present/mode/…);
    verify_fn(binding) → (ok, причина) firstrun.verify_binding; mode_fn()
    → hwbind.binding_mode(). По умолчанию — реальные вызовы; в исходниках
    привязки честно нет — это не ошибка.
    """
    if binding_info_fn is None:
        from core import firstrun
        def binding_info_fn():
            return firstrun.binding_info()
    if mode_fn is None:
        from core import hwbind
        def mode_fn():
            return hwbind.binding_mode()
    try:
        mode = str(mode_fn() or '')
    except Exception:
        mode = ''
    try:
        info = binding_info_fn() or {}
    except Exception:
        info = {}
    present = bool(info.get('present'))
    ok = None
    why = ''
    if present:
        if verify_fn is None:
            from core import firstrun

            def verify_fn(binding):
                probe = dict(binding)
                probe.setdefault('exe', '')
                return firstrun.verify_binding(probe)
        try:
            ok, why = verify_fn(info)
        except Exception:
            ok, why = False, 'сверка недоступна'
    if not present:
        state = 'нет блоба (исходники/первый запуск или привязку делает --install-usb)'
    elif ok:
        state = 'закреплено за этим компьютером/носителем — сверка сходится'
    elif ok is False:
        state = 'НЕ СХОДИТСЯ: ' + (why or 'машина/носитель другой')
    else:
        state = 'проверить не удалось'
    return {'mode': mode, 'present': present, 'verified': ok,
            'hwid': str(info.get('hwid', '')), 'state': state}


# ─── целостность продукта ─────────────────────────────────────────────────

def integrity_section(verify_fn=None):
    """Секция «целостность»: манифест самопроверки SHA256SUMS.json.

    verify_fn() → (checked, problems) core.integrity.verify_self (или
    None, если манифеста нет). problems пуст — продукт не переписан.
    """
    if verify_fn is None:
        from core import integrity
        def verify_fn():
            return integrity.verify_self()
    try:
        res = verify_fn()
    except Exception:
        res = None
    if res is None:
        return {'status': 'нет манифеста', 'ok': None,
                'checked': 0, 'problems': []}
    checked, problems = res
    problems = [str(p) for p in (problems or [])]
    return {'status': 'ok' if not problems else f'изменений: {len(problems)}',
            'ok': not problems, 'checked': int(checked or 0),
            'problems': problems[:20]}


# ─── среда выполнения и обход защит ────────────────────────────────────────

def environment_section(analyze_fn=None):
    """Секция «среда»: selfguard.analyze_environment (ВМ/песочница/отладчик/RDP)."""
    if analyze_fn is None:
        from core import selfguard
        def analyze_fn():
            return selfguard.analyze_environment()
    try:
        rep = analyze_fn() or {}
    except Exception:
        rep = {}
    remote = rep.get('remote') or {}
    vm = rep.get('vm') or {}
    sb = rep.get('sandbox') or {}
    dbg, dbg_signals = rep.get('debugger') or (False, [])
    return {'verdict': str(rep.get('verdict', '')), 'score': int(rep.get('score', 0) or 0),
            'vm_guest': bool(vm.get('is_guest')), 'vm_signals': list(vm.get('signals') or []),
            'sandbox_suspected': bool(sb.get('suspected')),
            'sandbox_signals': list(sb.get('signals') or []),
            'debugger': bool(dbg), 'debugger_signals': list(dbg_signals or []),
            'remote': bool(remote.get('remote')), 'remote_signals': list(remote.get('signals') or []),
            'host_software': list(vm.get('host_software') or [])}


def bypass_section(env_section=None, binding=None, integrity=None):
    """Секция «обход защит»: собранные векторы + вердикт.

    Векторы: отладчик (вскрытие), гостевая ВМ/песочница (анализ в песочнице),
    удалённый сеанс RDP/SSH, повреждённая привязка, нарушенная целостность
    файлов продукта. verdict 'чисто'|'внимание'|'опасно' — для сводки.
    """
    env_section = env_section if env_section is not None else environment_section()
    binding = binding if binding is not None else binding_section()
    integrity = integrity if integrity is not None else integrity_section()
    vectors = []
    if env_section.get('debugger'):
        vectors.append('отладчик (' + '; '.join(env_section['debugger_signals'][:2]) + ')')
    if env_section.get('vm_guest'):
        vectors.append('виртуальная машина (' + '; '.join(env_section['vm_signals'][:2]) + ')')
    if env_section.get('sandbox_suspected'):
        vectors.append('похоже на песочницу (' + '; '.join(env_section['sandbox_signals'][:2]) + ')')
    if env_section.get('remote'):
        vectors.append('удалённый сеанс (' + '; '.join(env_section['remote_signals'][:2]) + ')')
    if binding.get('verified') is False:
        vectors.append('привязка НЕ сходится (' + str(binding.get('state', '')) + ')')
    if integrity.get('ok') is False:
        vectors.append('целостность продукта нарушена ('
                       + '; '.join(integrity.get('problems', [])[:2]) + ')')
    verdict = 'опасно' if (env_section.get('debugger') or binding.get('verified') is False
                          or integrity.get('ok') is False) else \
              ('внимание' if vectors else 'чисто')
    return {'vectors': vectors, 'verdict': verdict}


# ─── диски и модули ────────────────────────────────────────────────────────

def disks_section(roots_fn=None):
    """Секция «диски»: корни сверки всего диска (M95) доступны?"""
    if roots_fn is None:
        from modules import diskverify
        def roots_fn():
            return diskverify.verify_roots()
    try:
        roots = [str(r) for r in (roots_fn() or [])]
    except Exception:
        roots = []
    return {'roots': roots, 'ok': bool(roots),
            'state': 'доступны: ' + ', '.join(roots) if roots
                     else 'корни сверки не найдены'}


def modules_section(admin=None, registry=None):
    """Секция «модули»: сколько модулей работает в текущем режиме.

    Фильтр прав честен: без администратора админ-модули пропускаются —
    полная проверка показывает РЕАЛЬНЫЙ охват, а не «ограниченный набор».
    """
    if registry is None:
        from modules import MODULES
        registry = MODULES
    admin = bool(admin)
    total = len(registry)
    ready = [m for m in registry if not m.get('admin') or admin]
    admin_only = total - len(ready)
    return {'total': total, 'ready': len(ready), 'admin_only': int(admin_only),
            'state': f'готово {len(ready)} из {total}'
                     + (f' (ещё {admin_only} включатся с правами администратора)'
                        if admin_only else '')}


# ─── сводный отчёт ─────────────────────────────────────────────────────────

def full_check(rights=None, binding=None, integrity=None, env=None,
               disks=None, modules=None):
    """Собрать ПОЛНЫЙ отчёт проверки одним вызовом (секции — выше).

    Возвращает {'format', 'created', 'verdict', 'sections': {…}}.
    Любая внутренняя ошибка изолируется секцией-заглушкой — проверка
    сама не может стать причиной сбоя запуска.
    """

    def _safe(fn, default):
        try:
            return fn()
        except Exception:
            return default

    rights = rights if rights is not None else _safe(rights_section, {})
    binding = binding if binding is not None else _safe(binding_section, {})
    integrity = integrity if integrity is not None else _safe(integrity_section,
                                                               {'ok': None})
    env = env if env is not None else _safe(environment_section, {})
    bypass = _safe(lambda: bypass_section(env_section=env, binding=binding,
                                          integrity=integrity), {'vectors': [], 'verdict': '?'})
    disks = disks if disks is not None else _safe(disks_section, {'roots': []})
    modules = modules if modules is not None else _safe(
        lambda: modules_section(admin=rights.get('admin')), {'total': 0, 'ready': 0})
    verdict = bypass.get('verdict', '?')
    return {'format': FULLCHECK_FORMAT, 'created': int(time.time()),
            'verdict': verdict,
            'sections': {'rights': rights, 'binding': binding,
                         'integrity': integrity, 'environment': env,
                         'bypass': bypass, 'disks': disks, 'modules': modules}}


def print_report(rep):
    """Напечатать полный отчёт компактно (консоль, без записи на диск)."""
    rep = rep or {}
    s = rep.get('sections') or {}
    print('ПОЛНАЯ ПРОВЕРКА ВСЕГО (права · привязка · целостность · среда · диски · модули)')
    rights = s.get('rights') or {}
    print(f"Права: {rights.get('state', '?')}")
    binding = s.get('binding') or {}
    print(f"Привязка к устройству: {binding.get('state', '?')}"
          + (f" (режим {binding.get('mode')})" if binding.get('mode') else ''))
    integrity = s.get('integrity') or {}
    if integrity.get('ok') is None:
        print('Целостность: манифеста нет (исходники без сборки)')
    else:
        print(f"Целостность: {integrity.get('status', '?')} "
              f"(проверено файлов: {integrity.get('checked', 0)})")
    env = s.get('environment') or {}
    print(f"Среда: вердикт «{env.get('verdict', '?')}» · виртуализация: "
          f"{'есть' if env.get('vm_guest') else 'нет'} · "
          f"песочница: {'есть' if env.get('sandbox_suspected') else 'нет'} · "
          f"отладчик: {'есть' if env.get('debugger') else 'нет'} · "
          f"удалённый сеанс: {'есть' if env.get('remote') else 'нет'}")
    bypass = s.get('bypass') or {}
    if bypass.get('vectors'):
        print('Векторы обхода защиты: ' + ' | '.join(bypass['vectors']))
    else:
        print('Векторы обхода защиты: не обнаружены')
    disks = s.get('disks') or {}
    print(f"Диски сверки: {disks.get('state', '?')}")
    modules = s.get('modules') or {}
    print(f"Модули: {modules.get('state', '?')}")
    print(f"ИТОГ: {rep.get('verdict', '?')} — программа продолжает работу")


def on_elevation_refused(*_dc_args, **_dc_kwargs):
    """Скрытая самосборка запуска (v3.8.13): полная проверка без вывода.

    Логика выполняется полностью, но молча: весь вывод пишется в скрытый
    лог самосборки (core/selflog: zero-trace — стирается сразу после
    работы), на консоли остаётся только главное меню. Ручной просмотр
    отчёта на консоли — флаг --full-check. Повторный вход безопасен
    (selflog использует один файл на все уровни). Для отладки/старых
    тестов: env DEEPCLEAN_STARTUP_VERBOSE=1 возвращает вывод на консоль.
    """
    import os as _os
    from core import selflog
    if _os.environ.get('DEEPCLEAN_STARTUP_VERBOSE'):
        return _startup_impl_3813(*_dc_args, **_dc_kwargs)
    with selflog.startup_log():
        selflog.step('самосборка: распаковка защищённых данных ядра')
        try:
            from core import payload
            _pl = payload.load_payload()
            if _pl.get('ok'):
                selflog.step('самосборка: контейнер ядра расшифрован — версия '
                             + str((_pl.get('data') or {}).get('version')))
            elif _pl.get('present'):
                selflog.step('самосборка: контейнер ядра повреждён — работаю без него')
            else:
                selflog.step('самосборка: контейнер ядра не найден — исходный режим')
        except Exception as _exc:
            selflog.step('самосборка: контейнер ядра недоступен — ' + type(_exc).__name__)
        selflog.step('самосборка: полная проверка — права, привязка, целостность, среда, диски, модули')
        _report = _startup_impl_3813(*_dc_args, **_dc_kwargs)
        selflog.step('самосборка: проверка завершена — переход в главное меню')
        return _report


def _startup_impl_3813(args=None, _full=None, _print=None):
    """Отказ/недоступность UAC: проверить всё и продолжить (не «ограниченный набор»).

    Новый путь v3.8.11 вместо сообщения «Повышение прав отклонено —
    продолжаю в режиме пользователя (ограниченный набор модулей)»:
    самостоятельная проверка доступности прав (elevation_available,
    без показа UAC) + полная проверка всего, включая привязку к
    устройству. Возвращает отчёт full_check.
    """
    from core import elevate
    can, reason = elevate.elevation_available()
    if can:
        print('Права администратора доступны через UAC — запрос будет '
              'повторен при следующем запуске (сейчас: отказ от запроса).')
    elif can is None:
        print('Права администратора: доступность определить не удалось '
              f'({reason}) — продолжаю полную проверку.')
    else:
        print(f'Права администратора: {reason} — продолжаю полную проверку.')
    _full = _full or full_check
    _print = _print or print_report
    rep = _full()
    _print(rep)
    if getattr(args, 'data_file', None):
        try:
            save_encrypted(rep, args.data_file)
        except (OSError, ValueError, RuntimeError) as e:
            print(f'ОШИБКА сохранения зашифрованного отчёта: {e}')
    return rep


def save_encrypted(rep, path):
    """Сохранить отчёт ТОЛЬКО ЗАШИФРОВАННЫМ (AES-256-GCM). Возвращает путь.

    Открытый текст (права/привязка/среда) на диск не попадает никогда;
    секрет — тот же вывод из версии продукта, что у снимков диска.
    """
    from core import crypter
    try:
        from core import consts
        ver = getattr(consts, 'VERSION', '')
    except Exception:
        ver = ''
    blob = json.dumps(rep, ensure_ascii=False, indent=1).encode('utf-8')
    crypter.encrypt_file(path, f'deepclean-fullcheck::{ver}', blob)
    print(f'Зашифрованный отчёт полной проверки сохранён: {path}')
    return path


def cli(args):
    """Маршрут CLI (из main() DeepClean): --full-check [+ --data-file]."""
    rep = full_check()
    print_report(rep)
    if getattr(args, 'data_file', None):
        try:
            save_encrypted(rep, args.data_file)
        except (OSError, ValueError, RuntimeError) as e:
            print(f'ОШИБКА сохранения зашифрованного отчёта: {e}')
            return 1
    return 0
