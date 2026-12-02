from core import winapi, winregapi

NT = winapi.NT
SAFEBOOT_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot'
OPTIONS = ('Minimal', 'Network', 'DsRepair')


def safe_mode_option():
    """Прочитать текущий вариант безопасного режима из реестра.

    Читает параметр Option в ветке SafeBoot через winregapi; возвращает
    строку ('Minimal'/'Network'/'DsRepair') либо None, если режим обычный,
    ключ недоступен или ОС не Windows. Ошибки изолируются.
    """
    if not NT:
        return None
    try:
        v = winregapi.query_value(SAFEBOOT_KEY, 'Option')
        return str(v) if v else None
    except Exception:
        return None


def is_safe_mode():
    """Определить, запущена ли система в безопасном режиме.

    Сначала проверяется параметр реестра SafeBoot\\Option, затем (если ключ
    не дал ответа) метрика SM_CLEANBOOT (67) через GetSystemMetrics.
    Возвращает True/False; ошибки WinAPI изолируются.
    """
    opt = safe_mode_option()
    if opt in OPTIONS:
        return True
    if NT:
        try:
            return bool(winapi.user32.GetSystemMetrics(67))
        except Exception:
            return False
    return False


def is_network_safe_mode():
    """Проверить, активен ли безопасный режим с загрузкой сетевых драйверов.

    Возвращает True только при Option == 'Network' в SafeBoot; в этом режиме
    доступна сеть и работа DeepClean ограничивается соответствующими
    предупреждениями.
    """
    return safe_mode_option() == 'Network'


def mode_name():
    """Человекочитаемое имя текущего режима загрузки Windows.

    Возвращает 'обычный режим', 'безопасный режим', 'безопасный режим
    с сетью' или 'безопасный режим (восстановление DC)' в зависимости от
    значения SafeBoot\\Option.
    """
    if not is_safe_mode():
        return 'обычный режим'
    opt = safe_mode_option()
    if opt == 'Network':
        return 'безопасный режим с сетью'
    if opt == 'DsRepair':
        return 'безопасный режим (восстановление DC)'
    return 'безопасный режим'
