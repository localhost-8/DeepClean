from dataclasses import dataclass, field


@dataclass
class Finding:
    """Единая находка сканирования: объект, риск, действие и контекст.

    Поля: module (ключ модуля), kind (тип объекта), target (путь/имя), size,
    count, detail, risk (low/medium/high), action (delete/report/...) и extra
    для параметров действия (pid, cmd, reg и т.п.).
    """
    module: str
    kind: str
    target: str
    name: str = ''
    size: int = 0
    count: int = 0
    detail: str = ''
    risk: str = 'low'
    action: str = 'delete'
    extra: dict = field(default_factory=dict)


@dataclass
class ActionResult:
    """Результат обработки находок модуля: счётчики, объём и ошибки.

    Поля: module, name, total/done/failed/skipped, freed (байт), pending,
    quarantined, errors (список строк), started/finished (временные метки).
    """
    module: str
    name: str = ''
    total: int = 0
    done: int = 0
    failed: int = 0
    skipped: int = 0
    freed: int = 0
    pending: int = 0
    quarantined: int = 0
    errors: list = field(default_factory=list)
    started: float = 0.0
    finished: float = 0.0

    def as_dict(self):
        """Сконвертировать результат в словарь для отчётов/JSON.

        Ошибки обрезаются до 20; seconds считается как finished-started (0 при
        незаполненном started). Возвращает dict с ключами module/name/total/...
        """
        return {
            'module': self.module, 'name': self.name, 'total': self.total, 'done': self.done,
            'failed': self.failed, 'skipped': self.skipped, 'freed': self.freed,
            'pending': self.pending, 'quarantined': self.quarantined,
            'errors': self.errors[:20], 'seconds': round(self.finished - self.started, 2) if self.started else 0
        }


class ProtectedError(Exception):
    """Исключение: попытка действия над защищённым объектом (файл, служба, PID).

    Поднимается исполнителем Engine и модулями при нарушении списков защиты.
    """
    pass


class FatalCleanError(Exception):
    """Исключение: неустранимая ошибка очистки, требующая остановки сессии.

    Поднимается при сбоях, после которых продолжать очистку небезопасно.
    """
    pass


def human_size(n):
    """Сконвертировать размер n в человекочитаемую строку (B/KB/MB/GB/TB/PB).

    Деление на 1024 с двумя знаками; некорректный вход даёт '0 B'.
    """
    try:
        n = int(n)
    except (TypeError, ValueError):
        return '0 B'
    if n < 1024:
        return f'{n} B'
    for u in ('KB', 'MB', 'GB', 'TB'):
        n /= 1024.0
        if n < 1024:
            return f'{n:.2f} {u}'
    return f'{n:.2f} PB'


def parse_size(s):
    """Разобрать строку размера ('10 MB', '1,5GB', '512 K') в число байт.

    Регистронезависимо, запятая как десятичный разделитель; суффиксы T/G/M/K
    (полные и однобуквенные). Некорректная строка — 0. Возвращает int байт.
    """
    s = str(s or '').strip().upper().replace(',', '.')
    if not s:
        return 0
    mult = 1
    for u, m in (('TB', 2**40), ('GB', 2**30), ('MB', 2**20), ('KB', 2**10), ('T', 2**40), ('G', 2**30), ('M', 2**20), ('K', 2**10)):
        if s.endswith(u):
            mult, s = m, s[: -len(u)].strip()
            break
    try:
        return int(float(s) * mult)
    except ValueError:
        return 0
