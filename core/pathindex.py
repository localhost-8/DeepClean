r"""Умная система адресов и индексов DeepClean (v3.8.13).

Канонизация путей для честных сравнений и индексов: длинные префиксы
(\\?\ и \\?\UNC), разделители, регистр, точки-переходы, конечные слэши,
UNC-шары. Все операции работают по СТРОКЕ (без обращений к диску) и
детерминированы на любой ОС — тесты герметичны.

Состав:
  norm_path(p)          каноническая форма пути (Windows-семантика);
  same_path(a, b)       один и тот же адрес (регистр/слэши не важны);
  is_within(child, p)   child лежит внутри p (или равен);
  overlap_ratio(A, B)   доля общих имён верхнего уровня двух папок;
  path_class(p)         класс корня: install/data/system/profile/user/other;
  PathIndex             умный индекс адресов: дедупликация по канонической
                        форме, группы одноимённых, сверка с реальностью.

path_class — основа умного поиска дубликатов: одноимённые папки в разных
корнях Windows (Program Files / Program Files (x86) / ProgramData /
профиль / Windows) — нормальная раскладка, а не дубль установки.
"""

import os


def norm_path(path):
    r"""Канонический вид пути: один регистр, обратные слэши, без хвоста.

    Убирает длинный префикс (\\?\ и \\?\UNC), прямой слэш -> обратный,
    схлопывает повторные слэши, разрешает . и .., срезает конечный
    слэш, понижает регистр. UNC-шары сохраняют двойной слэш в начале.
    Возвращает '' для пустого ввода.
    """
    if not path:
        return ''
    raw = str(path).strip()
    if raw.startswith('\\\\?\\unc\\'):
        raw = '\\\\' + raw[8:]
    elif raw.startswith('\\\\?\\'):
        raw = raw[4:]
    unc = raw.startswith('\\\\')
    raw = raw.replace('/', '\\')
    while '\\\\' in raw:
        raw = raw.replace('\\\\', '\\')
    parts = [x for x in raw.split('\\') if x]
    out = []
    for x in parts:
        if x == '.':
            continue
        if x == '..' and out and out[-1] != '..':
            out.pop()
            continue
        out.append(x)
    p = '\\'.join(out)
    if unc:
        p = '\\\\' + p
    return p.lower()


def same_path(a, b):
    """Один и тот же адрес (регистр, слэши, длинные префиксы не важны)."""
    if not a or not b:
        return False
    return norm_path(a) == norm_path(b)


def is_within(child, parent):
    """child лежит внутри parent или равен ему (текстово, без диска)."""
    c, p = norm_path(child), norm_path(parent)
    if not c or not p:
        return False
    return c == p or c.startswith(p + '\\')


def overlap_ratio(names_a, names_b):
    """Доля общих имён верхнего уровня: |A∩B| / min(|A|,|B|).

    Пустой набор с любой стороны — нет совпадения (0.0). Регистр имён
    не важен. Используется умным поиском дубликатов папок.
    """
    a = {str(x).lower() for x in (names_a or []) if str(x)}
    b = {str(x).lower() for x in (names_b or []) if str(x)}
    if not a or not b:
        return 0.0
    return len(a & b) / min(len(a), len(b))


_INSTALL_MARKS = ('\\program files\\', '\\program files (x86)\\')
_USER_PROGRAMS_MARK = '\\appdata\\local\\programs\\'


def path_class(path):
    """Класс расположения пути для умного анализа папок (v3.8.13).

    'install'  — корень установки (Program Files, PF x86, Local Programs);
    'data'     — общесистемные данные вендора (ProgramData);
    'system'   — системный корень (Windows);
    'profile'  — сам профиль пользователя (C:\\Users\\Имя);
    'user'     — внутри профиля пользователя (кроме Local Programs);
    'other'    — прочие места (корень диска, пользовательские каталоги).

    Именно классы объясняют «ложные дубликаты»: NVIDIA Corporation в
    Program Files (установка) и ProgramData (данные) — раскладка вендора;
    Common Files в обеих ветках Program Files — разрядность; C:\\Users\\User
    и C:\\ProgramData\\User — профиль и данные. Дубликат установки — только
    одинаковые копии в пользовательских/прочих местах (см. diskan).
    """
    p = norm_path(path)
    if not p:
        return 'other'
    import re
    if re.match(r'^[a-z]:\\users\\[^\\]+$', p):
        return 'profile'
    if any(m in p for m in _INSTALL_MARKS):
        return 'install'
    if '\\users\\' in p:
        return 'install' if _USER_PROGRAMS_MARK in p else 'user'
    if '\\programdata\\' in p:
        return 'data'
    if p.endswith(':\\windows') or '\\windows\\' in p:
        return 'system'
    return 'other'


class PathIndex:
    """Умный индекс адресов: дедупликация, группы имён, сверка адресов.

    add(path, meta) индексирует адрес по канонической форме: один адрес
    (в любом написании) — одна запись, метаданные накапливаются.
    duplicates_by_name() находит группы одноимённых адресов — кандидатов
    умного анализа дубликатов. verify(exists=...) сверяет индекс с
    реальностью через подменяемую проверку (по умолчанию os.path.exists)
    и возвращает исчезнувшие адреса.
    """

    def __init__(self):
        self._by_key = {}
        self._order = []

    def add(self, path, meta=None):
        """Добавить адрес; возвращает канонический ключ или None (пустой)."""
        key = norm_path(path)
        if not key:
            return None
        rec = self._by_key.get(key)
        if rec is not None:
            rec['metas'].append(meta)
            return key
        rec = {'key': key, 'path': str(path), 'metas': [meta]}
        self._by_key[key] = rec
        self._order.append(rec)
        return key

    def __len__(self):
        return len(self._order)

    def keys(self):
        return [r['key'] for r in self._order]

    def get(self, path):
        return self._by_key.get(norm_path(path))

    def duplicates_by_name(self):
        """Группы записей с одинаковым именем последнего компонента."""
        by_name = {}
        for r in self._order:
            name = r['key'].rsplit('\\', 1)[-1]
            by_name.setdefault(name, []).append(r['path'])
        return {n: g for n, g in by_name.items() if len(g) > 1}

    def verify(self, exists=None):
        """Сверка адресов индекса с реальностью; возвращает исчезнувшие."""
        if exists is None:
            exists = os.path.exists
        missing = []
        for r in self._order:
            try:
                ok = bool(exists(r['path']))
            except Exception:
                ok = False
            if not ok:
                missing.append(r['path'])
        return missing
