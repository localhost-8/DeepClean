import difflib
import os
import re


def rot13(s):
    """Применить преобразование ROT13 к латинским буквам строки.

    Регистр сохраняется, прочие символы не изменяются. Используется
    для декодирования путей UserAssist, которые Windows хранит в rot13.
    """
    out = []
    for ch in s:
        c = ord(ch)
        if 65 <= c <= 90:
            out.append(chr((c - 65 + 13) % 26 + 65))
        elif 97 <= c <= 122:
            out.append(chr((c - 97 + 13) % 26 + 97))
        else:
            out.append(ch)
    return ''.join(out)


def version_key(name):
    """Разделить имя файла/пакета на стем и кортеж версии.

    Распознаёт суффиксы v1.2.3, ver/build/r-номера, даты ГГГГ.ММ.ДД
    и хвостовые числовые версии. Возвращает (stem, (числа,...))
    или None, если версия не найдена.
    """
    n = str(name).strip()
    m = re.match(r'^(.*?)[\-_ ]*v(?:er(?:sion)?)?[.\-_ ]*(\d+(?:\.\d+){1,3}(?:[-._][0-9A-Za-z]+)*)$', n, re.I)
    if m and m.group(2):
        return m.group(1).rstrip('-_. '), tuple(int(x) for x in re.findall(r'\d+', m.group(2)))
    m = re.match(r'^(.*?)[\-_ ]*build[.\-_ ]*(\d+)$', n, re.I)
    if m:
        return m.group(1).rstrip('-_. '), (int(m.group(2)),)
    m = re.match(r'^(.*?)[\-_ ]*r(\d+)$', n, re.I)
    if m and len(m.group(1)) > 2:
        return m.group(1).rstrip('-_. '), (int(m.group(2)),)
    m = re.match(r'^(\d{4})[.\-](\d{1,2})(?:[.\-](\d{1,2}))?$', n)
    if m:
        return '', tuple(int(x) for x in m.groups() if x)
    m = re.match(r'^(.*?)[\-_ ](\d+(?:\.\d+){1,3})$', n)
    if m and m.group(1):
        return m.group(1).rstrip('-_. '), tuple(int(x) for x in re.findall(r'\d+', m.group(2)))
    return None


def group_versioned(names):
    """Сгруппировать имена по стему без версии.

    Возвращает словарь {stem: [(версия, имя), ...]} только для имён,
    у которых version_key выделил непустой стем. Используется
    для поиска старых версий рядом с новыми.
    """
    groups = {}
    for name in names:
        vk = version_key(name)
        if not vk:
            continue
        stem, ver = vk
        stem = stem.lower().strip()
        if not stem:
            continue
        groups.setdefault(stem, []).append((ver, name))
    return groups


def keep_newest_versions(names, active_names=()):
    """Определить устаревшие копии среди версионированных имён.

    В каждой группе из 2+ версий оставляет самую новую (или активные
    имена из active_names); возвращает список пар (устаревшее имя,
    {сохраняемые имена}) для замены/удаления.
    """
    groups = group_versioned(names)
    out = []
    for stem, items in groups.items():
        if len(items) < 2:
            continue
        active = [n for a in active_names for _, n in items if a and a.lower() in n.lower()]
        items_sorted = sorted(items, key=lambda x: x[0])
        keep = set(active) if active else {items_sorted[-1][1]}
        for ver, name in items:
            if name not in keep:
                out.append((name, keep))
    return out


def parse_pnputil(text):
    """Разобрать вывод 'pnputil /enum-drivers' в список пакетов.

    Блоки разделяются пустыми строками; извлекаются published/original
    name, provider, class, version и signer. Возвращает список
    словарей с ключами published/original/provider/class/version/signer.
    """
    blocks = []
    cur = {}
    for line in str(text).splitlines():
        line = line.strip()
        if not line:
            if cur.get('published'):
                blocks.append(cur)
            cur = {}
            continue
        if ':' in line:
            k, v = line.split(':', 1)
            k = k.strip().lower()
            v = v.strip()
            if k == 'published name':
                cur['published'] = v
            elif k == 'original name':
                cur['original'] = v
            elif k == 'provider name':
                cur['provider'] = v
            elif k == 'class name':
                cur['class'] = v
            elif k == 'driver version':
                cur['version'] = v
            elif k == 'signer name':
                cur['signer'] = v
    if cur.get('published'):
        blocks.append(cur)
    return blocks


def parse_version_string(v):
    """Извлечь все числа из строки версии в кортеж целых.

    Пустая строка/отсутствие чисел даёт (0,); используется
    для сравнения версий драйверов между собой.
    """
    nums = re.findall(r'\d+', str(v))
    return tuple(int(x) for x in nums) if nums else (0,)


def parse_date_string(v):
    """Разобрать дату pnputil вида MM/DD/YYYY в кортеж (год, месяц, день).

    При несоответствии формату возвращает (0,) — такие записи
    сортируются как самые старые.
    """
    m = re.match(r'(\d{2})/(\d{2})/(\d{4})', str(v).strip())
    if m:
        return (int(m.group(3)), int(m.group(1)), int(m.group(2)))
    return (0,)


def driver_dupes(drivers):
    """Найти устаревшие дубли пакетов драйверов.

    Группирует по (original name, class); в каждой группе из 2+
    сортирует по дате и версии, возвращает все, кроме самого свежего
    пакета — кандидатов на 'pnputil /delete-driver'.
    """
    groups = {}
    for d in drivers:
        key = (d.get('original', '').lower(), d.get('class', '').lower())
        groups.setdefault(key, []).append(d)
    out = []
    for key, items in groups.items():
        if len(items) < 2:
            continue
        items_sorted = sorted(items, key=lambda d: (parse_date_string(d.get('version', '')),
                                                    parse_version_string(d.get('version', ''))))
        for d in items_sorted[:-1]:
            out.append(d)
    return out


def lnk_targets(data):
    """Извлечь строки-цели из бинарных данных ярлыка .lnk.

    Ищет последовательности ASCII-символов в UTF-16LE; интерес
    представляют строки с '.exe' или обратным слешем. Строка
    предварительно перекодируется в UTF-16LE, если передана как str.
    """
    if isinstance(data, str):
        data = data.encode('utf-16-le', errors='ignore')
    out = []
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){6,}', data):
        try:
            s = m.group(0).decode('utf-16-le')
        except UnicodeDecodeError:
            continue
        if s.lower().endswith('.exe') or '\\' in s:
            out.append(s)
    return out


def extract_exe_path(cmdline):
    """Извлечь путь исполняемого файла из командной строки.

    Учитывается заключённый в кавычки путь либо первое слово до
    пробела; кавычки отбрасываются. Пустая строка даёт ''.
    """
    s = str(cmdline).strip()
    if not s:
        return ''
    if s.lower().startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return s[1:end]
    return s.split(' ')[0].strip('"')


def path_exists_expanded(p):
    """Проверить существование пути с разворотом переменных окружения.

    Кавычки отбрасываются; относительные пути считаются существующими
    (проверить их достоверно нельзя). Возвращает bool.
    """
    if not p:
        return False
    p = os.path.expandvars(str(p))
    p = p.strip('"')
    if not os.path.isabs(p):
        return True
    return os.path.exists(p)


def similarity(a, b):
    """Посчитать похожесть двух строк (0..1) через SequenceMatcher.

    Сравнение регистронезависимое; используется для эвристики
    «похожих файлов» в дедупликации.
    """
    return difflib.SequenceMatcher(None, str(a).lower(), str(b).lower()).ratio()


def size_bucket(size, spread=0.15):
    """Отнести размер файла к логарифмической корзине по основанию 4.

    Неположительные размеры дают 0; используется для быстрой
    группировки файлов близких размеров без точного сравнения.
    """
    if size <= 0:
        return 0
    import math
    return int(math.log(size, 4))


def normalize_name(s):
    """Привести имя к каноническому виду: нижний регистр без не-алфанумерик.

    Удаляются все символы кроме a-z0-9; применяется для сравнения
    имён каталогов/пакетов независимо от разделителей и регистра.
    """
    return re.sub(r'[^a-z0-9]+', '', str(s).lower())


SHARED_DATA_WHITELIST = {
    'microsoft', 'google', 'mozilla', 'packages', 'temp', 'common files', 'windows', 'desktop',
    'documents', 'intel', 'nvidia', 'amd', 'python', 'nodejs', 'edge', 'edgeupdate', 'edgewebview',
    'core', 'common', 'shared', 'plugins', 'extensions', 'crashdumps', 'connecteddevicesplatform',
    'peerdistrepubsvc', 'comms', 'placeholderstack', 'd3dscache', 'microsoft edge', 'office',
    'onedrive', 'squirreltemp', 'isolatedstorage', 'deployment', 'assembly', 'windows apps'
}
