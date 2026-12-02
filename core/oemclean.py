import os
import re

from core.consts import PUP_MARKERS, VENDOR_ALLOWLIST

KEEP_NAME_RE = re.compile(
    r'visual c\+\+|redistributable|\.net|directx|runtime|драйвер|driver|chipset|wireless|wi-fi|'
    r'bluetooth|touchpad|management engine|graphics|ethernet|network adapter|firmware|bios|контроллер',
    re.I)
INNO_RE = re.compile(r'^unins\d+\.exe$', re.I)
SECURITY_RE = re.compile(
    r'mcafee|norton|avast|avg |kaspersky|kaspersky|eset|bitdefender|trend micro|avira|panda|'
    r'360 total|dr\.?web|symantec', re.I)
SELF_RE = re.compile(r'deepclean', re.I)


def classify(product):
    """Классифицировать установленную программу OEM как 'keep' или 'remove'.

    Возвращает кортеж (действие, причина): приоритет у самозащиты DeepClean и
    компонентов Microsoft, затем маркеры ПУП, драйверы/рантаймы, доверенные
    издатели и сторонние антивирусы (штатный Defender не трогается).
    """
    name = str(product.get('name', '') or '')
    pub = str(product.get('publisher', '') or '')
    if not name:
        return 'keep', 'без имени'
    if not product.get('uninstall') and not product.get('quiet'):
        return 'keep', 'нет деинсталлятора'
    if SELF_RE.search(name):
        return 'keep', 'сам DeepClean'
    low = name.lower()
    if any(m in low for m in PUP_MARKERS):
        return 'remove', 'ПУП/мусор'
    if 'microsoft' in pub.lower():
        return 'keep', 'компонент Microsoft'
    if KEEP_NAME_RE.search(name):
        return 'keep', 'драйвер/рантайм, нужен системе'
    if any(v in pub.lower() for v in VENDOR_ALLOWLIST):
        return 'remove', f'утилита издателя {pub[:40] or "неизвестен"} (не драйвер)'
    if SECURITY_RE.search(name) or SECURITY_RE.search(pub):
        return 'remove', 'сторонний антивирус (штатный Defender остаётся)'
    return 'remove', 'стороннее/предустановленное ПО'


def classify_products(app):
    """Разделить все установленные продукты на списки keep и remove.

    Импортирует installed_products из modules.apps, применяет classify к каждому
    элементу; список remove сортируется по убыванию размера, чтобы крупные
    приложения удалялись первыми. Возвращает пару (keep, remove), где каждый
    элемент — кортеж (продукт, причина).
    """
    from modules.apps import installed_products
    keep = []
    remove = []
    for p in installed_products(app):
        action, reason = classify(p)
        (keep if action == 'keep' else remove).append((p, reason))
    remove.sort(key=lambda x: -int(x[0].get('size') or 0))
    return keep, remove


def _split(s):
    """Разбить командную строку на список аргументов с учётом кавычек.

    Пробелы и табуляция вне двойных кавычек являются разделителями, сами кавычки
    в результат не попадают. Возвращает список токенов; пустая строка даёт [].
    """
    s = str(s or '').strip()
    if not s:
        return []
    out = []
    cur = ''
    in_q = False
    for ch in s:
        if ch == '"':
            in_q = not in_q
            continue
        if ch in (' ', '\t') and not in_q:
            if cur:
                out.append(cur)
                cur = ''
            continue
        cur += ch
    if cur:
        out.append(cur)
    return out


def quiet_cmd(product):
    """Построить команду тихой (безинтерфейсной) деинсталляции продукта.

    Если задан явный quiet-шаблон, используется он; иначе к uninstall-строке
    добавляются флаги: /qn /norestart для msiexec, /VERYSILENT /NORESTART для
    Inno Setup (uninsNNN.exe), /S для остальных установщиков. Возвращает список
    аргументов либо None, если деинсталлятор отсутствует.
    """
    q = product.get('quiet')
    if q:
        cmd = _split(q)
        return cmd or None
    u = str(product.get('uninstall') or '')
    if not u:
        return None
    cmd = _split(u)
    if not cmd:
        return None
    low = ' '.join(cmd).lower()
    if 'msiexec' in low:
        for flag in ('/qn', '/norestart'):
            if flag not in [c.lower() for c in cmd]:
                cmd.append(flag)
        return cmd
    base = cmd[0].rsplit('\\', 1)[-1].rsplit('/', 1)[-1].lower()
    if INNO_RE.match(base):
        return cmd + ['/VERYSILENT', '/NORESTART']
    return cmd + ['/S']
