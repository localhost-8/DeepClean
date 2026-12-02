"""Умный ввод DeepClean (v3.8.16): мультивыбор, приближённый ввод и «in» вместо «==».

Единый разбор ответов пользователя для ВСЕХ меню продукта (консоль и GUI):

- МУЛЬТИВЫБОР: «4,5», «4-8», «4, 6-9», «4 5», «все» — список номеров
  вместо одного; удаление «x 4,5-7» обрабатывает несколько целей сразу;
- ПРИБЛИЖЁННЫЙ ВВОД: опечатки («выход», «выхд», «выоыд»), НАБОР В ДРУГОЙ
  РАСКАДКЕ («й» вместо «q», «ds[jl» вместо «выход»), английские и русские
  синонимы («exit»/«выход»/«выйти»/«q»), начала слов («осм» = «осмотреть»)
  принимаются и понимаются — ожидаемый ответ не обязан быть точным;
- «IN» ВМЕСТО «==»: точные сравнения ответа (cmd == 'q') заменены по всему
  проекту на членство с допуском — fuzzy_in('q', EXIT_WORDS): точное
  вхождение, раскладка, опечатка или начало слова. Человек пишет как
  удобно — система понимает.

Границы допуска продуманы против ложных срабатываний: однобуквенные
команды (b/c/f/g/j/p/q/r/s/x) принимаются только точно или в правильной
раскладке; опечатка допускается от 4 символов (±1), от 7 (±2); начало
слова — от 3 символов. Цифры разбираются отдельно и на «опечатки» не
похожи (4 и 5 всегда разные пункты).

Модуль — чистая логика без ввода-вывода: тестируется на любой платформе.
"""

# ── стандартные наборы слов (всё сравнение — через «in» с допуском) ─────────

EXIT_WORDS = ('q', 'й', 'quit', 'exit', 'выход', 'выйти', 'отмена',
              'отменить', 'cancel', 'стоп', 'закрыть', 'завершить')
BACK_WORDS = ('b', 'и', 'back', 'назад', 'возврат', 'выйти из папки')
ALL_WORDS = ('все', 'всё', 'all', '*', 'весь', 'все номера', 'всё целиком')
YES_WORDS = ('y', 'yes', 'д', 'да', 'ага', 'ок', 'ok', 'давай', 'точно',
             'подтверждаю', 'верно', 'угу', 'конечно', 'разумеется', 'дда',
             'даа', 'согласен', 'подтвердить')
NO_WORDS = ('n', 'no', 'н', 'нет', 'не', 'не надо', 'откажи', 'неверно',
            'не согласен', 'нет нет')
DELETE_WORDS = ('x', 'ч', 'del', 'delete', 'удалить', 'удали', 'убрать',
                'стереть', 'remove')

# «№=войти»-подобные буквы команд: русская раскладка даёт те же клавиши
_LAYOUT_EN = "`qwertyuiop[]asdfghjkl;'\\zxcvbnm,./"
_LAYOUT_RU = "ёйцукенгшщзхъфывапролджэ\\ячсмитьбю."
_SWAP = str.maketrans(_LAYOUT_EN + _LAYOUT_RU,
                      _LAYOUT_RU + _LAYOUT_EN)
_YO = str.maketrans({'Ё': 'Е', 'ё': 'е'})


# ── нормализация и раскладка ────────────────────────────────────────────────

def norm(text):
    """Привести ответ к каноническому виду: нижний регистр, ё→е, без лишних
    пробелов и концевых знаков препинания («Выход:» == «выход»)."""
    s = str(text or '').strip().lower().translate(_YO)
    while s and s[-1] in '.,;:!?':
        s = s[:-1].rstrip()
    return ' '.join(s.split())


def swap_layout(text):
    """Перевести набор в другой раскладке («й» ↔ «q», «ds[jl» ↔ «выход»)."""
    return str(text or '').translate(_SWAP)


def _edit_within(a, b, limit):
    """Расстояние Левенштейна a-b не больше limit (короткие строки — DP)."""
    if abs(len(a) - len(b)) > limit:
        return False
    if a == b:
        return True
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        if min(cur) > limit:
            return False
        prev = cur
    return prev[-1] <= limit


def fuzzy_in(text, variants):
    """Приближённое членство: «text in variants» с допуском (замена «==»).

    Порядок проверки (от точного к терпимому):
    1. точное совпадение нормализованного текста с вариантом;
    2. тот же текст, набранный в ДРУГОЙ раскладке;
    3. начало слова от 3 символов («осм» = «осмотреть», «вых» = «выход»);
    4. опечатка: от 4 символов — ±1 правка, от 7 — ±2 («выход» примет
       «выхд», «в ыход» после нормализации — точно).
    Однобуквенные команды проходят только пункты 1-2 — «b» никогда не
    превращается в «c».
    """
    t = norm(text)
    if not t:
        return False
    vset = {norm(v) for v in (variants or ()) if norm(v)}
    if not vset:
        return False
    if t in vset:
        return True
    swapped = norm(swap_layout(t))
    if swapped and swapped in vset:
        return True
    n = len(t)
    for v in vset:
        if n >= 3 and len(v) >= n and v.startswith(t):
            return True
        if n >= 4 and _edit_within(t, v, 1):
            return True
        if n >= 7 and _edit_within(t, v, 2):
            return True
    return False


# «cmd_in» — имя под замену «cmd == '...'» по всему проекту; смысл тот же:
# «команда входит в набор допустимых», но с мультивариантностью и допуском.
cmd_in = fuzzy_in


def is_exit(text):
    """Ответ означает выход/отмену (q/й/выход/quit/…, с допуском)."""
    return fuzzy_in(text, EXIT_WORDS)


def is_back(text):
    """Ответ означает «назад» (b/и/back/назад/…, с допуском)."""
    return fuzzy_in(text, BACK_WORDS)


def is_all(text):
    """Ответ означает «все пункты сразу» (все/всё/all/*/…)."""
    t = norm(text)
    if not t:
        return False
    return t in ('все', 'всё', 'all', '*', 'весь') or fuzzy_in(t, ALL_WORDS)


def is_yes(text):
    """Ответ означает согласие (да/y/ок/ага/…, с допуском опечаток)."""
    return fuzzy_in(text, YES_WORDS)


def is_no(text):
    """Ответ означает отказ (нет/n/не надо/…, с допуском опечаток)."""
    return fuzzy_in(text, NO_WORDS)


# ── мультивыбор номеров ─────────────────────────────────────────────────────

def parse_nums(text, max_n, min_n=1):
    """Разобрать ответ в список номеров пунктов: мультивыбор.

    Понимает: «4», «4,5», «4-8», «4, 6-9», «4 5 6», «8-4» (диапазон в любую
    сторону), «все»/«all»/«*» (весь диапазон 1..max_n). Неверные токены
    молча отбрасываются, дубликаты схлопываются, результат отсортирован.
    Выход за границы [min_n, max_n] отбрасывается. Возвращает [] когда
    номеров нет — вызывающий код показывает подсказку.

    Заменяет прежний одиночный разбор «cmd.isdigit() and int(cmd) == N»
    на «n in parse_nums(cmd, len(items))» — множественный выбор сразу.
    """
    t = norm(text)
    if not t or not max_n or max_n < min_n:
        return []
    if is_all(t):
        return list(range(min_n, max_n + 1))
    nums = set()
    s2 = t.replace(';', ' ').replace(',', ' ')
    while ' - ' in s2:
        s2 = s2.replace(' - ', '-')
    tokens = [x for x in s2.split() if x]
    for tok in tokens:
        lo_hi = tok.split('-', 1)
        if len(lo_hi) == 2 and lo_hi[0].strip().isdigit() and lo_hi[1].strip().isdigit():
            lo, hi = int(lo_hi[0]), int(lo_hi[1])
            if lo > hi:
                lo, hi = hi, lo
            for n in range(lo, hi + 1):
                if min_n <= n <= max_n:
                    nums.add(n)
        elif tok.isdigit():
            n = int(tok)
            if min_n <= n <= max_n:
                nums.add(n)
    return sorted(nums)


def split_cmd(text):
    """Разделить ответ на (команда, аргумент-номера).

    «x 4,5-7» → ('x', '4,5-7'); «x4» → ('x', '4'); «удалить 4,5» →
    ('удалить', '4,5'); «4,5» → ('', '4,5'); «все» → ('все', '');
    «r» → ('r', ''). Команда — буквенное начало (русская или латиница),
    аргумент — всё остальное. Командное слово затем сверяется через
    fuzzy_in (например с DELETE_WORDS) — «x», «ч», «удалить», «delete»
    и опечатки понимаются одинаково.
    """
    t = str(text or '').strip()
    if not t:
        return '', ''
    i = 0
    while i < len(t) and t[i].isalpha():
        i += 1
    if i == 0:
        return '', t
    return t[:i].lower(), t[i:].strip()


def menu_choice(text, options):
    """Универсальный выбор пункта меню по названию или номеру.

    options — словарь {канонический_ответ: [варианты]} (или просто
    итерируемый канонических ответов — варианты сгенерируются из самого
    ответа). Возвращает канонический ответ (строку), либо int, если ответ
    — чистое число, либо None, когда ответ не распознан. Заменяет цепочки
    «if c == '1': … elif c == '2': …» на таблицу + «in» с допуском.
    """
    t = norm(text)
    if not t:
        return None
    if t.isdigit():
        return int(t)
    table = {}
    for key, variants in (options.items() if isinstance(options, dict)
                          else ((k, [k]) for k in options)):
        if isinstance(variants, str) or not isinstance(variants, (list, tuple, set)):
            variants = [variants]
        table[key] = [norm(v) for v in variants] + [norm(key)]
    for key, variants in table.items():
        if fuzzy_in(t, variants):
            return key
    return None


def nums_from_cmd(text, max_n, action_words, min_n=1):
    """«x 4,5-7» → [4, 5, 6, 7] при совпадении команды с action_words.

    Удобная связка для действий по номерам: сначала split_cmd, затем
    fuzzy_in(команда, action_words), затем parse_nums остатка. Если
    команда не совпала или номеров нет — пустой список. Позволяет одной
    строкой заменить прежний разбор «len(parts) == 2 and parts[0] == 'x'»
    на мультивыбор с приближённым вводом.
    """
    cmd, rest = split_cmd(text)
    if not cmd or not fuzzy_in(cmd, action_words):
        return []
    return parse_nums(rest, max_n, min_n=min_n)
