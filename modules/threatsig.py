"""Сигнатуры угроз: семейства RAT/стилеров/лоадеров/вымогателей (M90, v3.8.7).

Локальная база core/threatdb.py содержит публичные структурные IOC
семейств (см. docstring threatdb): XWorm, AsyncRAT, Remcos, Agent Tesla,
Warzone, njRAT, NanoCore, DCRat/DarkCrystal, Quasar, DarkGate, SectoRAT
(Arechclient), ValleyRAT, NetSupport, LummaC2, RedLine, Vidar, Raccoon,
StealC, Rhadamanthys, MetaStealer, RisePro, Mystic, Aurora, Meduza,
DanaBot, Phemedrone, WhiteSnake, Exela, Titan, Blank Grabber, Legion,
Prynt, StrelaStealer, MassLogger, Laplas/Venom клипперы, Emotet, QakBot,
IcedID, Pikabot, Latrodectus, Smokeloader, GootLoader, HijackLoader,
SystemBC, SocGholish, TrickBot, Bumblebee, Amadey, GuLoader, PureCrypter,
BatLoader, Raspberry Robin, Gamaredon, Tofsee, Cutwail, Dridex, Ursnif,
ZLoader, XLoader/FormBook, Grandoreiro, Mekotio, Mispadu, Casbaneiro,
LockBit, Qilin, RansomHub, Akira, Play, Cl0p, Medusa, Black Basta,
BianLian, Rhysida, 8Base, Cactus, DragonForce, Fog, Babuk, BlackSuit,
Hunters International, Eldorado, INC Ransom, Knight, Cicada3301, Lynx,
Meow, Brain Cipher, Embargo, скрытые майнеры (XMRig), r77/Necurs и
C2-фреймворки (Cobalt Strike, Sliver, Havoc, Mythic, Brute Ratel).

Философия (по ТЗ): НИКОГДА не объявлять объект вредоносным по одному
совпадению. Каждое совпадение — доказательство с весом: имя файла (1),
каталог установки (1), строка-маркер в содержимом (2), автозапуск (+1).
Сумма = уверенность: 1 — низкая (report), 2-3 — средняя (report),
>=4 — высокая (карантин по подтверждению пользователя). В находке
перечисляются ВСЕ совпавшие индикаторы и метод проверки.

Легитимные RMM-инструменты (AnyDesk, TeamViewer, ScreenConnect, Atera,
Splashtop, RustDesk, MeshAgent, Tactical RMM, PuTTY, ngrok, cloudflared)
оцениваются по КОНТЕКСТУ установки: служба/Program Files — норма;
портативная копия в Temp/Roaming — suspicious, но только report
(наличие RMM ≠ атака — решает пользователь по журналам подключений).

Границы скана (по ТЗ — явные и минимально привилегированные):
пользовательские корни (AppData/Temp/Downloads/Desktop/Documents, PUBLIC,
PROGRAMDATA), глубина 3, дедлайн, MAX_FINDINGS; системные каталоги и
реестр HKLM не обходятся; права администратора не нужны. Реестр читается
только в RUN-ключах (контекст автозапуска) и списке служб (RMM-контекст).
"""

import os
import time

from core import fs, threatdb, winregapi
from core.consts import RUN_KEYS
from core.model import Finding

MAX_FINDINGS = 500          # верхняя граница находок одного прогона
TEXT_HEAD = 262144          # читаем первые 256 КБ текстовых файлов
TEXT_EXTS = ('.json', '.txt', '.cfg', '.conf', '.ini', '.xml', '.ps1', '.bat',
             '.cmd', '.vbs', '.js', '.hta', '.log', '.yaml', '.yml', '.html')


def _roots(app):
    """Пользовательские корни скана: явная граница (см. докстринг)."""
    out = []
    for prof in app.expander.profile_paths():
        for sub in ('AppData/Local/Temp', 'AppData/Roaming', 'AppData/LocalLow',
                    'Downloads', 'Desktop', 'Documents'):
            out.append(os.path.join(prof, *sub.split('/')))
    env = app.expander.build()['env']
    for key in ('PUBLIC', 'PROGRAMDATA'):
        if env.get(key):
            out.append(env[key])
    return out


def _autorun_images():
    """Образы из RUN-ключей (контекст автозапуска): normcase-множество путей."""
    out = set()
    for key in RUN_KEYS:
        try:
            vals = winregapi.enum_values(key) or []
        except Exception:
            continue
        for item in vals:
            data = str(item[2]) if len(item) > 2 else ''
            for part in data.replace('"', ' ').split():
                if part.lower().endswith('.exe'):
                    out.add(os.path.normcase(os.path.normpath(part)))
    return out


def _read_head(path, size):
    """Первые TEXT_HEAD байт текстоподобного файла (или '')."""
    if size <= 0 or size > 8 * 1024 * 1024:
        return ''
    if os.path.splitext(path)[1].lower() not in TEXT_EXTS:
        return ''
    try:
        with open(fs.long_path(path), 'rb') as fh:
            return fh.read(TEXT_HEAD).decode('utf-8', errors='replace')
    except OSError:
        return ''


def _confidence(score):
    """Уверенность по сумме весов доказательств: (уровень, риск, действие)."""
    if score >= 4:
        return 'высокая', 'high', 'quarantine'
    if score >= 2:
        return 'средняя', 'medium', 'report'
    return 'низкая', 'low', 'report'


def _rmm_verdict(path):
    """Контекст установки RMM-инструмента: (риск, вердикт).

    Разделители путей проверяются в обоих стилях (/ и \\) — детерминизм
    на Windows и вне её (тесты).
    """
    low = os.path.normcase(str(path)).lower()
    for seg in ('temp', 'appdata', 'downloads', 'public'):
        if ('/%s/' % seg) in low or ('\\%s\\' % seg) in low:
            return 'medium', ('портативная копия в пользовательском каталоге — типичный '
                              'приём атак через RMM; проверьте, устанавливали ли вы её')
    return 'low', ('установленный RMM-инструмент — легитимен, если вы его ставили; '
                   'проверьте журнал подключений (это ваш сеанс?)')


def scan_threat_signatures(app):
    """Найти сигнатуры семейств угроз и вернуть list[Finding] (M90).

    Каждый файл в пользовательских корнях сверяется с IOC-базой threatdb
    (имя/каталог/содержимое/автозапуск); отдельно идентифицируются
    легитимные RMM-инструменты с оценкой контекста установки. Все находки
    несут доказательства и уверенность; действие — report (низкая/средняя)
    или quarantine (высокая, по подтверждению пользователя).
    """
    m = 'M90'
    out = []
    deadline = time.monotonic() + max(60, int(app.settings.get('scan_timeout_sec', 180)))
    autorun = _autorun_images()
    for root in _roots(app):
        if len(out) >= MAX_FINDINGS or time.monotonic() > deadline:
            break
        if not os.path.isdir(fs.long_path(root)):
            continue
        for kind, p, sz in fs.iter_tree(root, max_depth=3,
                                        deadline=min(deadline, time.monotonic() + 40)):
            if len(out) >= MAX_FINDINGS:
                break
            if kind != 'file':
                continue
            name = os.path.basename(p)
            low_p = os.path.normcase(os.path.normpath(p))
            # RMM-контекст: идентификация + вердикт по месту установки
            rmm = threatdb.rmm_match(name, p)
            if rmm:
                risk, verdict = _rmm_verdict(p)
                autostart = low_p in autorun
                out.append(Finding(
                    module=m, kind='rmm', target=p, name=name, risk=risk, action='report',
                    extra={'tool': rmm[0], 'title': rmm[1], 'autostart': autostart},
                    detail=f"RMM-инструмент {rmm[1]}: {verdict}"
                           + ('; ВНИМАНИЕ: образ зарегистрирован в автозапуске' if autostart else '')))
            # семейства: имя/каталог + содержимое + автозапуск
            fams = threatdb.match_file(name, p)
            head = _read_head(p, sz)
            c2_hits = []
            if head:
                for ckind, label, mark, weight, fam in threatdb.content_matches(head):
                    if ckind == 'marker':
                        fams.setdefault(fam, []).append(('строка-маркер', mark, weight))
                    elif ckind == 'c2':
                        c2_hits.append((label, mark))
            if not fams and not c2_hits:
                continue
            bonus = threatdb.W_AUTORUN if low_p in autorun else 0
            for key, ev in fams.items():
                title = threatdb.FAMILIES[key]['title']
                cat = threatdb.CATEGORIES.get(threatdb.FAMILIES[key]['cat'], '')
                ev = list(ev)
                if bonus:
                    ev.append(('автозапуск', 'Run-ключ', threatdb.W_AUTORUN))
                score = sum(w for _t, _mk, w in ev)
                conf, risk, action = _confidence(score)
                proof = '; '.join(f"{t}: {mk}" for t, mk, _w in ev)
                out.append(Finding(
                    module=m, kind='threat', target=p, name=name, risk=risk, action=action,
                    extra={'family': key, 'score': score, 'confidence': conf,
                           'evidence': [f'{t}: {mk}' for t, mk, _w in ev]},
                    detail=(f"семейство {title} [{cat}]: уверенность {conf} "
                            f"({score} доказательств) — {proof}. "
                            f"База: {threatdb.describe(key)[:160]}")))
            for label, mark in c2_hits:
                out.append(Finding(
                    module=m, kind='c2', target=p, name=name, risk='medium', action='report',
                    extra={'label': label, 'mark': mark},
                    detail=f"C2-инфраструктура: {label} в содержимом ({mark[:60]}) — "
                           f"проверьте, ваш ли это сервис (webhook/туннель бывает и у "
                           f"легитимной автоматизации)"))
    return out
