import os
import time

from core import fs, scanutil, winapi, winregapi
from core.consts import REG_TRACES
from core.model import Finding
from modules.util import lnk_targets, path_exists_expanded, rot13

NT = winapi.NT


def _missing_reg_values(app, key, only_missing=True, wow64=0, max_values=20000):
    """Собрать значения ключа реестра, ссылающиеся на несуществующие пути.

    При only_missing проверяется существование файла из данных (или
    имени) значения; битые записи возвращаются кортежами
    (name, vtype, data). Ограничение max_values страхует от огромных
    ключей; ошибки доступа дают пустой список.
    """
    out = []
    if not NT:
        return out
    try:
        vals = winregapi.enum_values(key, wow64)
    except Exception:
        return out
    for name, vtype, data in vals[:max_values]:
        if only_missing:
            target = data if isinstance(data, str) and data.strip() else name
            if isinstance(data, str) and data.strip():
                if path_exists_expanded(data):
                    continue
            elif isinstance(name, str) and name.strip():
                if path_exists_expanded(name):
                    continue
            else:
                continue
        out.append((name, vtype, data))
    return out


def scan_muicache(app):
    """Найти битые записи MuiCache и вернуть Finding (M14).

    Значения, чьи пути не существуют, помечаются delete — кэш имён
    программ Explorer безопасно пересоздаётся.
    """
    key = REG_TRACES['muicache']
    out = []
    for name, vtype, data in _missing_reg_values(app, key):
        label = data if isinstance(data, str) and data.strip() else name
        out.append(Finding(module='M14', kind='reg_value', target=key, name=name, risk='low', action='delete',
                           extra={'reg': {'key': key, 'name': name, 'wow64': 0}},
                           detail=f'MuiCache: битая ссылка на {label[:90]}'))
    return out


def scan_userassist_bam(app):
    """Найти счётчики запусков несуществующих программ (M15).

    UserAssist: значения Count декодируются из rot13 и битые записи
    помечаются delete. BAM/DAM (под админом): следы запусков по SID,
    ссылки на отсутствующие файлы удаляются. SequenceNumber
    пропускается.
    """
    out = []
    if NT:
        base = REG_TRACES['userassist']
        for guid in (winregapi.enum_keys(base) or []):
            cnt = f'{base}\\{guid}\\Count'
            for name, vtype, data in _missing_reg_values(app, cnt):
                decoded = rot13(name) if name and not os.path.basename(name).endswith('.exe') else name
                exe = decoded.split('\\')[-1] if decoded else name
                out.append(Finding(module='M15', kind='reg_value', target=cnt, name=name, risk='low',
                                   action='delete', extra={'reg': {'key': cnt, 'name': name, 'wow64': 0}},
                                   detail=f'UserAssist: счётчик запусков несуществующего {exe[:70]}'))
    if NT and app.admin:
        for bam_key in (REG_TRACES['bam'], REG_TRACES['dam']):
            for sid in (winregapi.enum_keys(bam_key) or []):
                sk = f'{bam_key}\\{sid}'
                for name, vtype, data in winregapi.enum_values(sk) or []:
                    if not name or name.lower() in ('sequencenumber',):
                        continue
                    if path_exists_expanded(name):
                        continue
                    out.append(Finding(module='M15', kind='reg_value', target=sk, name=name, risk='low',
                                       action='delete', extra={'reg': {'key': sk, 'name': name, 'wow64': 0}},
                                       detail=f'BAM/DAM: след запуска несуществующего {name[:80]}'))
    return out


def scan_featureusage(app):
    """Найти следы использования функций Explorer и вернуть Finding (M16).

    AppSwitched и JumpView: битые ссылки помечаются delete; на уровне
    очистки 3+ дополнительно предлагается удаление BagMRU (кэш настроек
    папок, будет перестроен).
    """
    out = []
    for short, key in (('appswitched', REG_TRACES['appswitched']), ('jumpview', REG_TRACES['jumpview'])):
        for name, vtype, data in _missing_reg_values(app, key):
            out.append(Finding(module='M16', kind='reg_value', target=key, name=name, risk='low', action='delete',
                               extra={'reg': {'key': key, 'name': name, 'wow64': 0}},
                               detail=f'FeatureUsage/{short}: {name[:80]}'))
    if app.level >= 3 and NT:
        out.append(Finding(module='M16', kind='reg_key', target=REG_TRACES['bagmru'], name='BagMRU', risk='medium',
                           action='delete', extra={'reg': {'key': REG_TRACES['bagmru'], 'wow64': 0}},
                           detail='кэш настроек папок Explorer (будет перестроен)'))
    return out


def scan_recent_jumplinks(app):
    """Найти битые ярлыки и устаревшие списки переходов (M17).

    .lnk в Recent без существующей цели помечаются delete;
    *.automaticdestinations-ms/customdestinations-ms старше
    compression_age_days удаляются как устаревшие следы активности.
    """
    out = []
    for prof in app.expander.profile_paths():
        recent = os.path.join(prof, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Recent')
        if not os.path.isdir(fs.long_path(recent)):
            continue
        broken = []
        try:
            for e in os.scandir(fs.long_path(recent)):
                if not e.is_file(follow_symlinks=False):
                    continue
                p = os.path.join(recent, e.name)
                if e.name.lower().endswith('.lnk'):
                    try:
                        with open(fs.long_path(p), 'rb') as fh:
                            data = fh.read(4096)
                    except OSError:
                        continue
                    targets = [t for t in lnk_targets(data) if t.lower().endswith('.exe')]
                    if targets and not any(path_exists_expanded(t) for t in targets):
                        out.append(Finding(module='M17', kind='file', target=p, name=e.name, size=fs.fsize(p),
                                           risk='low', action='delete', detail='битый ярлык (цель удалена)'))
                elif e.name.lower().endswith(('.automaticdestinations-ms', '.customdestinations-ms')):
                    age_days = (time.time() - fs.file_mtime(p)) / 86400
                    if age_days > app.settings.get('compression_age_days', 90):
                        out.append(Finding(module='M17', kind='file', target=p, name=e.name, size=fs.fsize(p),
                                           risk='medium', action='delete',
                                           detail=f'списки переходов старше {int(age_days)} дней'))
        except OSError:
            continue
    return out


def scan_pinned_orphans(app):
    """Найти закреплённые ярлыки без цели и вернуть Finding (M18).

    Проверяются TaskBar/StartMenu (User Pinned) и меню «Пуск» каждого
    профиля; .lnk, чьи exe-цели отсутствуют, помечаются delete.
    """
    out = []
    for prof in app.expander.profile_paths():
        for sub in (os.path.join('AppData', 'Roaming', 'Microsoft', 'Internet Explorer', 'Quick Launch',
                                 'User Pinned', 'TaskBar'),
                    os.path.join('AppData', 'Roaming', 'Microsoft', 'Internet Explorer', 'Quick Launch',
                                 'User Pinned', 'StartMenu'),
                    os.path.join('AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs')):
            base = os.path.join(prof, *sub.split('\\'))
            if not os.path.isdir(fs.long_path(base)):
                continue
            try:
                for e in os.scandir(fs.long_path(base)):
                    if not e.is_file(follow_symlinks=False) or not e.name.lower().endswith('.lnk'):
                        continue
                    p = os.path.join(base, e.name)
                    try:
                        with open(fs.long_path(p), 'rb') as fh:
                            data = fh.read(4096)
                    except OSError:
                        continue
                    targets = [t for t in lnk_targets(data) if t.lower().endswith('.exe')]
                    if targets and not any(path_exists_expanded(t) for t in targets):
                        out.append(Finding(module='M18', kind='file', target=p, name=e.name, size=fs.fsize(p),
                                           risk='medium', action='delete', detail='закреплённый ярлык без цели'))
            except OSError:
                continue
    return out


def scan_notifications_db(app):
    """Найти базы и файлы уведомлений к очистке (M19).

    Помечаются wpndatabase.db, файлы старше 14 дней или крупнее 1 МиБ;
    удаления помечены extra['pending'] — возможно, потребуют
    перезагрузки, база пересоздаётся системой.
    v3.7: в пользовательском режиме wpndatabase.db не предлагается к
    удалению — база всегда открыта службой уведомлений, и попытка в
    режиме без прав стабильно падала (0/1 в логах 3.6); вместо неё —
    отчёт с готовой командой. Остальные файлы чистятся как раньше.
    """
    out = []
    for prof in app.expander.profile_paths():
        base = os.path.join(prof, 'AppData', 'Local', 'Microsoft', 'Windows', 'Notifications')
        if not os.path.isdir(fs.long_path(base)):
            continue
        try:
            for e in os.scandir(fs.long_path(base)):
                if not e.is_file(follow_symlinks=False):
                    continue
                p = os.path.join(base, e.name)
                sz = fs.fsize(p)
                if sz < 65536 and e.name.lower() != 'wpndatabase.db':
                    continue
                age = (time.time() - fs.file_mtime(p)) / 86400
                if e.name.lower() == 'wpndatabase.db':
                    if getattr(app, 'admin', False):
                        out.append(Finding(module='M19', kind='file', target=p, name=e.name, size=sz,
                                           risk='medium', action='delete', extra={'pending': True},
                                           detail='база уведомлений (будет пересоздана; служба уведомлений '
                                                  'останавливается на время удаления и запускается снова)'))
                    else:
                        out.append(Finding(module='M19', kind='file', target=p, name=e.name, size=sz,
                                           risk='low', action='report',
                                           detail='база уведомлений заблокирована службой в пользовательском '
                                                  'режиме — запустите от имени администратора (удаление с '
                                                  'остановкой WpnService)'))
                elif age > 14 or sz > 2**20:
                    out.append(Finding(module='M19', kind='file', target=p, name=e.name, size=sz, risk='medium',
                                       action='delete', extra={'pending': True},
                                       detail='файлы уведомлений (будут пересозданы; возможно удаление после перезагрузки)'))
        except OSError:
            continue
    return out


def clean_notifications(app, findings):
    """Очистка M19 (v3.7): остановить службу уведомлений, удалить, запустить.

    Права администратора: WpnService останавливается (освобождает
    wpndatabase.db), файлы удаляются через движок, служба запускается
    снова — уведомления продолжают работать. Без прав выполняются только
    незаблокированные файлы (база остаётся — см. scan_notifications_db).
    Возвращает ActionResult.
    """
    from core.model import ActionResult
    from core import svcapi
    r = ActionResult(module='M19', name='База уведомлений wpndatabase.db')
    r.started = time.time()
    files = [f for f in findings if getattr(f, 'action', '') == 'delete']
    r.total = len(files)
    stopped = False
    if app.admin and NT and files and not app.dry_run:
        try:
            stopped = svcapi.stop_service('WpnService', timeout=15)
            if stopped:
                time.sleep(1.0)  # дать службе закрыть дескрипторы базы
        except Exception:
            stopped = False
    try:
        for f in files:
            if app.stop_event.is_set():
                r.errors.append('interrupted')
                break
            try:
                st = app.engine.execute(f)
                status = st.get('status', 'done')
                if status in ('done', 'dry'):
                    r.done += 1
                elif status == 'pending':
                    r.done += 1
                    r.pending += 1
                elif status in ('skipped', 'self-protected'):
                    r.skipped += 1
                else:
                    r.failed += 1
                r.freed += st.get('freed', 0)
            except Exception as e:
                r.failed += 1
                r.errors.append(f'{f.target}: {e}')
    finally:
        if stopped:
            try:
                svcapi.start_service('WpnService', timeout=15)
            except Exception:
                r.errors.append('WpnService не запущена обратно — запустите вручную '
                                '(services.msc) или перезагрузите компьютер')
    r.finished = time.time()
    return r
