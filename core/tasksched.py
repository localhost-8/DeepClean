import os
import re

from core import com
from core import winapi

NT = winapi.NT


class TaskAuditError(Exception):
    """Ошибка аудита планировщика заданий (недоступен COM/Task Scheduler).

    Возбуждается _connect, когда COM не инициализирован или создать
    'Schedule.Service' невозможно.
    """


def _connect():
    """Подключиться к службе планировщика заданий через COM Schedule.Service.

    При необходимости инициализирует COM (com.init) и выполняет Connect.
    Возвращает объект-обёртку сервиса; при недоступности COM возбуждает
    TaskAuditError.
    """
    if not com.available and not com.init():
        raise TaskAuditError('COM unavailable')
    svc = com.create_object('Schedule.Service')
    svc.call('Connect')
    return svc


def _walk_folders(folder, path='\\'):
    """Рекурсивно обойти папки планировщика заданий (генератор).

    Yield-ит пары (путь, папка), начиная с корня '\\'; подпапки берутся через
    GetFolders(0). Ошибки COM на отдельных ветках изолируются — обход
    продолжается по остальным папкам.
    """
    yield path, folder
    try:
        subs = folder.call('GetFolders', 0)
        for sub in subs.iter():
            sub_path = sub.get('Path')
            if sub_path:
                yield from _walk_folders(sub, sub_path)
    except com.ComError:
        pass


def _task_record(task):
    """Извлечь описание задачи: имя, путь, состояние, флаг и XML.

    Каждое свойство читается в отдельном try, чтобы отказ COM на одном
    поле не ломал запись (подставляются '?'/0/True/''). Возвращает словарь
    с ключами name, path, state, enabled, xml.
    """
    try:
        name = task.get('Name')
    except com.ComError:
        name = '?'
    try:
        path = task.get('Path')
    except com.ComError:
        path = '?'
    try:
        state = task.get('State')
    except com.ComError:
        state = 0
    try:
        enabled = task.get('Enabled')
    except com.ComError:
        enabled = True
    xml = ''
    try:
        xml = task.get('Xml') or ''
    except com.ComError:
        xml = ''
    return {'name': name, 'path': path, 'state': state, 'enabled': enabled, 'xml': xml}


def audit_tasks():
    """Аудит всех задач планировщика, включая скрытые.

    Обходит дерево папок; для каждой папки сравниваются видимые задачи
    GetTasks(0) с полным списком GetTasks(1) — задачи, отсутствующие в
    видимом наборе, помечаются rec['hidden']=True и попадают в отдельный
    список. Возвращает пару (все задачи, скрытые); на не-Windows — ([], []).
    """
    if not NT:
        return [], []
    svc = _connect()
    root = svc.call('GetFolder', '\\')
    tasks = []
    hidden = []
    for path, folder in _walk_folders(root):
        # v3.8.6: скрытость определяется по ПУТИ задачи (Path — уникальный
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
        try:
            all_tasks = folder.call('GetTasks', 1).iter()
        except com.ComError:
            continue
        for t in all_tasks:
            rec = _task_record(t)
            rec['folder'] = path
            tasks.append(rec)
            if rec['path'] != '?' and rec['path'] not in visible:
                rec['hidden'] = True
                hidden.append(rec)
    return tasks, hidden


def _actions_from_xml(xml):
    """Извлечь команды-действия задачи из её XML-описания.

    Ищет все теги <Command>...</Command> регуляркой; пробелы внутри
    нормализуются. Возвращает список строк-команд (может быть пустым).
    """
    cmds = []
    for m in re.finditer(r'<Command>(.*?)</Command>', xml, re.S):
        cmds.append(re.sub(r'\s+', ' ', m.group(1)).strip())
    return cmds


def delete_task(task_path):
    """Удалить задачу планировщика по её полному пути через COM.

    Разбивает путь на имя задачи и папку, получает папку через GetFolder
    и вызывает DeleteTask. Возвращает True при успехе (ошибки COM
    всплывают как ComError), False — на не-Windows.
    """
    if not NT:
        return False
    svc = _connect()
    name = task_path.rstrip('\\').split('\\')[-1]
    folder_path = task_path.rstrip('\\')[: -len(name)].rstrip('\\')
    if not folder_path:
        folder_path = '\\'
    folder = svc.call('GetFolder', folder_path)
    folder.call('DeleteTask', name)
    return True


def save_task_xml(task_path, xml, dest_dir):
    """Сохранить XML задачи в файл для бэкапа перед удалением.

    Имя файла строится заменой недопустимых символов пути на '_'; каталог
    dest_dir создаётся при отсутствии. Возвращает путь к записанному файлу.
    """
    os.makedirs(dest_dir, exist_ok=True)
    fn = re.sub(r'[^A-Za-z0-9_.-]+', '_', task_path) + '.xml'
    dest = os.path.join(dest_dir, fn)
    with open(dest, 'w', encoding='utf-8') as f:
        f.write(xml)
    return dest


def suspicious_task(rec, temp_dirs=()):
    """Проверить задачу на признаки маскировки под временную папку.

    Подозрительны команды, содержащие '\\temp\\', запускаемые из
    AppData\\Local\\Temp, 'cmd /c ... temp' или начинающиеся с одного из
    temp_dirs. Возвращает (True, команда) при совпадении, иначе
    (False, первая команда или '').
    """
    cmds = _actions_from_xml(rec.get('xml', ''))
    for c in cmds:
        low = c.lower()
        if '\\temp\\' in low or '\\appdata\\local\\temp\\' in low or low.startswith('cmd /c') and 'temp' in low:
            return True, c
        for t in temp_dirs:
            if t and c.lower().startswith(str(t).lower()):
                return True, c
    return False, (cmds[0] if cmds else '')


def wmi_subscriptions_audit():
    """Аудит WMI-подписок (персистентность) в root\\subscription.

    Через COM-моникер winmgmts выполняет SELECT по классам EventFilter,
    *EventConsumer и FilterToConsumerBinding; свойства (Query,
    CommandLineTemplate, ScriptText и т.д.) обрезаются до 400 символов.
    Возвращает список записей с классом и параметрами; ошибки по классам
    изолируются, на не-Windows — [].
    """
    if not NT:
        return []
    out = []
    svc = com.get_object('winmgmts:{impersonationLevel=impersonate}!root\\\\subscription')
    for cls in ('__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer',
                'LogFileEventConsumer', 'NTEventLogEventConsumer', 'SMTPEventConsumer',
                '__FilterToConsumerBinding'):
        try:
            res = svc.call('ExecQuery', f'SELECT * FROM {cls}')
            for item in res.iter():
                rec = {'class': cls, 'name': '', 'host': ''}
                for prop in ('Name', 'EventNamespace', 'Query', 'CommandLineTemplate', 'ScriptText',
                             'Filename', 'Consumer', 'Filter'):
                    try:
                        v = item.get(prop)
                    except com.ComError:
                        v = None
                    if v:
                        rec[prop] = str(v)[:400]
                out.append(rec)
        except com.ComError:
            continue
    return out


def wmi_delete(item_path_class, ident):
    """Удалить объект WMI-подписки по классу и имени через Delete_.

    Выполняет SELECT ... WHERE Name = '<ident>' и вызывает Delete_ первого
    найденного объекта. Возвращает True при удалении, False — если объект
    не найден или ОС не Windows.
    """
    if not NT:
        return False
    svc = com.get_object('winmgmts:{impersonationLevel=impersonate}!root\\\\subscription')
    res = svc.call('ExecQuery', f"SELECT * FROM {item_path_class} WHERE Name = '{ident}'")
    for item in res.iter():
        item.call('Delete_')
        return True
    return False
