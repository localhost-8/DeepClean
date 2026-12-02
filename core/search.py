"""Умная система поиска DeepClean.

Единый каталог категорий (временные файлы, кэши всех типов, дубликаты, пустые
папки, старые логи/дампы/обновления/установщики, кэши разработчиков/браузеров/
игр/мессенджеров/медиаплееров/офиса/графики/IDE/компиляторов/пакетных
менеджеров/контейнеров/VM/VPN/антивирусов/системных компонентов, инвентаризация
профилей/драйверов/сертификатов/учёток и т.д.). Категория отображается на
модули реестра; поиск выполняется в режиме анализа (без изменений), результат
агрегируется по категориям, поддержан экспорт в JSON.

CLI: python DeepClean.py --search temp,caches,duplicates [--out report.json]
"""

import time

from core.model import human_size
from core.scanner import scan_modules_async

CATEGORIES = (
    {'slug': 'temp', 'title': 'Временные файлы', 'mods': ('M01', 'M02', 'M57'),
     'aliases': ('временные', 'временные-файлы', 'tmp', 'temp-files')},
    {'slug': 'caches', 'title': 'Все кэши (браузеры/GPU/dev/системные/игры)',
     'mods': ('M20', 'M21', 'M24', 'M26', 'M71', 'M77', 'M10'),
     'aliases': ('кэши', 'кэш', 'caches', 'все-кэши')},
    {'slug': 'recycle-bin', 'title': 'Корзина', 'mods': ('M03',), 'aliases': ('корзина', 'bin')},
    {'slug': 'old-backups', 'title': 'Старые бэкапы и Windows.old', 'mods': ('M04', 'M27'),
     'aliases': ('бэкапы', 'backups', 'windows-old')},
    {'slug': 'vss', 'title': 'Старые теневые копии (VSS)', 'mods': ('M05',),
     'aliases': ('теневые', 'shadows', 'точки-восстановления')},
    {'slug': 'system-caches', 'title': 'Кэши системных компонентов', 'mods': ('M06', 'M07', 'M23', 'M24', 'M10'),
     'aliases': ('системные-кэши', 'system-cache', 'кэши-системных-компонентов')},
    {'slug': 'delivery', 'title': 'Кэш оптимизации доставки', 'mods': ('M06',), 'aliases': ('do', 'delivery')},
    {'slug': 'winsxs', 'title': 'WinSxS (хранилище компонентов)', 'mods': ('M07',), 'aliases': ('winsxs',)},
    {'slug': 'msi', 'title': 'Остатки MSI/MSP и установщиков', 'mods': ('M08', 'M09'),
     'aliases': ('msi', 'установщики-остатки', 'installer-temp')},
    {'slug': 'thumbnails', 'title': 'Кэш изображений (эскизы/иконки)', 'mods': ('M10',),
     'aliases': ('изображения', 'эскизы', 'иконки', 'image-cache', 'иконки-кэш')},
    {'slug': 'wer', 'title': 'Отчёты об ошибках и дампы (WER)', 'mods': ('M11',),
     'aliases': ('wer', 'крашдампы-системы')},
    {'slug': 'event-logs', 'title': 'Журналы событий', 'mods': ('M12',), 'aliases': ('журналы', 'events')},
    {'slug': 'telemetry', 'title': 'Телеметрия', 'mods': ('M13',), 'aliases': ('телеметрия', 'diagtrack')},
    {'slug': 'traces', 'title': 'Следы активности (MuiCache/UserAssist/Recent/…)',
     'mods': ('M14', 'M15', 'M16', 'M17', 'M18', 'M19', 'M53'),
     'aliases': ('следы', 'муикэш', 'recent', 'userassist', 'bam', 'prefetch', 'histories')},
    {'slug': 'muicache', 'title': 'MuiCache', 'mods': ('M14',), 'aliases': ('muicache',)},
    {'slug': 'recent', 'title': 'Recent и списки переходов', 'mods': ('M17',),
     'aliases': ('недавние', 'jumplists', 'jump-lists')},
    {'slug': 'web-caches', 'title': 'Веб-кэши и мусорные сегменты (Cache/GPUCache/…)',
     'mods': ('M20', 'M77'), 'aliases': ('веб-кэши', 'webcache')},
    {'slug': 'gpu-cache', 'title': 'Кэш GPU (GPUCache/DawnCache)', 'mods': ('M21', 'M20'),
     'aliases': ('gpu', 'gpucache', 'dawncache')},
    {'slug': 'shader', 'title': 'Кэши шейдеров (NVIDIA/AMD/Intel)', 'mods': ('M21',),
     'aliases': ('шейдеры', 'shaders', 'shader-cache')},
    {'slug': 'code-cache', 'title': 'Code Cache браузеров', 'mods': ('M20', 'M77'),
     'aliases': ('code-cache', 'кк')},
    {'slug': 'service-worker', 'title': 'Service Worker / CacheStorage', 'mods': ('M20', 'M77'),
     'aliases': ('service-worker', 'cachestorage')},
    {'slug': 'crashpad', 'title': 'Crashpad и краш-отчёты', 'mods': ('M20', 'M77', 'M11'),
     'aliases': ('crashpad', 'краш-отчёты')},
    {'slug': 'orphan-data', 'title': 'Осиротевшие данные приложений', 'mods': ('M22',),
     'aliases': ('осиротевшие', 'orphan')},
    {'slug': 'certificates', 'title': 'Сертификаты (кэш + инвентаризация)', 'mods': ('M23', 'M81'),
     'aliases': ('сертификаты', 'certs')},
    {'slug': 'fonts', 'title': 'Кэш шрифтов', 'mods': ('M24',), 'aliases': ('шрифты', 'fonts')},
    {'slug': 'dns', 'title': 'DNS/ARP/NetBIOS и маршруты', 'mods': ('M25', 'M60'),
     'aliases': ('днс', 'dns', 'сеть-чистка')},
    {'slug': 'dev', 'title': 'Кэши разработчика (все)', 'mods': ('M26', 'M71'),
     'aliases': ('разработчик', 'dev', 'developer', 'кэши-разработчика', 'кэши-разработчиков')},
    {'slug': 'nodejs', 'title': 'Node.js / npm / yarn', 'mods': ('M26',), 'aliases': ('node', 'npm', 'yarn')},
    {'slug': 'pip', 'title': 'pip / Python / conda', 'mods': ('M26', 'M72'),
     'aliases': ('питон', 'python', 'pip', 'conda')},
    {'slug': 'java', 'title': 'Java (JRE/JDK)', 'mods': ('M26', 'M72'), 'aliases': ('java', 'jdk', 'jre')},
    {'slug': 'dotnet', 'title': '.NET / NuGet', 'mods': ('M26', 'M72'), 'aliases': ('net', 'nuget', 'dotnet')},
    {'slug': 'docker', 'title': 'Docker / контейнеры', 'mods': ('M26',),
     'aliases': ('докер', 'containers', 'кэши-контейнеров', 'контейнеры')},
    {'slug': 'gradle', 'title': 'Gradle / Maven', 'mods': ('M26',), 'aliases': ('gradle', 'maven')},
    {'slug': 'cargo', 'title': 'Cargo (Rust)', 'mods': ('M26',), 'aliases': ('cargo', 'rust')},
    {'slug': 'go', 'title': 'Go (модули и сборка)', 'mods': ('M26',), 'aliases': ('go', 'golang')},
    {'slug': 'compilers', 'title': 'Компиляторы и сборка', 'mods': ('M26', 'M71'),
     'aliases': ('компиляторы', 'compilers', 'кэши-компиляторов')},
    {'slug': 'package-managers', 'title': 'Пакетные менеджеры', 'mods': ('M26',),
     'aliases': ('пакеты', 'packages', 'pipx', 'poetry', 'кэши-пакетных-менеджеров')},
    {'slug': 'updaters', 'title': 'Остатки обновлений программ', 'mods': ('M27',),
     'aliases': ('обновления-остатки', 'updater')},
    {'slug': 'old-updates', 'title': 'Старые обновления', 'mods': ('M27', 'M72'),
     'aliases': ('старые-обновления', 'updates')},
    {'slug': 'old-installers', 'title': 'Старые установщики и пакеты', 'mods': ('M08', 'M09', 'M72'),
     'aliases': ('старые-установщики', 'installers')},
    {'slug': 'old-logs', 'title': 'Старые логи', 'mods': ('M70', 'M12', 'M71'),
     'aliases': ('старые-логи', 'logs')},
    {'slug': 'old-dumps', 'title': 'Старые дампы', 'mods': ('M11', 'M70'),
     'aliases': ('старые-дампы', 'dumps')},
    {'slug': 'security', 'title': 'Безопасность (ПУП/защита/CVE)', 'mods': ('M28', 'M69', 'M76', 'M52'),
     'aliases': ('безопасность', 'security')},
    {'slug': 'tasks', 'title': 'Задачи планировщика', 'mods': ('M29',), 'aliases': ('задачи', 'tasks')},
    {'slug': 'wmi', 'title': 'WMI-подписки', 'mods': ('M30',), 'aliases': ('wmi',)},
    {'slug': 'profiles', 'title': 'Профили пользователей', 'mods': ('M31', 'M81'),
     'aliases': ('профили', 'users', 'активные-профили', 'старые-профили')},
    {'slug': 'user-data', 'title': 'Пользовательские данные', 'mods': ('M81',),
     'aliases': ('пользовательские-данные', 'userdata')},
    {'slug': 'autorun', 'title': 'Автозагрузка', 'mods': ('M32', 'M50'),
     'aliases': ('автозагрузка', 'autorun', 'startup')},
    {'slug': 'services', 'title': 'Службы', 'mods': ('M33',), 'aliases': ('службы', 'services')},
    {'slug': 'compression', 'title': 'Сжатие (LZX/CompactOS)', 'mods': ('M34', 'M35'),
     'aliases': ('сжатие', 'compress')},
    {'slug': 'uwp', 'title': 'UWP/bloatware и Store', 'mods': ('M36', 'M37', 'M38'),
     'aliases': ('uwp', 'store', 'appx')},
    {'slug': 'uninstall', 'title': 'Установленные программы', 'mods': ('M39', 'M81'),
     'aliases': ('деинсталляция', 'uninstall', 'программы')},
    {'slug': 'versions', 'title': 'Старые/дубли версий', 'mods': ('M40', 'M72'),
     'aliases': ('версии', 'versions')},
    {'slug': 'webview2', 'title': 'WebView2 / Electron / Chromium', 'mods': ('M41', 'M26', 'M71'),
     'aliases': ('webview', 'electron', 'chromium')},
    {'slug': 'drivers', 'title': 'Драйверы (дубли/инвентаризация)', 'mods': ('M42', 'M81'),
     'aliases': ('драйверы', 'drivers')},
    {'slug': 'duplicates', 'title': 'Дубликаты файлов', 'mods': ('M43',),
     'aliases': ('дубликаты', 'дубли', 'dupes', 'duplicates', 'дубликаты-файлов', 'похожие')},
    {'slug': 'memory', 'title': 'Память и процессы-зомби', 'mods': ('M44',), 'aliases': ('память', 'memory')},
    {'slug': 'diagnostics', 'title': 'Диагностика (драйверы/диски/фризы)', 'mods': ('M45',),
     'aliases': ('диагностика', 'diag')},
    {'slug': 'edge', 'title': 'Edge и веб-мусор', 'mods': ('M46', 'M77', 'M47'),
     'aliases': ('edge', 'эдж')},
    {'slug': 'edge-updates', 'title': 'Старые обновления Edge', 'mods': ('M46', 'M27'),
     'aliases': ('edge-update', 'обновления-edge')},
    {'slug': 'extensions', 'title': 'Расширения и хэш-кэши браузеров', 'mods': ('M47',),
     'aliases': ('расширения', 'extensions')},
    {'slug': 'browsers', 'title': 'Кэши браузеров (без потери данных)', 'mods': ('M77', 'M47', 'M46'),
     'aliases': ('браузеры', 'browsers', 'chrome', 'firefox', 'кэши-браузеров')},
    {'slug': 'large-files', 'title': 'Крупные файлы и битые ярлыки', 'mods': ('M48',),
     'aliases': ('крупные-файлы', 'large')},
    {'slug': 'heavy-apps', 'title': 'Тяжёлые программы', 'mods': ('M49', 'M80'),
     'aliases': ('тяжёлые', 'heavy')},
    {'slug': 'apps', 'title': 'Анализ приложений (место/кэши/версии/подписи)', 'mods': ('M80', 'M39', 'M49'),
     'aliases': ('приложения', 'apps', 'подписи', 'цифровые-подписи', 'издатели')},
    {'slug': 'background', 'title': 'Фоновые режимы и обновляторы', 'mods': ('M50',),
     'aliases': ('фон', 'background')},
    {'slug': 'ghost-devices', 'title': 'Устройства-призраки', 'mods': ('M51',),
     'aliases': ('призраки', 'ghosts')},
    {'slug': 'protection', 'title': 'Защита: hosts/файрвол/политики', 'mods': ('M52', 'M69'),
     'aliases': ('защита', 'firewall')},
    {'slug': 'hash-traces', 'title': 'Хэш-следы (Prefetch/Amcache)', 'mods': ('M53',),
     'aliases': ('prefetch', 'amcache')},
    {'slug': 'oem', 'title': 'OEM и сторонний мусор', 'mods': ('M54',), 'aliases': ('oem', 'bloat')},
    {'slug': 'accounts', 'title': 'Учётные записи и гости', 'mods': ('M55', 'M81'),
     'aliases': ('учётки', 'учётные', 'accounts', 'guests', 'учётные-записи', 'учетки')},
    {'slug': 'guard', 'title': 'Гвардия: шифровальщики и стилеры', 'mods': ('M56', 'M64'),
     'aliases': ('гвардия', 'ransom', 'шифровальщики')},
    {'slug': 'deep-junk', 'title': 'Глубокий поиск мусора', 'mods': ('M57',),
     'aliases': ('глубокий', 'deep')},
    {'slug': 'empty-folders', 'title': 'Пустые папки', 'mods': ('M57',),
     'aliases': ('пустые', 'пустые-папки', 'empty', 'пустые-папки-каталоги')},
    {'slug': 'temp-downloads', 'title': 'Временные загрузки (.crdownload/.part)', 'mods': ('M57',),
     'aliases': ('загрузки', 'downloads-temp')},
    {'slug': 'hosts', 'title': 'Hosts: глубокая проверка', 'mods': ('M58',), 'aliases': ('hosts', 'хостс')},
    {'slug': 'ports', 'title': 'Открытые порты и соединения', 'mods': ('M59', 'M79'),
     'aliases': ('порты', 'ports', 'соединения', 'входящие-соединения', 'исходящие-соединения',
                 'прослушивающие-порты', 'листенеры')},
    {'slug': 'net', 'title': 'Анализ сети (полный)', 'mods': ('M79', 'M59', 'M60', 'M58'),
     'aliases': ('сеть', 'network', 'netanalysis', 'анализ-сети', 'умный-анализ-сети')},
    {'slug': 'persistence', 'title': 'Персистентность (IFEO/Winlogon/LSA)', 'mods': ('M61',),
     'aliases': ('персистентность', 'ifeo')},
    {'slug': 'droppers', 'title': 'Дропперы (Active Setup/COM)', 'mods': ('M62',), 'aliases': ('дропперы',)},
    {'slug': 'time-bombs', 'title': 'Логические бомбы и дорманты', 'mods': ('M63',),
     'aliases': ('бомбы', 'dormant')},
    {'slug': 'stealers', 'title': 'Стилеры: артефакты эксфильтрации', 'mods': ('M64',),
     'aliases': ('стилеры', 'stealer')},
    {'slug': 'masquerade', 'title': 'Маскарад (svchost вне системы)', 'mods': ('M65',),
     'aliases': ('маскарад', 'masquerade')},
    {'slug': 'rootkits', 'title': 'Индикаторы руткитов', 'mods': ('M66',), 'aliases': ('руткиты', 'rootkit')},
    {'slug': 'ads', 'title': 'Альтернативные потоки NTFS', 'mods': ('M67',), 'aliases': ('ads', 'потоки')},
    {'slug': 'hijack', 'title': 'Хиджаки браузера и политик', 'mods': ('M68',), 'aliases': ('хиджак', 'hijack')},
    {'slug': 'error-logs', 'title': 'Журналы ошибок и следы сбоев', 'mods': ('M70',),
     'aliases': ('ошибки', 'errors')},
    {'slug': 'env', 'title': 'Ошибки конфигурации (PATH/App Paths)', 'mods': ('M78',),
     'aliases': ('конфигурация', 'env', 'path')},
    {'slug': 'tech-caches', 'title': 'Технологический мусор (100+ кэшей)', 'mods': ('M71',),
     'aliases': ('tech', 'технологический')},
    {'slug': 'office', 'title': 'Кэши офисных программ', 'mods': ('M71',),
     'aliases': ('офис', 'office', 'libreoffice', 'teams', 'кэши-офисных-программ')},
    {'slug': 'media-players', 'title': 'Кэши медиаплееров', 'mods': ('M71',),
     'aliases': ('медиа', 'плееры', 'vlc', 'media', 'кэши-медиаплееров', 'кэши-медиа-плееров')},
    {'slug': 'graphics', 'title': 'Кэши графических редакторов', 'mods': ('M71',),
     'aliases': ('графика', 'graphics', 'adobe', 'gimp', 'кэши-графических-редакторов')},
    {'slug': 'ide', 'title': 'Кэши IDE (VS Code/JetBrains/VS)', 'mods': ('M71',),
     'aliases': ('ide', 'vscode', 'jetbrains', 'кэши-ide')},
    {'slug': 'visual-studio', 'title': 'Visual Studio', 'mods': ('M71', 'M72'),
     'aliases': ('vs', 'visualstudio')},
    {'slug': 'games', 'title': 'Кэши игр (Steam/Epic/GOG/Ubisoft)', 'mods': ('M71',),
     'aliases': ('игры', 'games', 'steam', 'кэши-игр')},
    {'slug': 'steam', 'title': 'Steam', 'mods': ('M71',), 'aliases': ('стим',)},
    {'slug': 'epic', 'title': 'Epic Games', 'mods': ('M71',), 'aliases': ('epicgames',)},
    {'slug': 'messengers', 'title': 'Кэши мессенджеров', 'mods': ('M71',),
     'aliases': ('мессенджеры', 'discord', 'slack', 'signal', 'zoom', 'кэши-мессенджеров')},
    {'slug': 'discord', 'title': 'Discord', 'mods': ('M71',), 'aliases': ('дискорд',)},
    {'slug': 'telegram', 'title': 'Telegram', 'mods': ('M71',), 'aliases': ('телеграм', 'tg')},
    {'slug': 'vms', 'title': 'Виртуальные машины (логи)', 'mods': ('M71',),
     'aliases': ('vm', 'virtualbox', 'vmware', 'кэши-виртуальных-машин', 'виртуальные-машины')},
    {'slug': 'vpn', 'title': 'VPN (логи/кэши)', 'mods': ('M71',), 'aliases': ('vpn', 'openvpn', 'кэши-vpn')},
    {'slug': 'antivirus', 'title': 'Антивирусы (только отчёт)', 'mods': ('M71',),
     'aliases': ('антивирус', 'av', 'avast', 'кэши-антивирусов')},
    {'slug': 'hidden-junk', 'title': 'Скрытые раздутые каталоги', 'mods': ('M74',),
     'aliases': ('скрытые', 'hidden')},
    {'slug': 'system-load', 'title': 'Нагрузка и рекомендации', 'mods': ('M75',),
     'aliases': ('нагрузка', 'load')},
    {'slug': 'cve', 'title': 'Аудит CVE/CWE', 'mods': ('M76',), 'aliases': ('cve', 'уязвимости')},
    {'slug': 'contents', 'title': 'Скан содержимого файлов', 'mods': ('M73',),
     'aliases': ('содержимое', 'contents')},
    {'slug': 'inventory', 'title': 'Инвентаризация (ОС/профили/сертификаты/учётки)',
     'mods': ('M81',),
     'aliases': ('инвентаризация', 'inventory', 'инвентарь', 'системные-компоненты',
                 'умная-система-инвентаризации')},
    {'slug': 'self-trace', 'title': 'Нулевой след: собственные артефакты DeepClean',
     'mods': ('M82',),
     'aliases': ('нулевой-след', 'self-trace', 'selftrace', 'следы-программы', 'без-следа')},
    {'slug': 'archives', 'title': 'Архивы изнутри (дубликаты/мусор/вложенные)',
     'mods': ('M83',),
     'aliases': ('архивы', 'archives', 'zip', 'внутри-архивов')},
    # v3.8.8: кросс-ОС остатки и асинхронный пробив по открытым базам
    {'slug': 'crossos', 'title': 'Кросс-ОС остатки: WSL/Linux/macOS/VM-образы',
     'mods': ('M93',),
     'aliases': ('кросс-ос', 'crossos', 'wsl', 'линукс', 'linux', 'macos', 'vm',
                 'образы-вм', 'чужие-тома', 'диск wsl')},
    {'slug': 'openbases', 'title': 'Пробив по открытым базам (MalwareBazaar/ThreatFox)',
     'mods': ('M94', 'M86'),
     'aliases': ('открытые-базы', 'пробив', 'malwarebazaar', 'threatfox',
                 'сетевая-проверка', 'пробив-файлов')},
)


def _norm(s):
    """Нормализовать токен категории для сравнения.

    Приводит к нижнему регистру, срезает ведущие дефисы, заменяет '_' и
    пробелы на '-', 'ё' на 'е'. Возвращает нормализованную строку.
    """
    return (str(s or '').strip().lower().lstrip('-').replace('_', '-')
            .replace(' ', '-').replace('ё', 'е'))


def category_by_token(token):
    """Найти категорию по токену: slug или любому алиасу RU/EN.

    Токен и ключи сравниваются после _norm, поэтому регистр, 'ё' и
    разделители не важны. Возвращает словарь категории либо None.
    """
    t = _norm(token)
    if not t:
        return None
    for cat in CATEGORIES:
        if _norm(cat['slug']) == t:
            return cat
        for a in cat.get('aliases', ()):
            if _norm(a) == t:
                return cat
    return None


def resolve_spec(spec):
    """Спецификация 'all' / 'temp,кэши,M43' → (категории, нераспознанные токены).

    Токен может быть slug-ом, алиасом (RU/EN) или ключом модуля (M43) — для
    модуля строится синтетическая категория.
    """
    from modules import MODULES, REGISTRY
    cats = []
    unknown = []
    seen = set()
    for part in str(spec).replace(';', ',').split(','):
        t = _norm(part)
        if not t:
            continue
        if t in ('all', 'все', '*'):
            for cat in CATEGORIES:
                if cat['slug'] not in seen:
                    seen.add(cat['slug'])
                    cats.append(cat)
            continue
        cat = category_by_token(t)
        if cat:
            if cat['slug'] not in seen:
                seen.add(cat['slug'])
                cats.append(cat)
            continue
        key = t.upper() if t.upper().startswith('M') else t
        if key in REGISTRY:
            slug = 'mod:' + key
            if slug not in seen:
                seen.add(slug)
                cats.append({'slug': slug, 'title': 'Модуль ' + key + ' — '
                             + REGISTRY[key]['name'], 'mods': (key,), 'aliases': ()})
            continue
        unknown.append(part.strip())
    if not cats and not unknown:
        unknown = [str(spec)]
    return cats, unknown


def run_search(app, spec, allow_highrisk=False):
    """Поиск по категориям: анализ без изменений, агрегация по категориям.

    Разбирает spec через resolve_spec, запускает только затребованные
    модули (admin/opt_in-фильтры как в полном скане) и возвращает отчёт
    с категориями, счётчиками, размерами, ошибками и временем elapsed.
    """
    cats, unknown = resolve_spec(spec)
    from modules import REGISTRY
    mod_keys = []
    seen = set()
    for cat in cats:
        for k in cat['mods']:
            if k in REGISTRY and k not in seen:
                seen.add(k)
                mod_keys.append(k)
    mods = []
    skipped_admin = []
    for k in mod_keys:
        m = REGISTRY[k]
        if m['admin'] and not app.admin:
            skipped_admin.append(k)
            continue
        if m['opt_in'] and not allow_highrisk:
            continue
        mods.append(m)
    t0 = time.time()
    findings_map, errors = scan_modules_async(app, mods) if mods else ({}, {})
    categories = []
    for cat in cats:
        items = []
        for k in cat['mods']:
            items.extend(findings_map.get(k, []))
        categories.append({
            'slug': cat['slug'], 'title': cat['title'], 'mods': list(cat['mods']),
            'count': len(items), 'size': sum(f.size for f in items),
            'findings': items,
        })
    return {
        'categories': categories,
        'errors': errors,
        'skipped_admin': skipped_admin,
        'unknown': unknown,
        'scanned_mods': [m['key'] for m in mods],
        'elapsed': round(time.time() - t0, 2),
    }


def print_search_report(app, result, top=8):
    """Напечатать человекочитаемый отчёт поиска по категориям в stdout.

    Показывает нераспознанные категории, модули без прав администратора,
    топ-findings каждой категории с пометками риска ('!' high, '*' medium),
    ошибки сканирования и итог (объекты, объём, время). Возвращает 0 как
    код успешного завершения CLI.
    """
    print('\n=== DeepClean: умный поиск ===')
    if result.get('unknown'):
        print('Нераспознанные категории (пропущены): ' + ', '.join(result['unknown']))
        print('Полный список: python DeepClean.py --search-list')
    if result.get('skipped_admin'):
        print('Пропущены модули, требующие администратора: ' + ', '.join(result['skipped_admin']))
    total = 0
    total_size = 0
    for cat in result['categories']:
        if not cat['count'] and not cat['size']:
            continue
        total += cat['count']
        total_size += cat['size']
        print(f"\n[{cat['slug']}] {cat['title']} — объектов: {cat['count']}, "
              f"размер: {human_size(cat['size'])} (модули: {', '.join(cat['mods'])})")
        for f in sorted(cat['findings'], key=lambda x: -x.size)[:top]:
            mark = '!' if f.risk == 'high' else ('*' if f.risk == 'medium' else ' ')
            size = (' ' + human_size(f.size)) if f.size else ''
            print(f'  {mark} {str(f.target)[-78:]}{size}')
            if f.detail:
                print(f'      {f.detail[:96]}')
    if result.get('errors'):
        print('\nОшибки сканирования: ' + ', '.join(f'{k}: {v[:60]}' for k, v in result['errors'].items()))
    print(f'\nИТОГО: {total} объектов, ~{human_size(total_size)} · время: {result.get("elapsed", 0)} c')
    print('Очистка найденного: python DeepClean.py --modules <ключи> --dry-run (затем --yes)')
    return 0


def export_json(result, path):
    """Экспортировать результат поиска в JSON-файл (UTF-8, indent=1).

    Сериализует метаданные запуска (время, модули, ошибки) и категории;
    в каждой категории не более 500 findings, чтобы ограничить размер отчёта.
    Возвращает путь к записанному файлу.
    """
    import json
    data = {
        'generated': time.strftime('%Y-%m-%d %H:%M:%S'),
        'scanned_mods': result.get('scanned_mods', []),
        'skipped_admin': result.get('skipped_admin', []),
        'errors': result.get('errors', {}),
        'categories': [
            {
                'slug': c['slug'], 'title': c['title'], 'mods': c['mods'],
                'count': c['count'], 'size': c['size'],
                'findings': [
                    {'module': f.module, 'kind': f.kind, 'target': f.target, 'name': f.name,
                     'size': f.size, 'count': f.count, 'risk': f.risk, 'action': f.action,
                     'detail': f.detail}
                    for f in c['findings'][:500]
                ],
            }
            for c in result['categories']
        ],
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    return path


def print_categories():
    """Напечатать справку по всем категориям умного поиска.

    Выводит таблицу 'slug — модули — описание' для CATEGORIES и подсказку
    про алиасы RU/EN и ключи модулей. Возвращает 0 (код успеха CLI).
    """
    print(f'Умный поиск DeepClean: {len(CATEGORIES)} категорий (+ любые ключи модулей M01-M83).')
    print('Использование: python DeepClean.py --search temp,caches,duplicates [--out file.json]')
    print(f'{"Категория":26} Модули    Описание')
    print('-' * 100)
    for cat in CATEGORIES:
        print(f'{cat["slug"]:26} {",".join(cat["mods"]):10} {cat["title"]}')
    print('\nАлиасы RU/EN поддерживаются: --search браузеры,кэши-игр,пустые · --search all — все категории.')
    return 0
