# v3.8.16: умный выбор — мультивыбор, приближённый ввод, умный браузер, полный GUI
VERSION = '3.8.16'
APP_NAME = 'DeepClean'
DATA_DIR = 'DeepClean'
DB_NAME = 'journal.db'
# Секрет контейнера данных deepclean_data.dat: BUILD.py при --payload-secret
# подставляет сюда случайное значение ТОЛЬКО в копии стайдинга (в исходниках
# остаётся пустым — исходная сборка использует производную от версии).
PAYLOAD_SECRET = ''

LEVELS = {1: 'L1 — полный охват', 2: 'L2 — глубокая', 3: 'L3 — максимальная'}
RISKS = ('low', 'medium', 'high')

JUNK_SEGMENTS = {
    'ShaderCache', 'GrShaderCache', 'DawnCache', 'GraphiteDawnCache', 'Service Worker',
    'CacheStorage', 'ScriptCache', 'blob_storage', 'Crashpad', 'sentry', 'telemetry',
    'diagnostics', 'updater', 'squirrel-temp', 'nwjs-cache', 'electron-cache', 'pip-build',
    'npm-logs', 'Cache', 'Code Cache', 'GPUCache', 'Media Cache', 'CachedData', 'CachedExtensions',
    'CachedProfiles', 'CachedProfileData', 'TempState', 'temp', 'tmp', 'Temp', 'logs', 'LogFiles',
    'log', 'Old', 'INetCache', 'WebCache', 'DawnGraphiteCache', 'DawnWebGPUCache', 'ShaderCacheD3D',
    'Cache_Data', 'Minidump', 'Minidumps', 'minidumps', 'ReportQueue', 'reportqueue', 'TEMP',
    'TMP', 'temp_cache', 'TempCache', 'crash-reports', 'CrashReports', 'hanging-crash-reports',
    'shader_cache', 'dawn_cache', 'part-files', 'incomplete', 'Incomplete', 'notVerified'
}
UPDATER_DIRS = {'Update', 'Updates', 'Installer', 'Staging', 'Temp', 'old', 'backup', 'prev', 'packages'}
UPDATER_FILE_SUFFIX = ('.old', '.bak')
UPDATER_FILE_PREFIX = ('~',)
JUNK_FILE_PATTERNS = ('*.tmp', '*.temp', '*.old', '*.bak', '~*', '*.dmp', '*.etl', '*.~mp', '*.~',
                      '*.gid', '*.fts', '*.ftg', '*.wbk', '*.xlk', '*.asd', '*.err', '*.prv', '*.diz',
                      '*.nch', '*.syd', '*.mdmp', '*.hdmp', 'thumbs.db')

ENV_KEYS = [
    'TEMP', 'TMP', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'PROGRAMDATA', 'PROGRAMFILES',
    'PROGRAMFILES(X86)', 'PROGRAMW6432', 'COMMONPROGRAMFILES', 'COMMONPROGRAMFILES(X86)',
    'ALLUSERSPROFILE', 'PUBLIC', 'DRIVERDATA', 'ONEDRIVE', 'ONEDRIVECOMMERCIAL', 'VSCODE_PORTABLE',
    'JAVA_HOME', 'GOPATH', 'CARGO_HOME', 'NUGET_PACKAGES', 'GRADLE_USER_HOME', 'MAVEN_HOME',
    'M2_HOME', 'WINDIR', 'SYSTEMDRIVE', 'SYSTEMROOT', 'HOMEDRIVE', 'HOMEPATH'
]

DRIVE_SCAN_NAMES = [
    'Games', 'Program Files', 'Program Files (x86)', 'ProgramData', 'SteamLibrary', 'Temp',
    '$Recycle.Bin', 'MSOCache', 'Epic Games', 'EA Games', 'GOG Games', 'Origin Games',
    'Battle.net', 'Uplay', 'Riot Games'
]

WELLKNOWN_PROFILE_SIDS = {'S-1-5-18', 'S-1-5-19', 'S-1-5-20'}
SPECIAL_PROFILE_DIRS = {'default', 'default user', 'public', 'all users', 'public user'}
PROFILELIST_KEY = r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'

PROTECTED_SERVICES = {
    'WinDefend', 'WdNisSvc', 'WdFilter', 'WdNisDrv', 'wuauserv', 'MpsSvc', 'Dhcp', 'Dnscache',
    'RpcSs', 'RpcEptMapper', 'SamSs', 'LanmanServer', 'LanmanWorkstation', 'Audiosrv', 'Themes',
    'ProfSvc', 'UserMgr', 'Schedule', 'EventLog', 'Winmgmt', 'gpsvc', 'CryptSvc', 'msiserver',
    'TrustedInstaller', 'Appinfo', 'CoreMessagingRegistrar', 'Power', 'PlugPlay', 'BrokerInfrastructure'
}
PROTECTED_PROCESSES = {
    'system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe',
    'svchost.exe', 'dwm.exe', 'logonui.exe', 'sihost.exe', 'explorer.exe', 'conhost.exe',
    'runtimebroker.exe', 'taskhostw.exe', 'fontdrvhost.exe', 'ctfmon.exe', 'spoolsv.exe',
    'securityhealthservice.exe', 'securityhealth.exe', 'msmpeng.exe', 'nissrv.exe', 'memcompression',
    'msascuil.exe', 'securityhealthsystray.exe', 'wudfhost.exe'
}
DEFENDER_PROCESSES = {
    'msmpeng.exe', 'nissrv.exe', 'securityhealthservice.exe', 'securityhealth.exe',
    'msascuil.exe', 'securityhealthsystray.exe'
}
DEFENDER_SERVICES = {'WinDefend', 'WdNisSvc', 'WdFilter', 'WdNisDrv', 'WdBoot', 'SecurityHealthService'}
PROTECTED_AUTORUN_HINTS = (
    'securityhealth', 'windows defender', 'onedrive', 'vmtools', 'vmware user', 'igfx', 'rthdvcpl'
)
PROTECTED_DIR_NAMES = {
    'windows', 'system32', 'syswow64', 'winsxs', 'boot', 'recovery', 'perflogs', 'drivers',
    'etc', 'config', 'system profile', 'serviceprofiles', 'deepclean'
}

PUP_MARKERS = (
    'winzip driver updater', 'driverpack solution', 'driverpack', 'driver booster', 'driver talent',
    'driver easy', 'pc cleaner', 'pc optimiz', 'advanced systemcare', 'registry mechanic',
    'regclean pro', 'speedypc', 'mypc backup', 'search protect', 'mywebsearch', 'ask toolbar',
    'delta homes', 'browsefox', 'crossrider', 'spigot', 'mindspark', 'mega backup', 'pc accelerate',
    'windows optimizer', 'speed up my pc', 'cleaner pro', 'system mechanic', 'total av', 'pcrepair',
    'fix-mypc', 'your template finder', 'free converter', 'pdf maker Mart', 'maps galaxy',
    'coupon server', 'smart bar', 'internet quick access', 'convert any file'
)
PUP_DIR_HINTS = (
    'driverpack', 'winzip driverupdater', 'pc-cleaner', 'advanced systemcare', 'iobit',
    'mindspark', 'spigot', 'mywebsearch', 'crossrider', 'browsefox', 'systweak', 'pcrepair'
)
SUSPICIOUS_AUTORUN_SUBSTR = ('\\temp\\', '\\appdata\\local\\temp\\', '\\downloads\\', '\\programdata\\')

VENDOR_ALLOWLIST = (
    'microsoft', 'microsoft windows', 'nvidia', 'advanced micro devices', 'amd', 'intel',
    'google llc', 'google inc', 'mozilla', 'adobe inc', 'adobe systems', 'oracle', 'dell inc',
    'hp inc', 'hewlett-packard', 'lenovo', 'asus', 'gigabyte', 'micro-star international',
    'vmware', 'citrix', 'realtek', 'qualcomm'
)

BROWSER_ROOTS = {
    'Google/Chrome': 'Chrome', 'Microsoft/Edge': 'Edge', 'Chromium': 'Chromium',
    'BraveSoftware/Brave-Browser': 'Brave', 'Opera Software': 'Opera', 'Vivaldi': 'Vivaldi',
    'Yandex': 'Yandex', 'Comodo': 'Comodo', 'Chedot': 'Chedot', 'Amigo': 'Amigo'
}
CHROMIUM_CACHE_SEGS = (
    'Cache', 'Code Cache', 'GPUCache', 'Media Cache', 'Service Worker/CacheStorage',
    'Service Worker/ScriptCache', 'ShaderCache', 'GrShaderCache', 'DawnCache',
    'GraphiteDawnCache', 'DawnGraphiteCache', 'DawnWebGPUCache', 'blob_storage', 'Crashpad',
    'GrShaderCacheD3D', 'ShaderCacheD3D', 'GraphiteDiskCache', 'Crashpad/reports',
    'Crashpad/attachments', 'BrowserMetrics', 'TempState'
)
FIREFOX_CACHE_SEGS = ('cache2', 'startupCache', 'shader-cache', 'thumbnails', 'cache',
                      'shortcutCache')
BROWSER_PROCESS_NAMES = (
    'chrome.exe', 'msedge.exe', 'chromium.exe', 'brave.exe', 'opera.exe', 'vivaldi.exe',
    'yandex.exe', 'browser.exe', 'firefox.exe', 'waterfox.exe', 'palemoon.exe'
)

CHROMIUM_BROWSERS = (
    ('Google/Chrome', 'Chrome', 'User Data'),
    ('Google/Chrome Beta', 'Chrome Beta', 'User Data'),
    ('Google/Chrome SxS', 'Chrome Canary', 'User Data'),
    ('Microsoft/Edge', 'Edge', 'User Data'),
    ('Chromium', 'Chromium', 'User Data'),
    ('BraveSoftware/Brave-Browser', 'Brave', 'User Data'),
    ('Vivaldi', 'Vivaldi', 'User Data'),
    ('Yandex/YandexBrowser', 'Yandex Browser', 'User Data'),
    ('Comodo', 'Comodo Dragon', 'User Data'),
    ('Chedot', 'Chedot', 'User Data'),
    ('Amigo', 'Amigo', 'User Data'),
    ('CentBrowser/CentBrowser', 'CentBrowser', 'User Data'),
    ('Opera Software', 'Opera', ''),
)
FIREFOX_BROWSERS = (
    ('Mozilla/Firefox', 'Firefox'),
    ('Waterfox', 'Waterfox'),
    ('Moonchild Productions/Pale Moon', 'Pale Moon'),
    ('Thunderbird', 'Thunderbird'),
)
BROWSER_LEVEL_JUNK = ('Crashpad', 'BrowserMetrics', 'GraphiteDawnCache', 'ShaderCache',
                      'GrShaderCache', 'GrShaderCacheD3D', 'Old', 'Temp', 'TempState')
BROWSER_APP_LOCAL = (
    ('Google/Chrome/Application', 'Chrome'),
    ('Google/Chrome Beta/Application', 'Chrome Beta'),
    ('Google/Chrome SxS/Application', 'Chrome Canary'),
    ('Chromium/Application', 'Chromium'),
    ('Vivaldi/Application', 'Vivaldi'),
    ('BraveSoftware/Brave-Browser/Application', 'Brave'),
    ('Yandex/YandexBrowser/Application', 'Yandex Browser'),
    ('CentBrowser/CentBrowser/Application', 'CentBrowser'),
    ('Opera Software', 'Opera'),
)
BROWSER_APP_MACHINE = (
    ('%PROGRAMFILES(X86)%/Microsoft/Edge/Application', 'Edge'),
    ('%PROGRAMFILES%/Microsoft/Edge/Application', 'Edge'),
    ('%LOCALAPPDATA%/Microsoft/Edge/Application', 'Edge (установлен пользователем)'),
    ('%PROGRAMFILES%/Opera', 'Opera'),
    ('%PROGRAMFILES(X86)%/Opera', 'Opera'),
)
BROWSER_SNAPSHOT_DIR = 'Snapshots'
BROWSER_VERSION_RE_RAW = r'^\d+\.\d+\.\d+\.\d+$'
BROWSER_USERDATA_PROTECTED = (
    'login data', 'login data for account', 'web data', 'bookmarks', 'history', 'cookies',
    'local storage', 'indexeddb', 'extensions', 'extension rules', 'extension scripts',
    'extension state', 'preferences', 'secure preferences', 'sessions', 'session storage',
    'session tabs', 'sync data', 'sync storage', 'network', 'databases', 'file system',
    'favicons', 'shortcuts', 'top sites', 'passwords', 'key3.db', 'key4.db', 'logins.json',
    'places.sqlite', 'cookies.sqlite', 'formhistory.sqlite', 'permissions.sqlite',
    'extensions.json', 'prefs.js', 'sessionstore.jsonlz4', 'storage', 'shared_proto_db',
    'account_db', 'affiliation database', 'transport_security', 'reporting_api_nel',
    'device identifiers', 'shared_dictionary', 'webassistance', 'search terms'
)
BROWSER_PATH_MARKERS = (
    'user data', 'opera software', 'mozilla', 'waterfox', 'moonchild', 'yandexbrowser',
    'brave-browser', 'vivaldi', '\\chrome\\', '\\edge\\', '\\chromium\\', '\\centbrowser\\',
    '\\comodo\\', '\\chedot\\', '\\amigo\\'
)
BROWSER_DOWNLOAD_TEMP_EXTS = ('.crdownload', '.part', '.partial', '.opdownload', '.download')
DOWNLOADS_REG_KEY = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
DOWNLOADS_REG_VALUE = '{374DE290-123F-4565-9164-39C4925E467B}'

SHADER_CACHE_DIRS = (
    'NVIDIA/DXCache', 'NVIDIA/GLCache', 'NVIDIA/OptixCache', 'NVIDIA Corporation/NV_Cache',
    'AMD/DxCache', 'AMD/Dx9Cache', 'AMD/GLCache', 'AMD/ShaderCache', 'AMD/KhronosCache',
    'Intel/ShaderCache', 'Intel/ShaderCacheD3D', 'D3DSCache', 'NVIDIA/DXCacheD3D12'
)

DEV_CACHE_SPECS = (
    ('%LOCALAPPDATA%/pip/cache', 1, 'pip cache'),
    ('%LOCALAPPDATA%/pip/Cache', 1, 'pip cache'),
    ('%LOCALAPPDATA%/npm-cache', 1, 'npm cache'),
    ('%LOCALAPPDATA%/Yarn/Cache', 1, 'yarn cache'),
    ('%LOCALAPPDATA%/NuGet/v3-cache', 1, 'nuget http cache'),
    ('%USERPROFILE%/.nuget/packages', 3, 'nuget packages (вызовет повторное скачивание)'),
    ('%NUGET_PACKAGES%', 3, 'nuget packages (вызовет повторное скачивание)'),
    ('%USERPROFILE%/.m2/repository', 3, 'maven repository'),
    ('%GRADLE_USER_HOME%/caches', 3, 'gradle caches'),
    ('%USERPROFILE%/.gradle/caches', 3, 'gradle caches'),
    ('%CARGO_HOME%/registry', 3, 'cargo registry'),
    ('%USERPROFILE%/.cargo/registry', 3, 'cargo registry'),
    ('%GOPATH%/pkg/mod', 3, 'go module cache'),
    ('%USERPROFILE%/go/pkg/mod', 3, 'go module cache'),
    ('%LOCALAPPDATA%/go-build', 1, 'go build cache'),
    ('%LOCALAPPDATA%/Docker', 3, 'docker (только кэши, без vhdx)'),
    ('%USERPROFILE%/.conda/pkgs', 3, 'conda packages'),
    ('%LOCALAPPDATA%/electron/Cache', 1, 'electron cache'),
    ('%LOCALAPPDATA%/electron-builder/Cache', 1, 'electron-builder cache'),
    ('%USERPROFILE%/.cache', 2, 'user .cache'),
    ('%LOCALAPPDATA%/Temp/pip-build', 1, 'pip build')
)
PYCACHE_NAMES = {'__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.tox'}

UWP_BLOAT = (
    'Microsoft.3DBuilder', 'Microsoft.Microsoft3DViewer', 'Microsoft.Print3D', 'Microsoft.BingNews',
    'Microsoft.BingWeather', 'Microsoft.BingFinance', 'Microsoft.BingSports', 'Microsoft.GetHelp',
    'Microsoft.Getstarted', 'Microsoft.WindowsFeedbackHub', 'Microsoft.MicrosoftSolitaireCollection',
    'Microsoft.MixedReality.Portal', 'Microsoft.Office.OneNote', 'Microsoft.OneConnect',
    'Microsoft.People', 'Microsoft.SkypeApp', 'Microsoft.Wallet', 'microsoft.windowscommunicationsapps',
    'Microsoft.WindowsMaps', 'Microsoft.ZuneMusic', 'Microsoft.ZuneVideo', 'Microsoft.YourPhone',
    'Microsoft.Todos', 'Microsoft.PowerAutomateDesktop', 'MicrosoftTeams', 'Clipchamp.Clipchamp',
    'Microsoft.549981C3F5F10', 'Microsoft.WindowsCamera', 'Microsoft.Copilot', 'Microsoft.OutlookForWindows'
)

APX_OFFICE_CMD = 'Get-AppxPackage -AllUsers *Microsoft.Office* | Remove-AppxPackage -AllUsers'
APX_ALL_CMD = 'Get-AppxPackage -AllUsers | Where-Object {$_.IsFramework -eq $false -and $_.NonRemovable -eq $false} | Remove-AppxPackage -AllUsers'

MSI_DATA_KEY = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'
UNINSTALL_KEYS = (
    r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)
REG_TRACES = {
    'muicache': r'HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache',
    'userassist': r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist',
    'bam': r'HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings',
    'dam': r'HKLM\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings',
    'appswitched': r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched',
    'jumpview': r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView',
    'bagmru': r'HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU',
    'bags': r'HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags'
}

RUN_KEYS = (
    r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
)

EDGE_UPDATE_SERVICES = ('edgeupdate', 'edgeupdatem')
EDGE_UPDATE_TASKS = ('MicrosoftEdgeUpdateTaskMachineCore', 'MicrosoftEdgeUpdateTaskMachineUA')
EDGE_REG_KEYS = (
    r'HKLM\SOFTWARE\Microsoft\EdgeUpdate',
    r'HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate',
    r'HKCU\Software\Microsoft\EdgeUpdate'
)
WEB_APPX_JUNK = ('MicrosoftWindows.Client.WebExperience', 'Microsoft.WidgetsPlatformRuntime')
EDGE_UNINSTALL_ARGS = ['--uninstall', '--force-uninstall']

BROWSER_HASH_CACHE_SEGS = (
    'CertificateRevocation', 'Optimization Guide Prediction Models',
    'Optimization Guide Prediction Model Downloads', 'Safe Browsing Bloom Filter Prefixes',
    'Safe Browsing Bloom Prefixes', 'component_crx_cache', 'crx_cache'
)
PROTECTED_EXTENSION_IDS = {
    'nmmhkkegccagdldgiimedpiccmgmieda', 'pjkljhegncpnkpknbcohdijeoejaedia',
    'ghbmnnjooekpmoecnnnilnnbdlolhkhi', 'aapocclcgogkmnckokdopfmhonfmgoek',
    'mhjfbmdgcfjbbpaeojofohoefgiehjai', 'blpcfgokakmgnkcojhhkbfbldkacnbeo',
    'kmendfapggjehodndflmeigppccdbfeb', 'neajdppkdcdipfabeoofebfddakdcjc'
}
CHROMIUM_EXT_REG_KEYS = (
    r'HKCU\Software\Google\Chrome\Extensions',
    r'HKCU\Software\Microsoft\Edge\Extensions',
    r'HKCU\Software\BraveSoftware\Brave-Browser\Extensions',
    r'HKCU\Software\Chromium\Extensions'
)

HOSTS_CRITICAL_DOMAINS = (
    'login.live.com', 'login.microsoftonline.com', 'account.live.com', 'outlook.com',
    'accounts.google.com', 'www.google.com', 'gmail.com', 'facebook.com', 'twitter.com',
    'x.com', 'instagram.com', 'vk.com', 'yandex.ru', 'mail.yandex.ru', 'github.com',
    'paypal.com', 'sberbank.ru', 'gosuslugi.ru'
)
# v3.7.6 (M88): домены СЕРВИСОВ ЗАЩИТЫ И ОБНОВЛЕНИЙ — их блокировка через
# hosts является классическим приёмом винлокеров и малвари (жертва не может
# обновить базы антивируса или скачать лечащую утилиту). Блокировка ЛЮБОГО
# из них помечается высоким риском.
HOSTS_SERVICE_DOMAINS = (
    'windowsupdate.microsoft.com', 'update.microsoft.com', 'download.windowsupdate.com',
    'definitionupdates.microsoft.com', 'smartscreen.microsoft.com',
    'downloads.database.kaspersky.com', 'kaspersky-labs.com', 'deltas.kaspersky.com',
    'update.drweb.com', 'update-free.drweb.com', 'update.eset.com', 'download.avast.com',
    'update.avg.com', 'download.avg.com', 'update.bitdefender.com', 'data-cdn.mbamupdates.com',
    'definitionupdates.mcafee.com', 'liveupdate.symantec.com', 'update.norton.com'
)
# v3.7.6 (M88): критичные системные процессы. ЛЕГИТИМНЫЙ образ обязан
# находиться в %SystemRoot%\System32; процесс с таким именем, запущенный
# из любого другого места (Temp/AppData/Downloads/ProgramData), — маскировка
# винлокера/малвари. Несколько экземпляров — норма (csrss на каждую сессию).
CRITICAL_SYSTEM_PROCS = (
    'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsm.exe'
)
# v3.7.6 (M88): политики-признаки винлокеров в реестре (HKCU). Винлокеры
# запрещают жертве сопротивляться: диспетчер задач, редактор реестра,
# завершение работы, выход из системы. Найденные значения = 1 помечаются
# высоким риском; снятие — удаление значения (сама политика может быть
# корпоративной — в находке есть примечание).
WINLOCKER_POLICY_KEYS = (
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableTaskMgr',
     'блокировка диспетчера задач'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableRegistryTools',
     'блокировка редактора реестра'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableLockWorkstation',
     'блокировка блокировки рабочей станции'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableChangePassword',
     'запрет смены пароля'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoClose',
     'запрет завершения работы'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoLogoff',
     'запрет выхода из системы'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'StartMenuLogOff',
     'скрытие выхода из системы в меню Пуск'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoRun',
     'запрет диалога «Выполнить»'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoFind',
     'запрет поиска'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoTrayContextMenu',
     'запрет контекстного меню панели задач'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoSetTaskbar',
     'запрет настроек панели задач'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDesktop',
     'скрытие рабочего стола'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoWinKeys',
     'отключение клавиши Win')
)
POLICY_KEYS = {
    'uac': (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 1),
    'smartscreen': (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'SmartScreenEnabled', 'Warn'),
    'lsa_ppl': (r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', 1),
    'rdp_off': (r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections', 1),
    'smb1_client_off': (r'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10', 'Start', 4)
}
PERF_RELIEF_SERVICES = ('SysMain', 'WSearch', 'DiagTrack', 'WerSvc', 'Fax', 'RemoteRegistry', 'WMPNetworkSvc')
SMART_EXCLUDE = ('M05', 'M38')
SMART_EXCLUDE_NOTES = {
    'M05': 'старые теневые копии остаются (возможность отката)',
    'M38': 'Microsoft Store остаётся (установка приложений)'
}
RANSOM_SAMPLE_SEC = 2.0
RANSOM_WRITE_MBPS = 10.0
STEALER_ARTIFACT_NAMES = (
    'passwords.txt', 'cookies.txt', 'cc.txt', 'cards.txt', 'card.txt', 'wallets.txt', 'wallet.txt',
    'logins.txt', 'logins.json', 'autofill.txt', 'autofills.txt', 'browser_data.txt', 'browserdata.txt',
    'passwords.json', 'cookies.json', 'system_info.txt', 'discord_tokens.txt', 'tokens.txt', 'keylog.log'
)
STEALER_PROC_MARKERS = (
    'stealer', 'redline', 'raccoon', 'vidar', 'lumma', 'mars_', 'azorult', 'atomicstealer', 'infostealer',
    'keylogg', 'formbook', 'agenttesla', 'meduza', 'rhadamanthys', 'predatorthepirate', 'cryptobot',
    'smokeloader', 'amadey', 'nimgrab'
)
GUEST_ACCOUNT_NAMES = ('guest', 'гость')
FIREWALL_BLOCK_RULE = 'DeepCleanBlock'
BACKGROUND_APPS_KEYS = (
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications', 'GlobalUserDisabled'),
    (r'HKCU\Software\Microsoft\Windows\CurrentVersion\Search', 'BackgroundAppGlobalToggle')
)
LARGE_FILE_MIN = 524288000
LARGE_JUNK_EXTS = ('.iso', '.msu', '.msi', '.exe', '.zip', '.7z', '.rar', '.cab', '.vhd', '.vhdx', '.dmp',
                   '.tmp', '.old', '.bak', '.crdownload', '.part', '.partial', '.mdmp', '.hdmp')

DEEP_JUNK_AGE_DAYS = 7
DEEP_JUNK_PATTERNS = (
    '*.tmp', '*.temp', '*.~mp', '*.~', '~*', '*.old', '*.bak', '*.bk!', '*.wbk', '*.xlk', '*.asd',
    '*.abf', '*.cbk', '*.sbk', '*.sik', '*.dmp', '*.mdmp', '*.hdmp', '*.pdmp', '*.etl', '*.err',
    '*.erc', '*.prv', '*.gid', '*.fts', '*.ftg', '*.diz', '*.nch', '*.syd', '*.$$$', '*.swp',
    '*.swo', '*.part', '*.partial', '*.crdownload', '*.opdownload', '*.download', '*.0reloc',
    '*.trace', '*.trace.db', 'thumbs.db', 'error*.htm', 'error*.html'
)
DEEP_OFFICE_LOCK_PATTERNS = ('~$*',)
DEEP_ROOT_SKIP_NAMES = {
    'windows', 'program files', 'program files (x86)', 'programdata', 'users', 'perflogs',
    '$recycle.bin', 'system volume information', 'intel', 'dell', 'hp', 'drivers', 'msocache',
    'node_modules', 'venv', '.venv', 'env', '__pycache__', '.git', '.svn', '.hg', '.idea',
    'onedrivetemp', 'config.msi', 'recovery', 'found.000', '$windows.~bt', '$windows.~ws',
    '$winreagent', 'windows.old'
}
DEEP_PROGRAMDATA_SKIP = {'microsoft', 'package cache', 'windows defender', 'regid.1991-06.com.microsoft'}
DEEP_ROOT_JUNK_PATTERNS = ('*.chk', '*.old', '*.bak', '*.tmp', '*.dmp', '*.~mp')
MAX_DEEP_FINDINGS = 20000
MAX_EMPTY_DIR_FINDINGS = 3000

WMI_AUDIT_CLASSES = (
    '__EventFilter', 'CommandLineEventConsumer', 'ActiveScriptEventConsumer',
    'LogFileEventConsumer', 'NTEventLogEventConsumer', 'SMTPEventConsumer', '__FilterToConsumerBinding'
)

SUSPICIOUS_PORTS = {16, 666, 1068, 1075, 1337, 3127, 3128, 4444, 5554, 5555, 6660, 6661, 6662, 6664,
                    6665, 6666, 6667, 6668, 8333, 8888, 9995, 9996, 9997, 9998, 9999, 12345, 12349,
                    27374, 31337, 31338, 54320, 54321, 60000, 65535}
REMOTE_SUSPICIOUS_PORTS = {666, 1337, 4444, 5555, 6666, 6667, 12345, 31337}
HOSTS_LOOPBACK = {'127.0.0.1', '0.0.0.0', '::1', 'fe80::1'}
HOSTS_MASS_BLOCK_LIMIT = 40
HOSTS_SIDECARS = ('hosts.bak', 'hosts.orig', 'hosts.ics', 'hosts.old', 'hosts.tmp', 'hosts.txt')

MASQUERADE_NAMES = (
    'svchost.exe', 'csrss.exe', 'smss.exe', 'winlogon.exe', 'wininit.exe', 'services.exe', 'lsass.exe',
    'lsm.exe', 'taskhost.exe', 'taskhostw.exe', 'explorer.exe', 'conhost.exe', 'dwm.exe', 'ctfmon.exe',
    'sihost.exe', 'runtimebroker.exe', 'audiodg.exe', 'wudfhost.exe', 'dllhost.exe', 'spoolsv.exe',
    'msmpeng.exe', 'nissrv.exe', 'searchindexer.exe', 'logonui.exe', 'fontdrvhost.exe', 'sqlservr.exe'
)
DOUBLE_EXT_EXEC = ('.exe', '.scr', '.pif', '.com', '.cmd', '.bat', '.vbs', '.js', '.jse', '.vbe', '.hta')
DOUBLE_EXT_DOCS = ('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.jpg', '.jpeg',
                   '.png', '.gif', '.mp4', '.mp3', '.avi', '.mov', '.zip', '.rar')
PE_MAGIC = b'MZ'
FUTURE_GRACE_HOURS = 24
DORMANT_EXE_DAYS = 90
RANDOM_NAME_MIN_LEN = 12
ADS_ZONE_STREAMS = ('zone.identifier', 'zoneidaid', 'encryptable')
ADS_MAX_FILES = 40000
# v3.7: максимум АГРЕГИРОВАННЫХ по файлам находок ADS за прогон (RAM-экономия);
# остаток отражается сводной находкой и доочищается следующими прогонами.
ADS_FINDINGS_MAX = 2000

APPINIT_KEY = r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
WINLOGON_KEY = r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
LSA_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
IFEO_KEY = r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
NETSH_HELPER_KEY = r'HKLM\SOFTWARE\Microsoft\Netsh'
PRINT_MONITOR_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors'
SESSION_MGR_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
KNOWNDLLS_KEY = r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs'
ACTIVE_SETUP_KEY = r'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components'
RUNONCE_EXEFILE_KEY = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
STARTUPAPPROVED_KEYS = (
    r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
    r'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder',
    r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
)
COM_HIJACK_KEY = r'HKCU\Software\Classes\CLSID'
INTERNET_SETTINGS_KEY = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
WINSOCK_CATALOG_KEYS = (
    r'HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries',
    r'HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries64'
)
TCPIP_INTERFACES_KEY = r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
SERVICES_KEY = r'HKLM\SYSTEM\CurrentControlSet\Services'

DEFENDER_EXCLUSION_KEYS = (
    (r'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths', 'путь'),
    (r'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions', 'расширение'),
    (r'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes', 'процесс')
)
DEFENDER_POLICY_KEYS = (
    r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender',
    r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
)
DEFENDER_CORE_SERVICES = ('WinDefend', 'WdNisSvc', 'SecurityHealthService', 'wuauserv', 'MpsSvc')
BROWSER_POLICY_ROOTS = (
    r'HKLM\SOFTWARE\Policies\Google\Chrome', r'HKCU\SOFTWARE\Policies\Google\Chrome',
    r'HKLM\SOFTWARE\Policies\Microsoft\Edge', r'HKCU\SOFTWARE\Policies\Microsoft\Edge'
)
BROWSER_HIJACK_VALUES = (
    'HomepageLocation', 'DefaultSearchProviderSearchURL', 'DefaultSearchProviderName',
    'ExtensionInstallForcelist', 'ExtensionInstallSources', 'ProxyMode', 'ProxyServer',
    'ProxySettings', 'RestoreOnStartupURLs', 'NotificationForcedSites', 'BrowserSignin'
)
KNOWN_SEARCH_PROVIDERS = ('google.', 'bing.com', 'duckduckgo.', 'yandex.', 'ecosia.', 'startpage.',
                          'mail.ru', 'sputnik.', 'baidu.', 'yahoo.', 'ask.com', 'rambler.')
STEALER_STAGING_NAMES = (
    'chrome.zip', 'passwords.zip', 'cookies.zip', 'browser_data.zip', 'logs.zip', 'output.zip',
    'results.zip', 'data.zip', 'chrome_backup.zip', 'browser.zip', 'files.zip', 'cookies.rar',
    'passwords.rar', 'passwords.txt', 'login_data.zip'
)
STEALER_DIR_HINTS = ('passwords', 'wallets', 'autofill', 'keylog', 'screengrabs', 'browser_data')
STEALER_DB_NAMES = ('login data', 'login data for account', 'cookies', 'web data', 'local state')
ERR_LOG_AGE_DAYS = 14
MAX_NET_FINDINGS = 400

COLD_COMPRESS_ROOTS = ('Program Files', 'Program Files (x86)', 'ProgramData', 'Games', 'SteamLibrary')
COMPRESS_MIN_AGE_DAYS = 90
DEDUP_MIN_SIZE = 1048576
SIMILAR_THRESHOLD = 0.85

TECH_ACRONYM_NAMES = ('cpo', 'rms', 'bco', 'dpo', 'gkd', 'tot', 'sft', 'mdt', 'ppo', 'loot')
TECH_CACHE_SPECS = (
    ('{PROFILE}/AppData/Roaming/discord/Cache', 7, 'low', 'delete', 'кэш Discord'),
    ('{PROFILE}/AppData/Roaming/discord/Code Cache', 7, 'low', 'delete', 'кэш Discord'),
    ('{PROFILE}/AppData/Roaming/discord/GPUCache', 7, 'low', 'delete', 'кэш Discord'),
    ('{PROFILE}/AppData/Roaming/Slack/Cache', 7, 'low', 'delete', 'кэш Slack'),
    ('{PROFILE}/AppData/Roaming/Slack/Code Cache', 7, 'low', 'delete', 'кэш Slack'),
    ('{PROFILE}/AppData/Roaming/Slack/GPUCache', 7, 'low', 'delete', 'кэш Slack'),
    ('{PROFILE}/AppData/Roaming/Signal/Cache', 7, 'low', 'delete', 'кэш Signal'),
    ('{PROFILE}/AppData/Roaming/Microsoft/Teams/Cache', 7, 'low', 'delete', 'кэш Teams'),
    ('{PROFILE}/AppData/Roaming/Microsoft/Teams/Code Cache', 7, 'low', 'delete', 'кэш Teams'),
    ('{PROFILE}/AppData/Roaming/Microsoft/Teams/GPUCache', 7, 'low', 'delete', 'кэш Teams'),
    ('{PROFILE}/AppData/Roaming/Microsoft/Teams/logs', 14, 'low', 'delete', 'логи Teams'),
    ('{PROFILE}/AppData/Roaming/Zoom/logs', 14, 'low', 'delete', 'логи Zoom'),
    ('{PROFILE}/AppData/Roaming/Code*/logs', 7, 'low', 'delete', 'логи VS Code'),
    ('{PROFILE}/AppData/Roaming/Code*/CachedData', 7, 'low', 'delete', 'кэш VS Code'),
    ('{PROFILE}/AppData/Roaming/Code*/Code Cache', 7, 'low', 'delete', 'кэш VS Code'),
    ('{PROFILE}/AppData/Roaming/Code*/GPUCache', 7, 'low', 'delete', 'кэш VS Code'),
    ('{PROFILE}/AppData/Roaming/Code*/CachedExtensionVSIXs', 7, 'low', 'delete', 'кэш расширений VS Code'),
    ('{PROFILE}/AppData/Local/JetBrains/*/caches', 30, 'low', 'delete', 'кэши JetBrains IDE'),
    ('{PROFILE}/AppData/Local/JetBrains/*/log', 30, 'low', 'delete', 'логи JetBrains IDE'),
    ('{PROFILE}/AppData/Local/Microsoft/VisualStudio/*/ComponentModelCache', 30, 'low', 'delete',
     'кэш компонентов Visual Studio'),
    ('{PROFILE}/.android/build-cache', 7, 'low', 'delete', 'Android build-cache'),
    ('{PROFILE}/.android/cache', 7, 'low', 'delete', 'кэш Android SDK'),
    ('{PROFILE}/AppData/Local/Unity/cache', 30, 'low', 'delete', 'кэш Unity (пакеты ассетов)'),
    ('{PROFILE}/AppData/Local/UnrealEngine/Common/DerivedDataCache', 30, 'low', 'delete',
     'DDC Unreal Engine (пересоздаётся)'),
    ('{PROFILE}/AppData/Local/LOOT/games/*/backups', 30, 'low', 'delete', 'бэкапы LOOT (порядок модов)'),
    ('%PROGRAMFILES(X86)%/Steam/dumps', 30, 'low', 'delete', 'дампы Steam'),
    ('%PROGRAMFILES(X86)%/Steam/logs', 30, 'low', 'delete', 'логи Steam'),
    ('%PROGRAMFILES(X86)%/Steam/appcache/htmlcache', 14, 'low', 'delete', 'HTML-кэш Steam'),
    ('{PROFILE}/AppData/Local/EpicGamesLauncher/Saved/Logs', 14, 'low', 'delete', 'логи Epic Launcher'),
    ('{PROFILE}/AppData/Local/EpicGamesLauncher/Saved/webcache', 14, 'low', 'delete', 'веб-кэш Epic'),
    ('%PROGRAMFILES(X86)%/Ubisoft/Ubisoft Game Launcher/logs', 30, 'low', 'delete', 'логи Ubisoft Connect'),
    ('{PROFILE}/AppData/Local/GOG.com/Galaxy/logs', 30, 'low', 'delete', 'логи GOG Galaxy'),
    ('%PROGRAMDATA%/NVIDIA Corporation/DisplayDriverRAS', 30, 'low', 'delete', 'отчёты RAS драйвера NVIDIA'),
    ('{PROFILE}/AppData/Roaming/obs-studio/logs', 14, 'low', 'delete', 'логи OBS Studio'),
    ('{PROFILE}/AppData/Roaming/obs-studio/crashes', 14, 'low', 'delete', 'краш-дампы OBS'),
    ('{PROFILE}/AppData/Roaming/Adobe/Common/Media Cache Files', 30, 'medium', 'delete',
     'медиа-кэш Adobe (Premiere/AME)'),
    ('{PROFILE}/AppData/Local/Adobe/Common/Media Cache Files', 30, 'medium', 'delete',
     'медиа-кэш Adobe (Lightroom и др.)'),
    ('{PROFILE}/AppData/Roaming/Blender Foundation/Blender/*/cache', 30, 'low', 'delete', 'кэш Blender'),
    ('{PROFILE}/AppData/Local/Spotify/Storage', 30, 'low', 'delete', 'кэш Spotify'),
    ('{PROFILE}/AppData/Local/Microsoft/OneDrive/logs', 14, 'low', 'delete', 'логи OneDrive'),
    ('{PROFILE}/AppData/LocalLow/Sun/Java/Deployment/cache', 30, 'low', 'delete', 'кэш Java-апплетов'),
    ('{PROFILE}/AppData/Local/crashdumps', 14, 'low', 'delete', 'краш-дампы приложений пользователя'),
    ('{PROFILE}/AppData/Roaming/Mozilla/Firefox/Crash Reports', 30, 'low', 'delete', 'краш-отчёты Firefox'),
    ('%WINDIR%/Temp/DeploymentLogs', 30, 'medium', 'delete', 'логи развёртывания MDT'),
    ('%WINDIR%/Temp/SMSTSLog', 30, 'medium', 'delete', 'логи последовательности задач MDT/SCCM'),
    ('%SYSTEMDRIVE%/MININT', 30, 'medium', 'delete', 'временные данные MDT/LTI после развёртывания'),
    ('%PROGRAMDATA%/Microsoft/AppV/Client/Cache', 30, 'medium', 'delete', 'кэш пакетов App-V (SFT)'),
    ('{PROFILE}/AppData/Local/Microsoft/MSIPC', 30, 'medium', 'report', 'кэш шаблонов RMS/AIP (проверьте)'),
    ('{PROFILE}/AppData/Local/Microsoft/IPC', 30, 'medium', 'report', 'кэш IPC/RMS (проверьте)'),
    ('{PROFILE}/AppData/Roaming/Telegram Desktop/tdata/logs', 14, 'low', 'delete', 'логи Telegram'),
    ('{PROFILE}/AppData/Roaming/Telegram Desktop/tdata/temp', 7, 'low', 'delete', 'временные файлы Telegram'),
    ('{PROFILE}/AppData/Roaming/Telegram Desktop/tdata/user_data', 30, 'medium', 'report',
     'медиа-кэш Telegram (только отчёт: содержит карты/кэш профиля)'),
    ('%PROGRAMFILES(X86)%/Steam/steamapps/shadercache', 30, 'low', 'delete',
     'шейдер-кэш Steam (пересоздаётся при запуске игр)'),
    ('{PROFILE}/AppData/Roaming/vlc/art', 30, 'low', 'delete', 'кэш обложек VLC'),
    ('{PROFILE}/AppData/Roaming/AIMP/Cache', 30, 'low', 'delete', 'кэш AIMP'),
    ('{PROFILE}/AppData/Roaming/Winamp/cache', 30, 'low', 'delete', 'кэш Winamp'),
    ('{PROFILE}/AppData/Local/Microsoft/Media Player/Art Cache', 30, 'low', 'delete',
     'кэш обложек Windows Media Player'),
    ('{PROFILE}/AppData/Roaming/LibreOffice/4/user/cache', 30, 'low', 'delete', 'кэш LibreOffice'),
    ('{PROFILE}/AppData/Local/Microsoft/Office/16.0/OfficeFileCache', 30, 'medium', 'report',
     'кэш файлов Office (проверьте: возможна незавершённая синхронизация)'),
    ('{PROFILE}/AppData/Roaming/GIMP/*/cache', 30, 'low', 'delete', 'кэш GIMP'),
    ('{PROFILE}/AppData/Roaming/inkscape/cache', 30, 'low', 'delete', 'кэш Inkscape'),
    ('{PROFILE}/AppData/Local/Adobe/CameraRaw/Cache', 30, 'low', 'delete', 'кэш Adobe Camera Raw'),
    ('{PROFILE}/VirtualBox VMs/*/Logs', 30, 'low', 'delete', 'логи VirtualBox (диски VM не трогаются)'),
    ('{PROFILE}/AppData/Roaming/VMware/logs', 30, 'low', 'delete', 'логи VMware'),
    ('%PROGRAMFILES%/OpenVPN/log', 30, 'low', 'delete', 'логи OpenVPN (конфиги не трогаются)'),
    ('{PROFILE}/OpenVPN/log', 30, 'low', 'delete', 'логи OpenVPN GUI'),
    ('{PROFILE}/AppData/Local/ProtonVPN/Logs', 30, 'medium', 'report', 'логи ProtonVPN (проверьте)'),
    ('{PROFILE}/AppData/Local/NordVPN/Logs', 30, 'medium', 'report', 'логи NordVPN (проверьте)'),
    ('%PROGRAMDATA%/Avast Software/Avast/log', 30, 'low', 'report', 'логи Avast (только отчёт)'),
    ('%PROGRAMDATA%/AVG/Antivirus/log', 30, 'low', 'report', 'логи AVG (только отчёт)'),
    ('%PROGRAMDATA%/Avira/Antivirus/LOGFILES', 30, 'low', 'report', 'логи Avira (только отчёт)'),
    ('%PROGRAMDATA%/Malwarebytes/MBAMService/logs', 30, 'low', 'report', 'логи Malwarebytes (только отчёт)'),
    ('%PROGRAMDATA%/Microsoft/VisualStudio/Packages', 365, 'medium', 'report',
     'кэш пакетов Visual Studio (нужен для восстановления/изменения)'),
    ('%LOCALAPPDATA%/pipx/cache', 30, 'low', 'delete', 'кэш pipx'),
    ('%LOCALAPPDATA%/pypoetry/Cache', 30, 'low', 'delete', 'кэш Poetry'),
    ('{PROFILE}/AppData/Local/Microsoft/Skype for Desktop/Cache', 30, 'low', 'delete', 'кэш Skype'),
    ('%PROGRAMDATA%/NVIDIA Corporation/NVIDIA App/Downloads', 30, 'medium', 'report',
     'загрузки драйверов NVIDIA App (можно очистить вручную)')
)

LEGACY_DRIVE_EXTRACT_DIRS = (
    ('AMD', 'delete'), ('NVIDIA', 'delete'), ('Intel', 'report')
)
LEGACY_VENDOR_INSTALLER_SPECS = (
    ('%PROGRAMDATA%/NVIDIA Corporation/Installer2', 30, 'medium', 'delete',
     'старые пакеты установки NVIDIA (гигабайты)'),
    ('%PROGRAMDATA%/NVIDIA Corporation/Downloader', 30, 'medium', 'delete', 'загрузки драйверов NVIDIA')
)
LEGACY_JAVA_ROOTS = (
    '%PROGRAMFILES%/Java', '%PROGRAMFILES(X86)%/Java', '%PROGRAMFILES%/Eclipse Adoptium',
    '%PROGRAMFILES(X86)%/Eclipse Adoptium', '%PROGRAMFILES%/Zulu', '%PROGRAMFILES(X86)%/Zulu'
)
LEGACY_JAVA_PATTERNS = ('jre*', 'jdk*', 'zulu*', 'temurin*')
LEGACY_PY_ROOT = '{PROFILE}/AppData/Local/Programs/Python'
LEGACY_NVM_ROOT = '{PROFILE}/AppData/Roaming/nvm'
LEGACY_SQUIRREL_PARENT = '{PROFILE}/AppData/Local'
LEGACY_SQUIRREL_GLOB = 'app-*'
LEGACY_WINREAGENT = '$WinREAgent'
LEGACY_WINREAGENT_AGE_DAYS = 14
LEGACY_PACKAGE_CACHE = '%PROGRAMDATA%/Package Cache'
LEGACY_PACKAGE_CACHE_AGE_DAYS = 365
LEGACY_MSOCACHE = 'MSOCache'
LEGACY_OFFICE_HINTS = ('microsoft office', 'microsoft 365', 'libreoffice', 'openoffice')

SCRIPT_HARD_PATTERNS = (
    'frombase64string', 'invoke-expression', 'iex(', 'downloadstring', 'certutil -urlcache',
    'bitsadmin /transfer', 'mshta http', 'mshta vbscript', 'rundll32 javascript', 'regsvr32 /i:http',
    '-encodedcommand', 'encodedcommand', 'set-mppreference', 'add-mppreference', 'noprofile -w'
)
SCRIPT_SOFT_PATTERNS = (
    'http://', 'https://', 'wscript.shell', 'createobject(', '-nop ', 'hidden', 'winhttp', 'xmlhttp',
    'adodb.stream', 'shell.application', 'schtasks /create', 'reg add hk', 'startup'
)
EXPLOIT_STRING_MARKERS = (
    'mimikatz', 'sekurlsa', 'logonpasswords', 'invoke-mimikatz', 'cobaltstrike', 'vssadmin delete shadows',
    'wbadmin delete catalog', 'recoveryenabled no', 'lsadump', 'comsvcs.dll', 'minidump lsass',
    'procdump -ma', 'add-mppreference -exclusion', 'set-mppreference -disable'
)
CONTENT_TEXT_EXTS = ('.vbs', '.vbe', '.js', '.jse', '.ps1', '.bat', '.cmd', '.hta', '.lnk', '.wsf')
CONTENT_DOC_EXTS = ('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.rtf', '.jpg', '.jpeg',
                    '.png', '.gif', '.bmp', '.mp4', '.mp3', '.avi', '.mov', '.webp')
CONTENT_SCAN_EXTS = CONTENT_TEXT_EXTS + CONTENT_DOC_EXTS + ('.txt', '.log', '.csv')
CONTENT_SCAN_MAX_BYTES = 8388608
CONTENT_SCAN_MIN_BYTES = 16
MAX_CONTENT_FILES = 60000
MAX_CONTENT_FINDINGS = 4000
CONTENT_SOFT_TRIGGER = 4
RTLO_CHAR = '\u202e'

HIDDEN_JUNK_MIN_MB = 300
HIDDEN_JUNK_NAME_HINTS = (
    'cache', 'temp', 'tmp', 'log', 'logs', 'old', 'setup', 'install', 'installer', 'backup', 'crash',
    'dump', 'downloader', 'update_cache', 'shadercache'
)
HIDDEN_PROTECTED_EXTRA = {
    'package cache', 'microsoft', 'windows defender', 'regid.1991-06.com.microsoft', 'windows',
    'common files', 'windows apps', 'microsoft windows', 'desktop', 'documents', 'intel', 'nvidia',
    'amd', 'drivers', 'etc', 'crypto', 'keys', 'license', 'activation', 'deepclean'
}
HIDDEN_JUNK_AGE_DAYS = 30
HIDDEN_ROOT_SCAN_SUBDIRS = ('AppData/Local', 'AppData/Roaming')

CVE_AUDIT_CHECKS = (
    {'id': 'SMB1-SRV', 'title': 'Сервер SMBv1 включён', 'sev': 'high',
     'refs': 'CVE-2017-0144/0145/0148 (EternalBlue, WannaCry/NotPetya) · CWE-20',
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
     'name': 'SMB1', 'want': 0, 'cmp': 'eq', 'missing_ok': True,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'SMB1', 0)},
    {'id': 'SMB1-CLI', 'title': 'Клиент SMBv1 включён', 'sev': 'high',
     'refs': 'CVE-2017-0144 (WannaCry) · CWE-20',
     'type': 'svc', 'svc': 'mrxsmb10', 'want': 4, 'cmp': 'eq', 'missing_ok': True,
     'fix': ('svc', 'mrxsmb10', 4)},
    {'id': 'RDP-NLA', 'title': 'RDP без обязательной NLA', 'sev': 'high',
     'refs': 'CVE-2019-0708 (BlueKeep) · CWE-693', 'rdp_only': True,
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp',
     'name': 'UserAuthentication', 'want': 1, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp',
             'UserAuthentication', 1)},
    {'id': 'LSA-PPL', 'title': 'Защита LSASS (RunAsPPL) выключена', 'sev': 'medium',
     'refs': 'CWE-693 (защита от дампа учётных данных, mimikatz)',
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'name': 'RunAsPPL',
     'want': 1, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', 1)},
    {'id': 'UAC-LUA', 'title': 'UAC (EnableLUA) выключен', 'sev': 'high',
     'refs': 'CWE-693 (обход повышения привилегий)',
     'type': 'reg', 'key': r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
     'name': 'EnableLUA', 'want': 1, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA', 1)},
    {'id': 'UAC-PROMPT', 'title': 'UAC без запроса согласия', 'sev': 'medium',
     'refs': 'CWE-693',
     'type': 'reg', 'key': r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
     'name': 'ConsentPromptBehaviorAdmin', 'want': 1, 'cmp': 'ge', 'missing_ok': True,
     'fix': ('reg', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
             'ConsentPromptBehaviorAdmin', 5)},
    {'id': 'LM-LEVEL', 'title': 'Слабая LM/NTLM-политика', 'sev': 'medium',
     'refs': 'CWE-327 (устаревший крипто-протокол аутентификации)',
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'name': 'LmCompatibilityLevel',
     'want': 5, 'cmp': 'ge', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'LmCompatibilityLevel', 5)},
    {'id': 'SMB-SIGN', 'title': 'Подпись SMB не обязательна', 'sev': 'medium',
     'refs': 'CWE-345 (спуфинг/relay-атаки NTLM)',
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
     'name': 'RequireSecuritySignature', 'want': 1, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
             'RequireSecuritySignature', 1)},
    {'id': 'ANON-SAM', 'title': 'Анонимное перечисление SAM разрешено', 'sev': 'medium',
     'refs': 'CWE-200 (утечка информации)',
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'name': 'RestrictAnonymousSAM',
     'want': 1, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RestrictAnonymousSAM', 1)},
    {'id': 'ANON', 'title': 'Анонимный доступ к ресурсам разрешён', 'sev': 'medium',
     'refs': 'CWE-200',
     'type': 'reg', 'key': r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'name': 'RestrictAnonymous',
     'want': 1, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RestrictAnonymous', 1)},
    {'id': 'AUTORUN', 'title': 'AutoRun/AutoPlay не заблокирован', 'sev': 'medium',
     'refs': 'CWE-1188 (вектор Conficker/USB-червей)',
     'type': 'reg', 'key': r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
     'name': 'NoDriveTypeAutoRun', 'want': 255, 'cmp': 'eq', 'missing_ok': False,
     'fix': ('reg', r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
             'NoDriveTypeAutoRun', 255)},
    {'id': 'REMOTE-REG', 'title': 'Служба удалённого реестра включена', 'sev': 'medium',
     'refs': 'CWE-1188 (атакующая поверхность)',
     'type': 'svc', 'svc': 'RemoteRegistry', 'want': 4, 'cmp': 'eq', 'missing_ok': True,
     'fix': ('svc', 'RemoteRegistry', 4)},
    {'id': 'WINRM', 'title': 'Служба WinRM запущена', 'sev': 'medium',
     'refs': 'CWE-1188 (удалённое управление 5985/5986)',
     'type': 'svc', 'svc': 'WinRM', 'want': 2, 'cmp': 'ne', 'missing_ok': True,
     'fix': ('svc', 'WinRM', 4)},
    {'id': 'PS2', 'title': 'PowerShell 2.0 установлен', 'sev': 'low',
     'refs': 'CWE-1104 (даунгрейд-атаки, обход журналирования)',
     'type': 'reg', 'key': r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OptionalFeatures'
                          r'\MicrosoftWindowsPowerShellV2Root',
     'name': 'State', 'want': 1, 'cmp': 'ne', 'missing_ok': True,
     'fix': ('exec', ['dism', '/online', '/disable-feature',
                     '/featurename:MicrosoftWindowsPowerShellV2Root', '/norestart', '/quiet'])},
    {'id': 'DEF-RTP', 'title': 'Real-time защита Defender отключена', 'sev': 'high',
     'refs': 'CWE-693 (восстанавливает модуль M69)',
     'type': 'reg', 'key': r'HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection',
     'name': 'DisableRealtimeMonitoring', 'want': 0, 'cmp': 'eq', 'missing_ok': True, 'fix': None},
    {'id': 'DEF-POL', 'title': 'Политика отключения Defender', 'sev': 'high',
     'refs': 'CWE-693 (восстанавливает модуль M69)',
     'type': 'reg', 'key': r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender',
     'name': 'DisableAntiSpyware', 'want': 0, 'cmp': 'eq', 'missing_ok': True, 'fix': None}
)

# --- Умный анализ приложений (M80) ---
APP_CACHE_DIR_NAMES = {
    'cache', 'caches', 'cache_data', 'code cache', 'gpucache', 'media cache', 'shadercache',
    'grshadercache', 'dawn_cache', 'dawncache', 'graphitedawncache', 'shader_cache', 'optixcache',
    'service worker', 'cachestorage', 'scriptcache', 'blob_storage', 'inetcache', 'webcache',
    'cacheddata', 'cachedextensions', 'cachedprofiles', 'cachedprofiledata', 'tempstate',
    'appcache', 'htmlcache', 'componentmodelcache', 'mediacache', 'thumbcache', 'd3dscache',
    'crashpad', 'browsermetrics', 'compattelrunner', 'deliveryoptimization'
}
APP_TEMP_DIR_NAMES = {'temp', 'tmp', 'tempstate', 'squirrel-temp', 'part-files', 'incomplete', 'staging'}
APP_LOG_DIR_NAMES = {'logs', 'log', 'logfiles', 'log.txt', 'debuglog'}
APP_DUMP_DIR_NAMES = {'minidump', 'minidumps', 'crashdumps', 'crash-reports', 'crashreports',
                      'hanging-crash-reports', 'dumps', 'reportqueue', 'reportarchive'}
APP_INSTALLER_DIR_NAMES = {'installer', 'installers', 'installer2', 'setup', 'packages',
                           'package cache', 'downloads', 'downloader', 'updater', 'update',
                           'updates', 'old', 'backup', 'backups', 'prev', 'packages_cache'}
APP_ANALYSIS_MAX_APPS = 1200
APP_ANALYSIS_TOP = 15
MAX_SIG_CHECKS = 40
SIMILAR_DIR_THRESHOLD = 0.86

# --- Умный анализ сети (M79) ---
EPHEMERAL_PORT_MIN = 49152
TCP_STATES = {
    1: 'CLOSED', 2: 'LISTEN', 3: 'SYN_SENT', 4: 'SYN_RCVD', 5: 'ESTAB', 6: 'FIN_WAIT1',
    7: 'FIN_WAIT2', 8: 'CLOSE_WAIT', 9: 'CLOSING', 10: 'LAST_ACK', 11: 'TIME_WAIT', 12: 'DELETE_TCB'
}
PRIVATE_NET_V4 = (
    ((10, 0, 0, 0), (10, 255, 255, 255)), ((172, 16, 0, 0), (172, 31, 255, 255)),
    ((192, 168, 0, 0), (192, 168, 255, 255)), ((127, 0, 0, 0), (127, 255, 255, 255)),
    ((169, 254, 0, 0), (169, 254, 255, 255)), ((224, 0, 0, 0), (239, 255, 255, 255))
)
NET_REPORT_TOP = 25

# --- Инвентаризация (M81) ---
CERT_STORES = ('ROOT', 'CA', 'MY')
CERT_EXPIRY_SOON_DAYS = 30
MAX_INVENTORY_DRIVERS = 600

SUGGEST_DISK_LOW_PCT = 12
SUGGEST_BIG_CACHE_BYTES = 2 * 1024 ** 3
SUGGEST_AUTORUN_MANY = 25

DEFAULT_SETTINGS = {
    'level': 2, 'min_dedup_size': 1048576, 'similar_threshold': 0.85,
    'compression_age_days': 90, 'quarantine_days': 30, 'excludes': [],
    'scan_timeout_sec': 180, 'max_files_per_dir': 200000,
    'max_depth': 48, 'whitelist_vendors_extra': [], 'protected_extra': [],
    'dry_run': False, 'edge_remove_user_data': False, 'auto_remove_ghosts': True,
    'ransom_auto': True, 'smart_thirdparty': True, 'watch_interval_sec': 30, 'blocklist': []
}
