"""Локальная база индикаторов угроз для сканеров M90-M92 (v3.8.7).

Чистые данные + чистые функции: ни сети, ни реестра, ни файловой системы.
Сканеры подают сюда имена файлов, пути, тексты команд и конфигов — база
возвращает совпадения с ДОКАЗАТЕЛЬСТВАМИ и весами. Ничто не объявляется
вредоносным по одному совпадению: сумма весов формирует уверенность
(1 — низкая, 2-3 — средняя, >=4 — высокая), финальный вердикт всегда
остаётся за пользователем (находки с доказательствами, не «эвристика»).

Состав базы (обновляемый ЛОКАЛЬНЫЙ набор; внешние сетевые базы — M86):
- FAMILIES — семейства по публичным структурным IOC: имена файлов,
  каталоги установки, строки-маркеры в конфигах. Покрытие: RAT/бэкдоры
  (XWorm, AsyncRAT, Remcos, Agent Tesla, Warzone, njRAT, NanoCore,
  DCRat/DarkCrystal, Quasar, DarkGate, SectopRAT (Arechclient),
  ValleyRAT, NetSupport, Venom, Ghost/Orcus/Bit/Lime/Revenge/Parallax/
  Fatal RAT, PlugX, Pupy, Gh0st), стилеры (LummaC2, RedLine, Vidar,
  Raccoon, StealC, Rhadamanthys, MetaStealer, RisePro, Snake, Mystic,
  Aurora, Meduza, DanaBot, Phemedrone, WhiteSnake, Exela, Titan, Blank
  Grabber, Legion, Prynt, StrelaStealer, MassLogger), клипперы (Laplas,
  Venom Clipper), загрузчики/дропперы (Emotet, QakBot, IcedID, Pikabot,
  Latrodectus, Smokeloader, GootLoader, HijackLoader, SystemBC,
  SocGholish, TrickBot, Bumblebee, Amadey, PrivateLoader, Matanbuchus,
  GuLoader, PureCrypter, BatLoader, Raspberry Robin, Gamaredon, Tofsee,
  Cutwail, FormBook/XLoader), банкинг (Dridex, Ursnif/Gozi, ZLoader,
  Grandoreiro, Mekotio, Mispadu, Casbaneiro), вымогатели (LockBit, Qilin,
  RansomHub, Akira, Play, Cl0p, Medusa, Black Basta, BianLian, Rhysida,
  8Base, Cactus, DragonForce, Fog, Babuk, BlackSuit, Hunters International,
  Eldorado, INC Ransom, Knight, Cicada3301, Lynx, Meow, Brain Cipher,
  Embargo), майнеры (скрытые сборки XMRig, SilentCryptoMiner), руткиты
  (r77, Necurs; firmware-семейства — см. ограничения), C2-фреймворки
  (Cobalt Strike, Sliver, Havoc, Mythic, Brute Ratel C4);
- RMM_TOOLS — ЛЕГИТИМНЫЕ средства удалённого доступа и туннелирования
  (AnyDesk, TeamViewer, ConnectWise ScreenConnect, Atera, Splashtop,
  RustDesk, MeshAgent, Tactical RMM, PuTTY, ngrok, cloudflared):
  присутствие ≠ угроза — сканеры оценивают КОНТЕКСТ установки (где лежит,
  есть ли автозапуск), а не сам факт наличия;
- LOLBIN_PATTERNS — паттерны ЗЛОУПОТРЕБЛЕНИЯ встроенными утилитами
  (mshta/certutil/bitsadmin/rundll32/regsvr32/wmic/msiexec/powershell/
  curl) в командах АВТОЗАПУСКА;
- AMSI_MARKS / ETW_MARKS — артефакты обхода телеметрии защиты в скриптах;
- C2_PATTERNS — webhooks/хосты C2-инфраструктуры (Telegram Bot API,
  Discord webhook, pastebin, ngrok/trycloudflare-туннели, raw-gist
  GitHub) в содержимом файлов и командах;
- VULN_DRIVERS — публично известные «приносимые уязвимые драйверы»
  (BYOVD: RTCore64, gdrv, dbutil, msio, ...);
- CLICKFIX_* — артефакты приманок «нажмите Win+R и вставьте строку»
  (ClickFix) в Desktop/Downloads/Temp.

Честные ограничения (сканеры фиксируют их в отчётах):
- точные SHA-256 и мьютексы семейств НЕ включены: без обновляемой внешней
  базы они мгновенно устаревают и дают ложные срабатывания — вместо них
  проверяемые структурные индикаторы (проверка по хэшам — онлайн-модуль
  M86: MalwareBazaar/VirusTotal);
- firmware-уровень (UEFI/PSP: BlackLotus, Bootkitty, CosmicStrand,
  TrickBoot, MosaicRegressor) из работающей ОС не верифицируется —
  M92 честно пишет это ограничение и рекомендует офлайн-проверку прошивки
  и обновления вендора.
"""

import re

# ─── Веса доказательств ────────────────────────────────────────────────────

W_NAME = 1       # совпадение имени файла с IOC семейства
W_DIR = 1        # совпадение каталога установки
W_MARKER = 2     # строка-маркер семейства в содержимом
W_C2 = 2         # C2-инфраструктура (webhook/туннель) в содержимом
W_AUTORUN = 1    # образ зарегистрирован в автозапуске
W_AMSI_ETW = 3   # артефакт обхода AMSI/ETW в скрипте

CATEGORIES = {
    'rat': 'RAT / бэкдор',
    'stealer': 'стилер',
    'clipper': 'клиппер (подмена буфера обмена)',
    'loader': 'загрузчик / дроппер',
    'banker': 'банкинг-троян',
    'ransomware': 'шифровальщик',
    'rootkit': 'руткит / буткит',
    'miner': 'скрытый майнер',
    'c2': 'C2-фреймворк',
}


def _fam(cat, title, names=(), dirs=(), markers=(), notes=''):
    """Собрать запись семейства: категория, заголовок, IOC-наборы."""
    return {'cat': cat, 'title': title, 'names': tuple(names),
            'dirs': tuple(dirs), 'markers': tuple(markers), 'notes': notes}


FAMILIES = {
    # ── RAT / бэкдоры ──────────────────────────────────────────────────
    'xworm': _fam('rat', 'XWorm RAT', ('xworm',), ('xworm',), ('xworm',)),
    'asyncrat': _fam('rat', 'AsyncRAT', ('asyncrat',), ('asyncrat',),
                     ('asyncrat', 'asyncrat client')),
    'remcos': _fam('rat', 'Remcos RAT', ('remcos',), (), ('remcos', 'remcos-')),
    'agenttesla': _fam('rat', 'Agent Tesla (кейлоггер/RAT)', ('agenttesla',), (),
                       ('agenttesla', 'agent tesla')),
    'warzone': _fam('rat', 'Warzone RAT (Ave Maria)', ('warzone',), (),
                    ('warzone rat', 'ave maria')),
    'njrat': _fam('rat', 'njRAT (Bladabindi)', ('njrat',), (), ('njrat', 'njw0rm')),
    'nanocore': _fam('rat', 'NanoCore RAT', ('nanocore',), (), ('nanocore',)),
    'dcrat': _fam('rat', 'DCRat / DarkCrystal RAT', ('dcrat', 'darkcrystal',), (),
                  ('dcrat', 'dc rat', 'darkcrystal')),
    'quasar': _fam('rat', 'Quasar RAT', ('quasar',), ('quasar',),
                   ('quasar', 'quasar.client')),
    'darkgate': _fam('rat', 'DarkGate RAT', ('darkgate',), (), ('darkgate',)),
    'sectoprat': _fam('rat', 'SectoRAT (Arechclient)', ('sectoprat', 'arechclient',),
                      (), ('sectoprat', 'arechclient', 'arech client')),
    'valleyrat': _fam('rat', 'ValleyRAT', ('valleyrat',), (), ('valleyrat', 'valley rat')),
    'netsupport': _fam('rat', 'NetSupport RAT', ('netsupport',), ('netsupport',),
                       ('netsupport manager', 'netsupport rat'),
                       'легитимный продукт, часто злоупотребляется — смотрите контекст'),
    'venomrat': _fam('rat', 'Venom RAT', ('venomrat',), (), ('venomrat', 'venom rat')),
    'ghostrat': _fam('rat', 'Ghost RAT', ('ghostrat',), (), ('ghostrat', 'ghost rat')),
    'gh0strat': _fam('rat', 'Gh0st RAT', ('gh0st',), (), ('gh0st rat', 'gh0strat', 'gh0st')),
    'orcus': _fam('rat', 'Orcus RAT', ('orcus',), (), ('orcus rat', 'orcus')),
    'bitrat': _fam('rat', 'Bit RAT', ('bitrat',), (), ('bitrat',)),
    'limerat': _fam('rat', 'Lime RAT', ('limerat',), (), ('limerat', 'lime rat')),
    'revenrat': _fam('rat', 'Revenge RAT', ('revenrat',), (), ('revenrat', 'revenge rat')),
    'parallax': _fam('rat', 'Parallax RAT', ('parallax',), (), ('parallax rat', 'parallax')),
    'fatalrat': _fam('rat', 'Fatal RAT', ('fatalrat',), (), ('fatalrat', 'fatal rat')),
    'plugx': _fam('rat', 'PlugX (Korplug)', ('plugx', 'korplug',), (), ('plugx', 'korplug')),
    'pupy': _fam('rat', 'Pupy RAT', ('pupy',), (), ('pupy',)),
    # ── C2-фреймворки ──────────────────────────────────────────────────
    'cobaltstrike': _fam('c2', 'Cobalt Strike (Beacon)', ('cobaltstrike', 'beacon',), (),
                         ('cobaltstrike', 'cobalt strike', 'beacon ')),
    'sliver': _fam('c2', 'Sliver C2', ('sliver',), (), ('sliver', 'sliver implant')),
    'havoc': _fam('c2', 'Havoc C2 (Demon)', ('havoc',), (),
                  ('havoc c2', 'havoc demon', 'havoc framework')),
    'mythic': _fam('c2', 'Mythic C2', ('mythic',), (), ('mythic c2', 'mythic agent', 'apollo agent')),
    'bruteratel': _fam('c2', 'Brute Ratel C4', ('bruteratel',), (),
                       ('brute ratel', 'bruteratel', 'badger ')),
    # ── Стилеры ─────────────────────────────────────────────────────────
    'lummac2': _fam('stealer', 'LummaC2 (Lumma)', ('lummac2', 'lumma',), ('lumma',),
                    ('lummac2', 'lumma stealer')),
    'redline': _fam('stealer', 'RedLine Stealer', ('redline',), (), ('redline',)),
    'vidar': _fam('stealer', 'Vidar Stealer', ('vidar',), (), ('vidar',)),
    'raccoon': _fam('stealer', 'Raccoon Stealer', ('raccoon',), (), ('raccoon stealer', 'raccoonv2')),
    'stealc': _fam('stealer', 'StealC', ('stealc',), (), ('stealc',)),
    'rhadamanthys': _fam('stealer', 'Rhadamanthys', ('rhadamanthys',), (), ('rhadamanthys',)),
    'metasteler': _fam('stealer', 'MetaStealer', ('metasteler',), (), ('metasteler', 'meta stealer')),
    'risepro': _fam('stealer', 'RisePro', ('risepro',), (), ('risepro', 'rise pro stealer')),
    'snakestealer': _fam('stealer', 'Snake Stealer', ('snakestealer',), (),
                        ('snakestealer', 'snake stealer')),
    'mysticstealer': _fam('stealer', 'Mystic Stealer', ('mystic',), (), ('mystic stealer')),
    'acreed': _fam('stealer', 'Acreed Stealer', ('acreed',), (), ('acreed stealer', 'acreed')),
    'aurorastealer': _fam('stealer', 'Aurora Stealer', ('aurora',), (), ('aurora stealer')),
    'meduza': _fam('stealer', 'Meduza Stealer', ('meduza',), (), ('meduza stealer')),
    'danabot': _fam('stealer', 'DanaBot', ('danabot',), (), ('danabot', 'dana bot')),
    'phemedrone': _fam('stealer', 'Phemedrone Stealer', ('phemedrone',), (), ('phemedrone',)),
    'whitesnake': _fam('stealer', 'WhiteSnake Stealer', ('whitesnake',), (), ('whitesnake stealer')),
    'exelastealer': _fam('stealer', 'Exela Stealer', ('exela',), (), ('exela stealer')),
    'titanstealer': _fam('stealer', 'Titan Stealer', ('titan',), (), ('titan stealer')),
    'blankgrabber': _fam('stealer', 'Blank Grabber', ('blankgrabber',), (),
                         ('blankgrabber', 'blank grabber')),
    'legionstealer': _fam('stealer', 'Legion Stealer', ('legion',), (), ('legion stealer')),
    'prynt': _fam('stealer', 'Prynt Stealer', ('prynt',), (), ('prynt stealer')),
    'strelastealer': _fam('stealer', 'StrelaStealer', ('strelastealer',), (),
                          ('strelastealer', 'strela stealer')),
    'masslogger': _fam('stealer', 'MassLogger', ('masslogger',), (), ('masslogger',)),
    # ── Клипперы ────────────────────────────────────────────────────────
    'laplas': _fam('clipper', 'Laplas Clipper', ('laplas',), (), ('laplas', 'laplas clipper')),
    'venomclipper': _fam('clipper', 'Venom Clipper', ('venomclip',), (),
                         ('venom clipper', 'venomclip')),
    # ── Загрузчики / дропперы ──────────────────────────────────────────
    'emotet': _fam('loader', 'Emotet', ('emotet',), (), ('emotet',)),
    'qakbot': _fam('loader', 'QakBot (Qbot)', ('qakbot', 'qbot',), (), ('qakbot', 'qbot',)),
    'icedid': _fam('loader', 'IcedID (Bokbot)', ('icedid', 'bokbot',), (), ('icedid', 'bokbot')),
    'pikabot': _fam('loader', 'Pikabot', ('pikabot',), (), ('pikabot',)),
    'latrodectus': _fam('loader', 'Latrodectus', ('latrodectus',), (), ('latrodectus',)),
    'smokeloader': _fam('loader', 'SmokeLoader', ('smokeloader',), (),
                        ('smokeloader', 'smoke loader')),
    'gootloader': _fam('loader', 'GootLoader', ('gootloader',), (), ('gootloader', 'gootkit')),
    'hijackloader': _fam('loader', 'HijackLoader', ('hijackloader',), (), ('hijackloader',)),
    'systembc': _fam('loader', 'SystemBC (прокси-бот)', ('systembc',), (), ('systembc',)),
    'socgholish': _fam('loader', 'SocGholish (FakeUpdates)', ('socgholish',), (),
                       ('socgholish', 'fakeupdates', 'fake updates')),
    'trickbot': _fam('loader', 'TrickBot', ('trickbot',), (), ('trickbot',)),
    'bumblebee': _fam('loader', 'Bumblebee Loader', ('bumblebee',), (), ('bumblebee loader',)),
    'amadey': _fam('loader', 'Amadey', ('amadey',), (), ('amadey',)),
    'privateloader': _fam('loader', 'PrivateLoader', ('privateloader',), (), ('privateloader',)),
    'matanbuchus': _fam('loader', 'Matanbuchus', ('matanbuchus',), (), ('matanbuchus',)),
    'guloader': _fam('loader', 'GuLoader', ('guloader',), (), ('guloader',)),
    'purecrypter': _fam('loader', 'PureCrypter', ('purecrypter',), (), ('purecrypter',)),
    'batloader': _fam('loader', 'BatLoader', ('batloader',), (), ('batloader',)),
    'raspberryrobin': _fam('loader', 'Raspberry Robin', ('raspberryrobin',), (),
                            ('raspberryrobin', 'raspberry robin')),
    'gamaredon': _fam('loader', 'Gamaredon (Pterodo)', ('gamaredon', 'pterodo',), (),
                      ('gamaredon', 'pterodo')),
    'tofsee': _fam('loader', 'Tofsee', ('tofsee',), (), ('tofsee',)),
    'cutwail': _fam('loader', 'Cutwail (спам-бот)', ('cutwail',), (), ('cutwail',)),
    # ── Банкинг-трояны ──────────────────────────────────────────────────
    'dridex': _fam('banker', 'Dridex', ('dridex',), (), ('dridex',)),
    'ursnif': _fam('banker', 'Ursnif (Gozi ISFB)', ('ursnif', 'gozi',), (), ('ursnif', 'gozi', 'isfb')),
    'zloader': _fam('banker', 'ZLoader (Zbot)', ('zloader', 'zbot',), (), ('zloader', 'zbot')),
    'grandoreiro': _fam('banker', 'Grandoreiro', ('grandoreiro',), (), ('grandoreiro',)),
    'mekotio': _fam('banker', 'Mekotio', ('mekotio',), (), ('mekotio',)),
    'mispadu': _fam('banker', 'Mispadu', ('mispadu',), (), ('mispadu',)),
    'casbaneiro': _fam('banker', 'Casbaneiro', ('casbaneiro',), (), ('casbaneiro',)),
    'formbook': _fam('banker', 'FormBook', ('formbook',), (), ('formbook',)),
    'xloader': _fam('banker', 'XLoader (FormBook)', ('xloader',), (), ('xloader',)),
    # ── Вымогатели ──────────────────────────────────────────────────────
    'lockbit': _fam('ransomware', 'LockBit', ('lockbit',), (), ('lockbit', 'lockbit3.0')),
    'qilin': _fam('ransomware', 'Qilin (Agenda)', ('qilin',), (), ('qilin',)),
    'ransomhub': _fam('ransomware', 'RansomHub', ('ransomhub',), (), ('ransomhub',)),
    'akira': _fam('ransomware', 'Akira', ('akira',), (), ('akira', 'akira ransomware')),
    'playransom': _fam('ransomware', 'Play Ransomware', ('playransom',), (),
                       ('play ransomware', 'playransom')),
    'cl0p': _fam('ransomware', 'Cl0p', ('cl0p', 'clop',), (), ('cl0p', 'clop')),
    'medusaransom': _fam('ransomware', 'Medusa Ransomware', ('medusaransom',), (),
                         ('medusa ransomware', 'medusa locker')),
    'blackbasta': _fam('ransomware', 'Black Basta', ('blackbasta',), (), ('blackbasta', 'black basta')),
    'bianlian': _fam('ransomware', 'BianLian', ('bianlian',), (), ('bianlian',)),
    'rhysida': _fam('ransomware', 'Rhysida', ('rhysida',), (), ('rhysida',)),
    'eightbase': _fam('ransomware', '8Base', ('8base',), (), ('8base',)),
    'cactusransom': _fam('ransomware', 'Cactus Ransomware', ('cactusransom',), (),
                         ('cactus ransomware', 'cactusransom')),
    'dragonforce': _fam('ransomware', 'DragonForce', ('dragonforce',), (), ('dragonforce',)),
    'fogransom': _fam('ransomware', 'Fog Ransomware', ('fogransom',), (), ('fog ransomware',)),
    'babuk': _fam('ransomware', 'Babuk', ('babuk',), (), ('babuk',)),
    'blacksuit': _fam('ransomware', 'BlackSuit', ('blacksuit',), (), ('blacksuit', 'black suit')),
    'hunters': _fam('ransomware', 'Hunters International', ('huntersinternational',), (),
                    ('hunters international', 'huntersinternational')),
    'eldoradoransom': _fam('ransomware', 'Eldorado Ransomware', ('eldoradoransom',), (),
                           ('eldorado ransomware', 'eldoradoransom')),
    'incransom': _fam('ransomware', 'INC Ransom', ('incransom',), (), ('incransom', 'inc ransom')),
    'knight': _fam('ransomware', 'Knight (Cyclops)', ('knightransom',), (),
                   ('knight ransomware', 'cyclops')),
    'cicada3301': _fam('ransomware', 'Cicada3301', ('cicada3301',), (), ('cicada3301',)),
    'lynx': _fam('ransomware', 'Lynx Ransomware', ('lynxransom',), (), ('lynx ransomware',)),
    'meow': _fam('ransomware', 'Meow Ransomware', ('meowransom',), (), ('meow ransomware',)),
    'braincipher': _fam('ransomware', 'Brain Cipher', ('braincipher',), (),
                        ('braincipher', 'brain cipher')),
    'embargo': _fam('ransomware', 'Embargo Ransomware', ('embargoransom',), (),
                    ('embargo ransomware', 'embargoransom')),
    # ── Майнеры ────────────────────────────────────────────────────────
    'xmrig': _fam('miner', 'XMRig (скрытая сборка)', ('xmrig',), ('xmrig',),
                   ('xmrig', 'stratum+tcp', 'randomx'),
                   'легитимный майнер отличаем по контексту: пользовательский '
                   'каталог/автозапуск без вашего ведома = несанкционированный майнинг'),
    'silentcryptominer': _fam('miner', 'SilentCryptoMiner', ('silentcryptominer',), (),
                              ('silentcryptominer', 'silent crypto miner')),
    'coinminer': _fam('miner', 'CoinMiner (generic)', ('coinminer',), (), ('coinminer',)),
    # ── Руткиты / буткиты ──────────────────────────────────────────────
    'r77': _fam('rootkit', 'r77 rootkit (fileless)', ('r77',), ('r77',), ('r77',),
                'безфайловый: детект — fileless-стейджер в автозапуске (M92)'),
    'necurs': _fam('rootkit', 'Necurs rootkit', ('necurs',), (), ('necurs',)),
    'blacklotus': _fam('rootkit', 'BlackLotus (UEFI-буткит)', ('blacklotus',), (),
                       ('blacklotus', 'black lotus'),
                       'UEFI-уровень: из ОС не верифицируется — офлайн-проверка прошивки'),
    'bootkitty': _fam('rootkit', 'Bootkitty (UEFI)', ('bootkitty',), (), ('bootkitty',),
                      'UEFI-уровень: из ОС не верифицируется'),
    'cosmicstrand': _fam('rootkit', 'CosmicStrand (UEFI)', ('cosmicstrand',), (),
                         ('cosmicstrand',), 'UEFI-уровень: из ОС не верифицируется'),
    'trickboot': _fam('rootkit', 'TrickBoot', ('trickboot',), (), ('trickboot',),
                      'проверка SPI/BIOS из ОС недоступна — вендорные утилиты'),
    'mosaicregressor': _fam('rootkit', 'MosaicRegressor', ('mosaicregressor',), (),
                            ('mosaicregressor',), 'UEFI-уровень: из ОС не верифицируется'),
}

# ─── Легитимные RMM/туннели — контекст, не вердикт ────────────────────────
# Формат: ключ → (заголовок, имена файлов, каталоги-подсказки).
RMM_TOOLS = {
    'anydesk': ('AnyDesk', ('anydesk',), ('anydesk',)),
    'teamviewer': ('TeamViewer', ('teamviewer',), ('teamviewer',)),
    'screenconnect': ('ConnectWise ScreenConnect', ('screenconnect',), ('screenconnect client',)),
    'atera': ('Atera', ('ateraagent', 'atera',), ('atera',)),
    'splashtop': ('Splashtop', ('splashtop', 'srserver', 'strwinclt'), ('splashtop',)),
    'rustdesk': ('RustDesk', ('rustdesk',), ('rustdesk',)),
    'meshagent': ('MeshAgent (MeshCentral)', ('meshagent', 'meshservice'), ('meshagent',)),
    'tacticalrmm': ('Tactical RMM', ('tacticalrmm', 'trmm-agent'), ('tacticalrmm',)),
    'putty': ('PuTTY', ('putty',), ()),
    'ngrok': ('ngrok-туннель', ('ngrok',), ('ngrok2', 'ngrok-agent')),
    'cloudflared': ('Cloudflare Tunnel (cloudflared)', ('cloudflared',), ('.cloudflared',)),
}

# ─── Злоупотребление LOLBins в командах АВТОЗАПУСКА ────────────────────────
# Формат: (описание, риск, компилированный шаблон).
LOLBIN_PATTERNS = (
    ('mshta исполняет удалённый скрипт', 'high',
     re.compile(r'\bmshta(\.exe)?\b[^\n]*https?://', re.I)),
    ('certutil скачивает файл (-urlcache)', 'high',
     re.compile(r'\bcertutil(\.exe)?\b[^\n]*-(urlcache|furl)\b[^\n]*https?://', re.I)),
    ('bitsadmin переносит файл из сети', 'high',
     re.compile(r'\bbitsadmin(\.exe)?\b[^\n]*/transfer\b[^\n]*https?://', re.I)),
    ('rundll32 исполняет javascript', 'high',
     re.compile(r'\brundll32(\.exe)?\b[^\n]*javascript:', re.I)),
    ('regsvr32 исполняет сетевой .sct (squiblydoo)', 'high',
     re.compile(r'\bregsvr32(\.exe)?\b[^\n]*(scrobj\.dll|https?://[^\n]*\.sct\b)', re.I)),
    ('wmic создаёт процесс', 'medium',
     re.compile(r'\bwmic(\.exe)?\b[^\n]*process\s+call\s+create\b', re.I)),
    ('msiexec ставит пакет из сети', 'medium',
     re.compile(r'\bmsiexec(\.exe)?\b[^\n]*https?://', re.I)),
    ('powershell: скрытое окно', 'medium',
     re.compile(r'\bpowershell(\.exe)?\b[^\n]*\s-w\s+(hidden|1)\b', re.I)),
    ('powershell: скачивает и исполняет из сети (IEX)', 'high',
     re.compile(r'\bpowershell(\.exe)?\b[^\n]*(iex|invoke-expression|downloadstring|'
                r'invoke-webrequest|start-bitstransfer)[^\n]*https?://', re.I)),
    ('curl/wget кладёт файл из сети', 'medium',
     re.compile(r'\b(curl|wget)(\.exe)?\b[^\n]*-o\b[^\n]*https?://', re.I)),
)

# ─── Артефакты обхода телеметрии защиты в скриптах ────────────────────────
AMSI_MARKS = ('amsiinitfailed', 'amsiutils', 'system.management.automation.amsiutils')
ETW_MARKS = ('etweventwrite', 'etwpatchfunctiontable')

# ─── C2-инфраструктура в содержимом/командах ──────────────────────────────
C2_PATTERNS = (
    ('Discord webhook', re.compile(
        r'https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}')),
    ('Telegram Bot API', re.compile(r'https?://api\.telegram\.org/bot[\w:-]+/send\w*')),
    ('Pastebin-payload', re.compile(r'https?://(?:www\.)?pastebin\.com/(?:raw/)?[\w]{6,16}')),
    ('ngrok-туннель', re.compile(r'https?://[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)')),
    ('Cloudflare quick tunnel', re.compile(r'https?://[\w-]+\.trycloudflare\.com')),
    ('GitHub raw/gist payload', re.compile(
        r'https?://(?:raw\.githubusercontent|gist\.githubusercontent)\.com/[\w./-]+')),
)

# ─── BYOVD: публично известные приносимые уязвимые драйверы ────────────────
# Формат: имя файла → (заголовок, чем опасен). Список НЕ полный — публичные
# loldrivers-наборы шире; здесь — самые частые в атаках.
VULN_DRIVERS = {
    'rtcore64.sys': ('RTCore64 (MSI Afterburner)', 'прямой доступ RWX к памяти из юзер-режима'),
    'gdrv.sys': ('gdrv (Gigabyte)', 'произвольная запись в память ядра'),
    'dbutil_2_3.sys': ('dbutil 2.3 (Dell)', 'CVE-2021-21551: чтение/запись ядра'),
    'dbutil.sys': ('dbutil (Dell)', 'CVE-2021-21551: чтение/запись ядра'),
    'msio.sys': ('msio (MSI)', 'произвольная запись в память ядра'),
    'ene.sys': ('ENE io (RGB-подсветка)', 'публичный BYOVD-модуль EDR-Killer'),
    'asio.sys': ('ASIO (ASUS)', 'небезопасный доступ к портам IO'),
    'asio2.sys': ('ASIO2 (ASUS)', 'небезопасный доступ к портам IO'),
    'asio3.sys': ('ASIO3 (ASUS)', 'небезопасный доступ к портам IO'),
    'procexp.sys': ('Process Explorer (Sysinternals)',
                    'подписан, но используется для остановки защитных процессов'),
    'processhacker.sys': ('Process Hacker', 'открытие произвольных процессов/драйверов'),
    'kprocesshacker.sys': ('Kernel Process Hacker', 'остановка процессов защиты'),
}

# ─── ClickFix: приманка «нажмите Win+R и вставьте строку» ─────────────────
CLICKFIX_KEYCOMBO = ('win + r', 'win+r', 'клавиш win', 'нажмите win')
CLICKFIX_CLIPBOARD = ('ctrl + v', 'ctrl+v', 'вставьте', 'скопируйте')
CLICKFIX_RUNNER = ('powershell', 'cmd.exe', 'iex ', 'invoke-expression', 'irm ', 'base64',
                   'encodedcommand')

# ─── Чистые функции матчинга ──────────────────────────────────────────────

def iter_families():
    """Отсортированные ключи всех семейств базы."""
    return sorted(FAMILIES)


def by_category(cat):
    """Ключи семейств заданной категории (rat/stealer/loader/...)."""
    return [k for k, d in FAMILIES.items() if d['cat'] == cat]


def describe(key):
    """Человекочитаемое описание семейства: заголовок, категория, IOC-состав."""
    d = FAMILIES.get(key)
    if not d:
        return ''
    parts = [f"{d['title']} [{CATEGORIES.get(d['cat'], d['cat'])}]"]
    if d['names']:
        parts.append('IOC-имена: ' + ', '.join(d['names']))
    if d['dirs']:
        parts.append('IOC-каталоги: ' + ', '.join(d['dirs']))
    if d['markers']:
        parts.append('IOC-маркеры: ' + ', '.join(d['markers']))
    if d['notes']:
        parts.append(d['notes'])
    return '; '.join(parts)


def match_file(name, dirpath=''):
    """Совпадения семейств по имени файла и каталогу.

    Возвращает {ключ_семейства: [(тип, маркер, вес), ...]} — типы
    'имя файла' и 'каталог'. Одна находка — одно доказательство на тип.
    """
    low_name = str(name).lower()
    low_dir = str(dirpath).lower()
    out = {}
    for key, d in FAMILIES.items():
        ev = []
        for mk in d['names']:
            if mk in low_name:
                ev.append(('имя файла', mk, W_NAME))
                break
        for mk in d['dirs']:
            if mk in low_dir:
                ev.append(('каталог', mk, W_DIR))
                break
        if ev:
            out[key] = ev
    return out


def content_matches(text):
    """Совпадения в тексте: [(kind, label, mark, weight, family|None)].

    kind: 'marker' (семейство) | 'c2' | 'amsi' | 'etw'. Сканеры фильтруют
    по своим доменам: M90 берёт marker/c2, M91 — amsi/etw (+ c2 в командах
    автозапуска).
    """
    low = str(text).lower()
    out = []
    for key, d in FAMILIES.items():
        for mk in d['markers']:
            if mk in low:
                out.append(('marker', d['title'], mk, W_MARKER, key))
                break
    for mk in AMSI_MARKS:
        if mk in low:
            out.append(('amsi', 'обход AMSI', mk, W_AMSI_ETW, None))
    for mk in ETW_MARKS:
        if mk in low:
            out.append(('etw', 'патчинг ETW', mk, W_AMSI_ETW, None))
    for label, rx in C2_PATTERNS:
        m = rx.search(low)
        if m:
            out.append(('c2', label, m.group(0)[:70], W_C2, None))
    return out


def lolbin_matches(cmd):
    """Злоупотребление LOLBins в командной строке: [(описание, риск)]."""
    text = str(cmd)
    return [(label, risk) for label, risk, rx in LOLBIN_PATTERNS if rx.search(text)]


def encoded_ps(cmd):
    """Скрытый/encoded PowerShell (fileless-стейджер): (bool, описание).

    Признаки: -enc/-encodedcommand, скрытое окно -w hidden, -nop(rofile),
    -noni(nteractive). По одному — норма для сценариев; стейджеры
    комбинируют несколько — M92 докладывает комбинации.
    """
    low = str(cmd).lower()
    if 'powershell' not in low:
        return False, ''
    marks = []
    if re.search(r'\s-(e|enc|encodedcommand)\b', low):
        marks.append('encoded')
    if re.search(r'\s-w\s+(hidden|1)\b', low):
        marks.append('скрытое окно')
    if re.search(r'\s-noninteractive\b', low):
        marks.append('-noninteractive')
    if re.search(r'\s-nop(rofile)?\b', low):
        marks.append('-noprofile')
    return bool(marks), ', '.join(marks)


def rmm_match(name, dirpath=''):
    """Легитимный RMM-инструмент по имени файла/каталогу: (ключ, заголовок) или None.

    Только идентификация инструмента — присутствие само по себе НЕ
    является угрозой; контекст установки оценивает сканер M90.
    """
    low_name = str(name).lower()
    low_dir = str(dirpath).lower()
    for key, (title, names, dirs) in RMM_TOOLS.items():
        for mk in names:
            if mk in low_name:
                return key, title
        for mk in dirs:
            if mk in low_dir:
                return key, title
    return None


def clickfix_score(text):
    """ClickFix-приманка в тексте: (число групп признаков, [метки]).

    Группы: нажатие клавиш (Win+R), буфер обмена (Ctrl+V/вставьте),
    исполнитель (powershell/IEX/base64). Настоящая приманка задевает
    и «кнопки», и исполнителя — сканер требует >=2 групп.
    """
    low = str(text).lower()
    groups, marks = 0, []
    hit = [m for m in CLICKFIX_KEYCOMBO if m in low]
    if hit:
        groups += 1
        marks.append('клавиши Win+R: ' + hit[0])
    hit = [m for m in CLICKFIX_CLIPBOARD if m in low]
    if hit:
        groups += 1
        marks.append('буфер обмена: ' + hit[0])
    hit = [m for m in CLICKFIX_RUNNER if m in low]
    if hit:
        groups += 1
        marks.append('исполнитель: ' + hit[0])
    return groups, marks
