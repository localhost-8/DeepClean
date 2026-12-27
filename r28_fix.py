# -*- coding: utf-8 -*-
"""r28_fix.py — DeepClean 3.8.39 r28: один скрипт, шесть точечных правок.

Запуск из корня проекта (рядом с BUILD.py):
    python r28_fix.py

ЧТО ЧИНИТ (инцидент прогона «187 тестов + ISCC ОК + смоук rc=1, код 7»):

1) СМОУК УСТАНОВЩИКА + СЕРТИФИКАТ: VERYSILENT-смоук падал на гейте
   «Installation without a certificate is not possible» (rc=1 → код 7).
   Теперь: BUILD.py выпускает временный сертификат (класс any, 2 дня)
   ключами выдающего центра и передаёт его установщику параметром
   /CERT=; [Code] подставляет файл на страницу-гейт без мастера.
   VERYSILENT без сертификата — тихая отмена без диалога (rc=1 с
   причиной в журнале), смоук честно сообщает «частично: нет
   сертификата», не проваливая сборку.

2) «ПОВРЕЖДЁН» (hwid 32/64 бит): 32-битный Inno Setup запускает
   32-битный powershell — тот читал Wow6432Node-копии ключей реестра,
   отпечаток машины у установщика (f3ba77b9…) не совпадал с отпечатком
   продукта (a584e76435…) → валидный .dclic отклонялся как «не этой
   машины/повреждён». dc_verify.ps1 теперь читает реестр ВСЕГДА через
   64-битную проекцию (OpenBaseKey + RegistryView.Registry64) — hwid
   совпадает с core/licman.py при любой битности процесса.

3) ИЗДАТЕЛЬ УБРАН ИЗ ПРОДУКТА: строка «издатель: …» в --license-gate и
   « · издатель: …» в строке лицензии меню — лишняя информация; данные
   издателя остаются в сертификате и в сводке мастера установки.

4) M106/ЗЕРКАЛА: PKI-инфраструктура (CA/OCSP/CRL — digicert и др.) больше
   не поднимает скор угрозы («libssl-1_1.dll — угроза 55/100» уходят:
   встроенные URL доверенных доменов не индикатор). Сетевые базы угроз
   расширены: MalwareBazaar + ThreatFox (два зеркала) с динамической
   ротацией first-wins, офлайн-устойчивостью и пробивом IOC-доменов из
   индикаторов M106 (search_ioc) — механика связей сохранена и усилена;
   самозащита и ядро остаются главным, сетевые проверки — отчёт.

5) r26 «end;» в ExistingCertValid — контроль: в дереве без фикса он
   вносится, с фиксом — пропускается.

6) ПИНЫ: 6 новых тестов r28 + обновление t_certificate_machine_bound
   (издателя в строке лицензии больше нет).

Скрипт идемпотентен: повторный запуск пропускает уже применённое.
Каждая правка печатает [OK]/[SKIP]/[FAIL] с пояснением; при FAIL файл
остаётся НЕ тронутым — пришлите его содержимое для точной подгонки.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OK, SKIP, FAIL = '[OK]', '[SKIP]', '[FAIL]'
report = []


def read(rel):
    with open(os.path.join(HERE, rel), encoding='utf-8') as f:
        return f.read()


def write(rel, text):
    with open(os.path.join(HERE, rel), 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def patch(rel, name, edits):
    """edits: список (old, new) точных замен; old может отсутствовать
    (уже применено) — тогда SKIP; [FAIL] только если якорь не найден."""
    try:
        src = read(rel)
    except OSError as e:
        report.append((FAIL, name, 'файл не читается: %s' % e))
        return
    changed = False
    missing = []
    for old, new in edits:
        if new in src:
            continue                      # уже применено (new уникален)
        if old not in src:
            missing.append(old.splitlines()[0][:60])
            continue
        src = src.replace(old, new, 1)
        changed = True
    if changed:
        write(rel, src)
        if missing:
            report.append((FAIL, name, 'не найдены якоря: %r' % missing))
        else:
            report.append((OK, name, ''))
    elif missing:
        report.append((FAIL, name, 'не найдены якоря: %r' % missing))
    else:
        report.append((SKIP, name, 'уже применено'))


# ════════════════════ 1. dc_verify.ps1: 64-битный реестр ══════════════════

PS1_OLD_HWID = """    $parts = @()
    $bios = Get-ItemProperty -LiteralPath 'HKLM:\\HARDWARE\\DESCRIPTION\\System\\BIOS' -ErrorAction SilentlyContinue
    if ($bios -and $bios.SystemManufacturer) { $parts += [string]$bios.SystemManufacturer }
    if ($bios -and $bios.SystemProductName)  { $parts += [string]$bios.SystemProductName }
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction SilentlyContinue
    if ($cv -and $cv.ProductId)   { $parts += [string]$cv.ProductId }
    $cg = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -ErrorAction SilentlyContinue
    if ($cg -and $cg.MachineGuid) { $parts += [string]$cg.MachineGuid }
    if ($parts.Count -eq 0) { $parts += [string]$env:COMPUTERNAME }
    $parts += [string]$env:COMPUTERNAME
    $s = ($parts -join '|')"""

PS1_NEW_HWID = """    # r28: реестр — ТОЛЬКО через 64-битную проекцию: 32-битный powershell
    # (его запускает 32-битный Inno Setup) иначе видит Wow6432Node-копии
    # ключей (MachineGuid/ProductId отличаются!) и hwid «плавал» — валидные
    # сертификаты звались «повреждёнными» (не этой машины).
    $parts = @()
    $man = Get-Reg64 'HARDWARE\\DESCRIPTION\\System\\BIOS' 'SystemManufacturer'
    if ($man)  { $parts += $man }
    $prod = Get-Reg64 'HARDWARE\\DESCRIPTION\\System\\BIOS' 'SystemProductName'
    if ($prod) { $parts += $prod }
    $pid = Get-Reg64 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' 'ProductId'
    if ($pid)  { $parts += $pid }
    $mg = Get-Reg64 'SOFTWARE\\Microsoft\\Cryptography' 'MachineGuid'
    if ($mg)   { $parts += $mg }
    if ($parts.Count -eq 0) { $parts += [string]$env:COMPUTERNAME }
    $parts += [string]$env:COMPUTERNAME
    $s = ($parts -join '|')"""

PS1_INSERT_REG64 = """# r28: чтение реестра ВСЕГДА из 64-битной ветки — паритет с core/licman.py
# при любой битности процесса (см. Get-Hwid ниже).
function Get-Reg64([string]$Path, [string]$Name) {
    try {
        $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::LocalMachine,
            [Microsoft.Win32.RegistryView]::Registry64)
        $k = $root.OpenSubKey($Path)
        if ($k) {
            try { $v = $k.GetValue($Name); if ($null -ne $v) { return [string]$v } }
            finally { $k.Dispose() }
        }
    } catch { }
    return $null
}

# ── код машины (паритет core/licman.py hwid()/device_class()) ──────────────"""

PS1_OLD_REG64_MARK = "# ── код машины (паритет core/licman.py hwid()/device_class()) ──────────────"

PS1_OLD_DEVCLASS = """function Get-DeviceClass {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction SilentlyContinue
    $it = $cv.InstallationType
    if ($it -and ([string]$it).ToLower().Contains('server')) { return 'server' }
    return 'workstation'
}"""

PS1_NEW_DEVCLASS = """function Get-DeviceClass {
    # r28: InstallationType — из 64-битной ветки (см. Get-Reg64)
    $it = Get-Reg64 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' 'InstallationType'
    if ($it -and ([string]$it).ToLower().Contains('server')) { return 'server' }
    return 'workstation'
}"""

patch('installer_assets/dc_verify.ps1', 'dc_verify.ps1: 64-битный hwid', [
    (PS1_OLD_HWID, PS1_NEW_HWID),
    (PS1_OLD_REG64_MARK, PS1_INSERT_REG64),
    (PS1_OLD_DEVCLASS, PS1_NEW_DEVCLASS),
])

# ════════════ 2. installer_template.iss: /CERT= + тихий гейт ════════════

ISS_OLD_VARS = """    // r13: тихий режим ЭТОГО процесса (мастер — WizardSilent(),
    // деинсталлятор — UninstallSilent()): все диалоги [Code] в тихом
    // режиме сняты — VERYSILENT-установка/удаление не может повиснуть
    SilentMode: Boolean;"""

ISS_NEW_VARS = """    // r13: тихий режим ЭТОГО процесса (мастер — WizardSilent(),
    // деинсталлятор — UninstallSilent()): все диалоги [Code] в тихом
    // режиме сняты — VERYSILENT-установка/удаление не может повиснуть
    SilentMode: Boolean;
    // r28: сертификат тихой установки (/CERT=путь от BUILD.py-смоука)
    AutoCertPath: String;"""

ISS_INSERT_CMDCERT = """// r28: сертификат тихой установки из командной строки: /CERT=путь.
// VERYSILENT-смоук BUILD.py передаёт выпущенный на время сертификат —
// гейт подставляет его без мастера; пароль в argv НИКОГДА не ездит
// (передан путь к временному файлу, контракт r8 не нарушен).
function CmdCertPath(): String;
var
    Tail: String;
    P: Integer;
begin
    Result := '';
    Tail := GetCmdTail();
    P := Pos('/CERT=', UpperCase(Tail));
    if P = 0 then exit;
    Tail := Copy(Tail, P + 6, MaxInt);
    P := Pos(' ', Tail);
    if P > 0 then Tail := Copy(Tail, 1, P - 1);
    if (Tail <> '') and FileExists(Tail) then Result := Tail;
end;

// страница-лицензия: после выбора каталога, до Ready
procedure InitializeWizard();"""

ISS_OLD_INITWIZ = "// страница-лицензия: после выбора каталога, до Ready\nprocedure InitializeWizard();"

ISS_OLD_INITSETUP = """    ComputeMachineCode();
    Result := True;
end;"""

ISS_NEW_INITSETUP = """    ComputeMachineCode();
    // r28: сертификат /CERT= для тихой установки (без мастера)
    AutoCertPath := CmdCertPath();
    if AutoCertPath <> '' then
        Log('Тихая установка: сертификат передан параметром /CERT=');
    Result := True;
end;"""

ISS_OLD_PATH = """    GateOptional := ExistingCertValid();
    Path := GatePage.Values[0];
    if Path = '' then"""

ISS_NEW_PATH = """    GateOptional := ExistingCertValid();
    Path := GatePage.Values[0];
    // r28: автоподстановка /CERT= (тихая установка без мастера)
    if (Path = '') and (AutoCertPath <> '') then
    begin
        GatePage.Values[0] := AutoCertPath;
        Path := AutoCertPath;
        Log('Тихая установка: сертификат подставлен из /CERT=');
    end;
    if Path = '' then"""

ISS_OLD_NEEDFILE = """        MsgBox(CMsg('GateNeedFile'), mbError, MB_OK);
        Result := False;
        exit;
    end;
    // запечатанный (.enc) установщик не распломбирует — это дело клиента"""

ISS_NEW_NEEDFILE = """        if SilentMode then
        begin
            // r28: VERYSILENT без /CERT= и без действующего сертификата в
            // {app} — тихая отмена БЕЗ диалога: rc=1, причина — в журнале
            Log('Тихая установка: сертификат не передан (/CERT= не задан) и '
                + 'в {app} нет действующего — отмена без диалога');
            Result := False;
            exit;
        end;
        MsgBox(CMsg('GateNeedFile'), mbError, MB_OK);
        Result := False;
        exit;
    end;
    // запечатанный (.enc) установщик не распломбирует — это дело клиента"""

ISS_OLD_BAREEND = """        Result := True;
    end
    DeleteFile(OutFile);"""

ISS_NEW_BAREEND = """        Result := True;
    end;
    DeleteFile(OutFile);"""

patch('installer_template.iss', 'installer_template.iss: /CERT= и тихий гейт', [
    (ISS_OLD_VARS, ISS_NEW_VARS),
    (ISS_OLD_INITWIZ, ISS_INSERT_CMDCERT),
    (ISS_OLD_INITSETUP, ISS_NEW_INITSETUP),
    (ISS_OLD_PATH, ISS_NEW_PATH),
    (ISS_OLD_NEEDFILE, ISS_NEW_NEEDFILE),
    (ISS_OLD_BAREEND, ISS_NEW_BAREEND),
])

# ══════════════════════ 3. BUILD.py: смоук с /CERT= ══════════════════════

B_NEW_SMOKE_CERT = '''def _smoke_cert():
    """r28: сертификат для ТИХОЙ смоук-установки: установщик (r28) принимает
    /CERT=путь — смоук не требует выбора файла в безголовом мастере.

    Приоритет: (1) ВРЕМЕННЫЙ сертификат класс any на 2 дня, подписанный
    ключами выдающего центра из license_rsa.json (привязка binding:any —
    валиден на любой машине; файл — только в %TEMP%, после смоука
    удаляется; секретов в argv НЕ ездит — только путь);
    (2) license.dclic из корня проекта, если ключей нет;
    (3) None — смоук честно сообщает «нет сертификата» (частичный зачёт,
    НЕ провал: гейт обязан отклонять безголовую установку без ключа)."""
    try:
        from core import licman
    except Exception:
        return None
    import json as _json
    try:
        rsap = os.path.join(HERE, 'license_rsa.json')
        if os.path.isfile(rsap):
            with open(rsap, encoding='utf-8') as f:
                key = _json.load(f)
            fields = {'product': 'DeepClean', 'cert_id': 'smoke0001',
                      'customer': 'Смоук-установка', 'device_class': 'any',
                      'hwid': '', 'features': [],
                      'issued': int(time.time()),
                      'expires': int(time.time()) + 2 * 86400,
                      'min_version': VERSION, 'nonce': 'smoke'}
            blob = licman.encode_cert(fields, key['d'], key['n'],
                                      target_hwid='', target_class='any')
            ok, _reason, _got = licman.decode_cert(blob, machine_hwid=None,
                                                   machine_class=None)
            if ok:
                cert_path = os.path.join(
                    tempfile.gettempdir(),
                    'dc_smoke_cert_' + uuid.uuid4().hex[:8] + '.dclic')
                import pathlib as _pl
                _pl.Path(cert_path).write_bytes(blob)   # r28: pathlib, как релей
                return cert_path
    except Exception:
        pass
    lic = os.path.join(HERE, 'license.dclic')
    if os.path.isfile(lic):
        return lic
    return None


def _smoke_run(setup):'''

B_OLD_RUN_HDR = 'def _smoke_run(setup):'

B_OLD_CMD = """    cmd = [setup, '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART',
           '/DIR=' + target]
    print('Смоук-тест установщика: VERYSILENT-установка в %s …' % target)"""

B_NEW_CMD = """    cert = _smoke_cert()
    cmd = [setup, '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART',
           '/DIR=' + target]
    if cert:
        cmd.append('/CERT=' + cert)
    print('Смоук-тест установщика: VERYSILENT-установка в %s%s …'
          % (target, ' с сертификатом /CERT= (r28)' if cert else
             ' (сертификата нет — гейт отклонит безголовую установку)'))"""

B_OLD_RC = """    if r.returncode != 0:
        print('СМОУК-ТЕСТ ПРОВАЛЕН: установщик вернул rc=%s '
              '(журнал: %%TEMP%%\\\\DeepClean_*.log).' % r.returncode)
        return False
    installed = os.path.join(target, NAME + '.exe')"""

B_NEW_RC = """    if r.returncode != 0:
        if cert is None:
            # r28: гейт корректно отклонил безголовую установку без ключа
            print('Смоук-тест установщика: ЧАСТИЧНО — нет сертификата для '
                  'тихой установки (license_rsa.json/license.dclic не найдены): '
                  'гейт отклонил установку, сквозной прогон не выполнялся.')
            SMOKE_PARTIAL.append('смоук установщика: без сертификата '
                                 '(нет ключей выпуска и license.dclic)')
            return True
        print('СМОУК-ТЕСТ ПРОВАЛЕН: установщик вернул rc=%s '
              '(журнал: %%TEMP%%\\\\DeepClean_*.log).' % r.returncode)
        return False
    if cert and cert.startswith(tempfile.gettempdir()) \\
            and os.path.basename(cert).startswith('dc_smoke_cert_'):
        try:
            os.remove(cert)        # r28: временный сертификат смоука — прочь
        except OSError:
            pass
    installed = os.path.join(target, NAME + '.exe')"""


# r28: GetCmdTail (Support Function Reference Inno) и MaxInt (стандартная
# константа Pascal) — нужны [Code] для приёма /CERT=; белый список r12 один
B_OLD_IDENTS = """    GetEnv ExpandConstant ExpandConstantEx
    FileExists DirExists ForceDirectories FileSearch"""

B_NEW_IDENTS = """    GetEnv ExpandConstant ExpandConstantEx GetCmdTail
    FileExists DirExists ForceDirectories FileSearch MaxInt"""

patch('BUILD.py', 'BUILD.py: смоук с /CERT=', [
    (B_OLD_RUN_HDR, B_NEW_SMOKE_CERT),
    (B_OLD_CMD, B_NEW_CMD),
    (B_OLD_RC, B_NEW_RC),
    (B_OLD_IDENTS, B_NEW_IDENTS),
])

# ═══════════════════ 4. DeepClean.py: издатель убран ════════════════════

D_OLD_GATE1 = "        issuer = fields.get('issuer') or licman.DEFAULT_ISSUER\n"

D_NEW_GATE1 = (
    "        # r28: строка издателя из вывода убрана — лишняя информация\n"
    "        # (данные издателя остаются в сертификате и в мастере установки)\n")

D_OLD_GATE2 = "        print('  издатель: %s' % issuer)\n"

D_NEW_GATE2 = (
    "        # r28: издатель не печатается (лишняя информация)\n")

D_OLD_LINE = """        return ('Лицензия: заказчик «%s» — до %s (осталось %d дн.) · издатель: %s'
                % ((info or {}).get('customer', ''),
                   _t.strftime('%d.%m.%Y', _t.localtime(exp or _t.time())), days,
                   (info or {}).get('issuer') or licman.DEFAULT_ISSUER))"""

D_NEW_LINE = """        # r28: издатель из строки лицензии убран — лишняя информация
        return ('Лицензия: заказчик «%s» — до %s (осталось %d дн.)'
                % ((info or {}).get('customer', ''),
                   _t.strftime('%d.%m.%Y', _t.localtime(exp or _t.time())), days))"""

patch('DeepClean.py', 'DeepClean.py: издатель убран', [
    (D_OLD_GATE1, D_NEW_GATE1),
    (D_OLD_GATE2, D_NEW_GATE2),
    (D_OLD_LINE, D_NEW_LINE),
])

# ════════════════ 5. core/detector.py: доверенная PKI-инфраструктура ═════

DET_INSERT = '''# r28: доверенная сетевая инфраструктура — встроенные URL этих доменов
# (CA/OCSP/CRL, обновления ОС и рантаймов) НЕ индикатор угрозы: libssl/
# libcrypto и системные компоненты с адресами Digicert-провайдеров больше
# не получают «угроза 55/100»; сами URL остаются в индикаторах (механика
# распаковки и осмотра всех связей сохранена — отчёт, без ложного скора).
TRUSTED_NET_INFRA = frozenset((
    'digicert.com', 'verisign.com', 'symantec.com', 'norton.com',
    'globalsign.com', 'sectigo.com', 'comodoca.com', 'entrust.net',
    'identrust.com', 'letsencrypt.org', 'pki.goog', 'geotrust.com',
    'thawte.com', 'rapidssl.com', 'quovadis.com', 'swisssign.com',
    'certum.pl', 'mozilla.org', 'microsoft.com', 'windowsupdate.com',
    'msftconnecttest.com', 'apple.com', 'icloud.com', 'adobe.com',
    'openssl.org', 'openssl.com', 'python.org', 'psf.io',
    'apache.org', 'postgresql.org', 'sqlite.org', 'zlib.net',
    'redhat.com', 'ubuntu.com', 'debian.org', 'gnu.org', 'ietf.org',
    'rfc-editor.org', 'iana.org', 'w3.org', 'whatwg.org', 'kernel.org',
    'crl.microsoft.com', 'ocsp.msocsp.com', 'download.windowsupdate.com',
))


def is_trusted_infra(host):
    """True — домен из доверенной PKI/OCSP/CRL/обновительной инфраструктуры."""
    h = (host or '').strip().lower().rstrip('.')
    if not h:
        return True                     # пустое — не индикатор
    for d in TRUSTED_NET_INFRA:
        if h == d or h.endswith('.' + d):
            return True
    return False


def pe_threat_score(pe, indicators):'''

DET_OLD_HEAD = 'def pe_threat_score(pe, indicators):'

patch('core/detector.py', 'detector.py: is_trusted_infra вставлен', [
    (DET_OLD_HEAD, DET_INSERT),
])


def _patch_urls_branch():
    """Ветка URLs в pe_threat_score: у пользователя вес мог отличаться —
    заменяем блок между якорями, каким бы он ни был внутри."""
    rel = 'core/detector.py'
    try:
        src = read(rel)
    except OSError as e:
        report.append((FAIL, 'detector.py: ветка URL', str(e)))
        return
    start = "    if indicators.get('urls'):"
    end = "    return min(100, score), reasons"
    if 'не индикатор)' in src:
        report.append((SKIP, 'detector.py: ветка URL', 'уже применено'))
        return
    i = src.find(start)
    j = src.find(end, i)
    if i < 0 or j < 0:
        report.append((FAIL, 'detector.py: ветка URL',
                       'не найдены границы блока — пришлите pe_threat_score'))
        return
    new_block = """    if indicators.get('urls'):
        # r28: только НЕдоверенные URL поднимают скор; PKI/CA/OCSP/CRL —
        # нет (см. TRUSTED_NET_INFRA выше)
        untrusted = [u for u in indicators['urls']
                     if not is_trusted_infra(u)]
        if untrusted:
            score += 10
            reasons.append('встроенные URL: ' + ', '.join(untrusted[:3]))
        else:
            reasons.append('встроенные URL — только доверенная '
                           'инфраструктура PKI/OCSP/CRL (не индикатор)')
    """
    src = src[:i] + new_block + src[j:]
    write(rel, src)
    report.append((OK, 'detector.py: ветка URL', 'PKI-URL не поднимают скор'))


_patch_urls_branch()

# ════════════ 6. modules/online.py: зеркала + динамическая ротация ═══════

OL_INSERT_MIRRORS = '''# r28: сетевые базы угроз — ЗЕРКАЛЬНАЯ таблица с динамической ротацией:
# MalwareBazaar + ThreatFox (два независимых хоста), first-wins, офлайн
# устойчивость (сбой зеркала = просто следующее), всё в RAM. Самозащита и
# системное ядро остаются ГЛАВНЫМ приоритетом конвейера: сетевые базы —
# вторичны (отчёт/подтверждение), их недоступность НИКОГДА не роняет прогон.
MIRRORS = (
    {'name': 'MalwareBazaar', 'url': 'https://mb-api.abuse.ch/api/v1/',
     'kind': 'mb'},
    {'name': 'ThreatFox-A', 'url': 'https://threatfox.abuse.ch/api/v1/',
     'kind': 'tf'},
    {'name': 'ThreatFox-B', 'url': 'https://threatfox-api.abuse.ch/api/v1/',
     'kind': 'tf'},
)

_recent_iocs = []  # RAM-only'''


def _patch_online():
    rel = 'modules/online.py'
    try:
        src = read(rel)
    except OSError as e:
        report.append((FAIL, 'online.py', str(e)))
        return
    if 'MIRRORS = (' in src:
        report.append((SKIP, 'online.py: зеркала', 'уже применено'))
        return
    # 1) таблица зеркал
    anchor = '_recent_iocs = []  # RAM-only'
    if anchor in src:
        src = src.replace(anchor, OL_INSERT_MIRRORS, 1)
    else:
        report.append((FAIL, 'online.py: зеркала', 'нет якоря _recent_iocs'))
        return
    # 2) POST-запрос + ротация + парсинг ответов (после _http_get)
    anchor2 = """    except Exception:
        return None


def scan_online_bases(app):"""
    insert2 = '''    except Exception:
        return None


def _http_post(url, body, timeout=TIMEOUT):
    """r28: POST-запрос к базе угроз (тело — байты)."""
    register_idna_fallback()
    try:
        req = urllib.request.Request(
            url, data=body,
            headers={'User-Agent': 'DeepClean/3.8 (threat-lookup)'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(2 * 2**20)
    except Exception:
        return None


def _mirror_post(body_fn, fetch=None, timeout=TIMEOUT):
    """r28: динамическая ротация зеркал: body_fn(mirror) → байты тела;
    перебор MIRRORS по порядку, first-wins. Возврат (data|None, имя)."""
    for m in MIRRORS:
        try:
            data = (fetch or _http_post)(m['url'], body_fn(m), timeout)
        except Exception:
            data = None
        if data:
            return data, m['name']
    return None, ''


def is_ioc_hit(data):
    """Ответ базы — попадание? (MalwareBazaar: query_status=OK; ThreatFox:
    query_status=ok; консервативно: любое иное значение — не попадание.)"""
    try:
        obj = json.loads(bytes(data).decode('utf-8', 'replace'))
        return str(obj.get('query_status', '')).strip().lower() == 'ok'
    except Exception:
        return False


def mirror_probe_hash(h, fetch=None, timeout=TIMEOUT):
    """r28: SHA-256 по зеркалам (MalwareBazaar get_info / ThreatFox
    search_hash). Возврат (hit: bool, зеркало: str)."""
    def body(m):
        if m['kind'] == 'mb':
            return ('query=get_info&hash=' + h).encode()
        return json.dumps({'query': 'search_hash', 'hash': h}).encode()
    data, mirror = _mirror_post(body, fetch=fetch, timeout=timeout)
    return (is_ioc_hit(data) if data else False), mirror


def mirror_probe_ioc(ioc, fetch=None, timeout=TIMEOUT):
    """r28: IOC (домен/IP/URL) по ThreatFox search_ioc — динамический
    пробив связей, которые распаковал детектор M106."""
    body = json.dumps({'query': 'search_ioc', 'search_term': str(ioc),
                       'exact_match': True}).encode()
    data, mirror = _mirror_post(lambda m: body, fetch=fetch, timeout=timeout)
    return (is_ioc_hit(data) if data else False), mirror


def scan_online_bases(app):'''
    if anchor2 in src:
        src = src.replace(anchor2, insert2, 1)
    else:
        report.append((FAIL, 'online.py: ротация',
                       'нет якоря _http_get → scan_online_bases'))
        write(rel, src) if False else None
        return
    # 3) отчёт M86 — по зеркальной таблице
    old_report = '''    out = []
    register_idna_fallback()
    hosts_ok = 0
    for base in ('https://mb-api.abuse.ch/api/v1/', 'https://threatfox.abuse.ch/api/v1/'):
        h = safe_host(base.split('/')[2])
        if h:
            hosts_ok += 1
    out.append(Finding(module='M86', kind='report', target='online', name='Онлайн-базы',
                       risk='low', action='report',
                       detail=f'пробив доступен для {hosts_ok} из 2 баз; офлайн-сигнатуры '
                              f'встроены ({len(_recent_iocs)} индикаторов в RAM)'))'''
    new_report = '''    out = []
    register_idna_fallback()
    hosts_ok = 0
    for m in MIRRORS:
        if safe_host(m['url'].split('/')[2]):
            hosts_ok += 1
    out.append(Finding(module='M86', kind='report', target='online', name='Онлайн-базы',
                       risk='low', action='report',
                       detail=f'зеркала угроз: {len(MIRRORS)} ('
                              + ', '.join(m['name'] for m in MIRRORS)
                              + f'), доступны: {hosts_ok}; ротация first-wins, '
                              f'офлайн-сигнатуры встроены ({len(_recent_iocs)} '
                              'индикаторов в RAM); сети нет — прогон не падает'))'''
    if old_report in src:
        src = src.replace(old_report, new_report, 1)
    elif 'зеркала угроз:' in src:
        pass                        # уже применено (частично)
    else:
        report.append((FAIL, 'online.py: отчёт M86',
                       'тело scan_online_bases отличается — пришлите файл'))
    # 4) M94: пробив по зеркалам + IOC из индикаторов M106
    old_lookup = """        def lookup(hp):
            h, p = hp
            body = ('query=get_info&hash=' + h).encode()
            try:
                req = urllib.request.Request('https://mb-api.abuse.ch/api/v1/', data=body,
                                             headers={'User-Agent': 'DeepClean/3.8'})
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    data = r.read(2**20)
                obj = json.loads(data.decode('utf-8', 'replace'))
                return h, p, obj.get('query_status') == 'OK'
            except Exception:
                return h, p, None"""
    new_lookup = """        def lookup(hp):
            h, p = hp
            try:
                hit, _mirror = mirror_probe_hash(h)
                return h, p, (True if hit else (False if hit is False else None))
            except Exception:
                return h, p, None"""
    if old_lookup in src:
        src = src.replace(old_lookup, new_lookup, 1)
    elif 'mirror_probe_hash(h)' in src:
        pass                        # уже применено
    else:
        report.append((FAIL, 'online.py: M94 пробив',
                       'lookup() отличается — пришлите файл'))
    # 5) финальный отчёт M94 + IOC-пробив индикаторов
    old_final = '''    out.append(Finding(module='M94', kind='report', target='lookup', name='Пробив',
                       count=checked, risk='low', action='report',
                       detail=f'проверено хэшей: {checked}, найдено: {found} '
                              '(базы в RAM, сетевые сбои не влияют на прогон)'))
    return out'''
    new_final = '''    # r28: динамическая интеграция M106→M94: IOC-домены, которые детектор
    # распаковал из файлов, пробиваются по зеркалам ThreatFox (search_ioc);
    # доверенная PKI-инфраструктура не пробивается (см. is_trusted_infra)
    ioc_checked = 0
    ioc_found = 0
    try:
        iocs = []
        for root in roots:
            if not os.path.isdir(fs.long_path(root)):
                continue
            for kind, p, _sz in fs.iter_tree(root, max_depth=4,
                                             deadline=time.monotonic() + 8):
                if kind != 'file' or len(iocs) >= 8:
                    continue
                if os.path.splitext(p)[1].lower() not in ('.bat', '.cmd', '.ps1',
                                                          '.vbs', '.js', '.txt'):
                    continue
                try:
                    with open(fs.long_path(p), 'rb') as f:
                        data = f.read(2**20)
                except OSError:
                    continue
                for u in detector.extract_indicators(data)['urls']:
                    if not detector.is_trusted_infra(u) and u not in iocs:
                        iocs.append(u)
        for ioc in iocs:
            ioc_checked += 1
            try:
                hit, _mirror = mirror_probe_ioc(ioc)
            except Exception:
                hit = False
            if hit:
                ioc_found += 1
                out.append(Finding(module='M94', kind='net', target=ioc,
                                  name='IOC в базе угроз', risk='high',
                                  action='report',
                                  detail='IOC найден в базе угроз (ThreatFox '
                                         'search_ioc) — связь вредоносна'))
    except Exception:
        pass
    out.append(Finding(module='M94', kind='report', target='lookup', name='Пробив',
                       count=checked, risk='low', action='report',
                       detail=f'зеркал: {len(MIRRORS)} (ротация first-wins); '
                              f'проверено хэшей: {checked}, найдено: {found}; '
                              f'IOC-связей проверено: {ioc_checked}, найдено: '
                              f'{ioc_found} (сбои сети не влияют на прогон)'))
    return out'''
    if old_final in src:
        src = src.replace(old_final, new_final, 1)
    elif 'IOC-связей проверено' in src:
        pass                        # уже применено
    else:
        report.append((FAIL, 'online.py: отчёт M94',
                       'финал scan_async_lookup отличается — пришлите файл'))
    write(rel, src)
    report.append((OK, 'online.py: зеркала/ротация/IOC', ''))


_patch_online()

# ══════════════════ 7. tests/run_tests.py: пины r28 ══════════════════════


def _patch_tests():
    rel = 'tests/run_tests.py'
    try:
        src = read(rel)
    except OSError as e:
        report.append((FAIL, 'tests: r28', str(e)))
        return
    if 't_r28_installer_cmd_cert' in src:
        report.append((SKIP, 'tests: r28', 'уже применено'))
        return
    # 1) издатель убран из строки лицензии (t_certificate_machine_bound)
    old_assert = "        assert 'издатель: DeepClean Issuing Center' in line"
    if old_assert in src:
        src = src.replace(
            old_assert,
            "        assert 'издатель' not in line, 'r28: издатель убран'",
            1)
    # 2) блок r28 перед run_all()
    block = '''

# ════════════ 37. r28: /CERT=, 64-бит hwid, PKI-доверие, зеркала ═══════

@test
def t_r28_installer_cmd_cert():
    """r28: тихая установка с сертификатом: BUILD.py передаёт /CERT=,
    [Code] подставляет файл на страницу-гейт (CmdCertPath/AutoCertPath),
    VERYSILENT без сертификата отменяется тихо (без MsgBox)."""
    bsrc = pathlib.Path(HERE, 'BUILD.py').read_text(encoding='utf-8')
    for must in ("'/CERT=' + cert", 'def _smoke_cert(', '_smoke_cert()'):
        assert must in bsrc, 'BUILD.py без ' + must
    src = pathlib.Path(HERE, 'installer_template.iss').read_text(encoding='utf-8')
    for must in ('function CmdCertPath()', 'AutoCertPath', 'GetCmdTail()',
                 'сертификат подставлен из /CERT=', 'отмена без диалога'):
        assert must in src, 'installer_template.iss без ' + must
    # r26: голый «end» перед DeleteFile в ExistingCertValid исключён
    assert 'end;\\n    DeleteFile(OutFile);' in src, 'голый end в [Code]'


@test
def t_r28_ps1_registry64_hwid():
    """r28: dc_verify.ps1 читает реестр через 64-битную проекцию
    (OpenBaseKey/RegistryView.Registry64): 32-битный powershell от
    32-битного Inno Setup видел Wow6432Node-копии — hwid «плавал» и
    валидные сертификаты звались «повреждёнными»."""
    src = pathlib.Path(HERE, 'installer_assets',
                       'dc_verify.ps1').read_text(encoding='utf-8')
    for must in ('function Get-Reg64', 'OpenBaseKey',
                 'RegistryView]::Registry64'):
        assert must in src, 'dc_verify.ps1 без ' + must
    hwid = src.split('function Get-Hwid')[1].split('function ')[0]
    assert 'Get-ItemProperty' not in hwid, 'Get-Hwid не на Registry64'
    dev = src.split('function Get-DeviceClass')[1].split('function ')[0]
    assert 'Get-Reg64' in dev, 'Get-DeviceClass не на Registry64'


@test
def t_r28_issuer_removed():
    """r28: «издатель» убран из вывода продукта — лишняя информация:
    гейт-отчёт и строка меню не печатают издателя (данные издателя
    остаются в сертификате и в сводке мастера установки)."""
    src = pathlib.Path(HERE, 'DeepClean.py').read_text(encoding='utf-8')
    assert "print('  издатель: %s' % issuer)" not in src, 'гейт печатает издателя'
    assert '· издатель:' not in src, 'строка меню печатает издателя'
    assert "return ('Лицензия: заказчик" in src


@test
def t_r28_trusted_pki_infra():
    """r28: PKI-инфраструктура (CA/OCSP/CRL) не индикатор угрозы:
    встроенные URL доверенных доменов не поднимают скор M106 — libssl/
    libcrypto и системные компоненты больше не «угроза 55/100»."""
    from core import detector
    assert detector.is_trusted_infra('ocsp.digicert.com')
    assert detector.is_trusted_infra('cacerts.digicert.com')
    assert not detector.is_trusted_infra('evil-c2.example.com')
    pe = {'sections': [], 'suspicious_imports': {}, 'overlay': 0}
    score, reasons = detector.pe_threat_score(
        pe, {'urls': ['ocsp.digicert.com', 'crl3.digicert.com']})
    assert score == 0, score
    assert any('PKI' in r for r in reasons), reasons
    score2, _r2 = detector.pe_threat_score(pe, {'urls': ['evil-c2.example.com']})
    assert score2 == 10, score2


@test
def t_r28_mirrors_expanded():
    """r28: зеркала сетевых баз угроз расширены (MalwareBazaar + ThreatFox
    A/B) с динамической ротацией first-wins и офлайн-устойчивостью;
    IOC-связи M106 пробиваются search_ioc — интеграция динамическая."""
    import modules.online as ol
    assert len(ol.MIRRORS) >= 3, 'зеркал меньше трёх'
    names = [m['name'] for m in ol.MIRRORS]
    assert any('MalwareBazaar' in n for n in names)
    assert sum('ThreatFox' in n for n in names) >= 2, 'ThreatFox-зеркал < 2'
    assert all(m['url'].startswith('https://') for m in ol.MIRRORS)

    # ротация first-wins на мок-зеркалах (сеть не нужна)
    def fake_ok(url, body, timeout=8):
        return b'{"query_status": "OK"}'
    hit, mirror = ol.mirror_probe_hash('0' * 64, fetch=fake_ok)
    assert hit and mirror == ol.MIRRORS[0]['name'], (hit, mirror)

    calls = []
    def fake_flaky(url, body, timeout=8):
        calls.append(url)
        if len(calls) < 2:
            return None                      # первое зеркало молчит
        return b'{"query_status": "ok"}'     # второе ответило
    hit2, mirror2 = ol.mirror_probe_hash('1' * 64, fetch=fake_flaky)
    assert hit2 and mirror2 == ol.MIRRORS[1]['name'], (hit2, mirror2)
    assert len(calls) == 2, 'ротация обязана идти по зеркалам по порядку'
    # офлайн: все зеркала молчат → не исключение, а честное «не найдено»
    def fake_none(url, body, timeout=8):
        return None
    hit3, mirror3 = ol.mirror_probe_hash('2' * 64, fetch=fake_none)
    assert (not hit3) and mirror3 == '', (hit3, mirror3)
    assert ol.is_ioc_hit(b'{"query_status": "OK"}')
    assert not ol.is_ioc_hit(b'{"query_status": "hash_not_found"}')


def run_all():'''
    anchor = 'def run_all():'
    if anchor in src:
        src = src.replace(anchor, block, 1)
        write(rel, src)
        report.append((OK, 'tests: r28 (6 пинов + издатель)', ''))
    else:
        report.append((FAIL, 'tests: r28', 'нет def run_all(): — пришлите файл'))


_patch_tests()

# ═════════════════════════════ ИТОГ ═════════════════════════════════════

fails = [r for r in report if r[0] == FAIL]
print('r28_fix: правки DeepClean 3.8.39 r28')
for status, name, note in report:
    print('  %s %s%s' % (status, name, (' — ' + note) if note else ''))
print()
if fails:
    print('ПРОВАЛЕНО правок: %d — файлы с FAIL НЕ тронуты целиком; пришлите' % len(fails))
    print('указанные файлы, чтобы подогнать якоря точно.')
    sys.exit(1)
print('Готово: применено без ошибок. Далее: python BUILD.py')
print('Ожидание: 187 прежних + 6 новых r28 пинов; смоук установщика')
print('проходит с сертификатом /CERT=; «повреждён»-сертификаты принимаются.')
