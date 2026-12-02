import argparse
import os
import subprocess
import sys

KIT_ROOTS = (
    r'C:\Program Files (x86)\Windows Kits\10\bin',
    r'C:\Program Files\Windows Kits\10\bin',
)


def find_signtool():
    """Ищет signtool.exe из Windows SDK на машине сборки.

    Перебирает каталоги Windows Kits по убыванию версии и возвращает путь
    к первому найденному x64/signtool.exe; при отсутствии SDK рассчитывает
    на signtool.exe из PATH, иначе возвращает None.
    """
    cands = []
    for root in KIT_ROOTS:
        if os.path.isdir(root):
            for ver in sorted(os.listdir(root), reverse=True):
                p = os.path.join(root, ver, 'x64', 'signtool.exe')
                if os.path.isfile(p):
                    cands.append(p)
    for p in ('signtool.exe',):
        cands.append(p)
    return cands[0] if cands else None


def main():
    """Точка входа утилиты подписи кода DeepClean через signtool.

    Собирает команду signtool sign (SHA256, RFC-таймстамп) с сертификатом
    из хранилища (--thumbprint), PFX-файла (--pfx/--password) или
    автоматическим выбором (/a) и запускает её для указанного файла.
    Возвращает код выхода signtool либо 2 (не Windows / SDK не найден).
    """
    ap = argparse.ArgumentParser(prog='sign', description='Подпись кода DeepClean (signtool)')
    ap.add_argument('file', help='исполняемый файл для подписи (exe после PyInstaller)')
    ap.add_argument('--thumbprint', help='SHA-1 отпечаток сертификата из хранилища')
    ap.add_argument('--pfx', help='PFX-файл сертификата')
    ap.add_argument('--password', help='пароль PFX')
    ap.add_argument('--timestamp', default='http://timestamp.digicert.com')
    args = ap.parse_args()
    if os.name != 'nt':
        print('sign.py работает только в Windows.')
        return 2
    st = find_signtool()
    if not st:
        print('signtool.exe не найден (установите Windows SDK).')
        return 2
    cmd = [st, 'sign', '/fd', 'SHA256', '/td', 'SHA256', '/tr', args.timestamp]
    if args.thumbprint:
        cmd += ['/sha1', args.thumbprint]
    elif args.pfx:
        cmd += ['/f', args.pfx]
        if args.password:
            cmd += ['/p', args.password]
    else:
        cmd += ['/a']
    cmd.append(args.file)
    print(' '.join(cmd))
    r = subprocess.run(cmd)
    return r.returncode


if __name__ == '__main__':
    sys.exit(main())
