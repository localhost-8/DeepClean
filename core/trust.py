import ctypes
from ctypes import (POINTER, Structure, byref, c_ulong, c_ushort, c_void_p, c_wchar_p, c_ubyte)

from core import winapi

NT = winapi.NT

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATE_ACTION_VERIFY = 1
WTD_STATE_ACTION_CLOSE = 2
WTD_USE_IE_TRUST = 0x400

# ── Константы crypt32 для извлечения подписанта подписи PE (v3.8.3) ──
# значения из wincrypt.h (mingw-w64/Windows SDK)
CERT_QUERY_OBJECT_FILE = 1
CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 0x400   # 1 << 10: вложенная подпись PE
CERT_QUERY_FORMAT_FLAG_BINARY = 1
CMSG_SIGNER_INFO_PARAM = 6
X509_ASN_ENCODING = 0x1
PKCS_7_ASN_ENCODING = 0x10000
CERT_FIND_SUBJECT_CERT = 11 << 16                     # CERT_COMPARE_SUBJECT_CERT << 16
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

WINTRUST_ACTION_GENERIC_VERIFY_V2 = (0x00AAC56B, 0xCD44, 0x11D0, (0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


class WinTrustError(Exception):
    """Ошибка проверки цифровой подписи через WinVerifyTrust.

    Зарезервированное исключение модуля trust; сами вызовы WinAPI
    возвращают коды, а не возбуждают его.
    """


if NT:
    class GUID(Structure):
        """ctypes-структура GUID для идентификации политики WinVerifyTrust.

        Хранит WINTRUST_ACTION_GENERIC_VERIFY_V2 — действие проверки
        Authenticode-подписи файла.
        """
        _fields_ = [('Data1', c_ulong), ('Data2', c_ushort), ('Data3', c_ushort), ('Data4', c_ubyte * 8)]

    class WINTRUST_FILE_INFO(Structure):
        """ctypes-структура WINTRUST_FILE_INFO: проверяемый файл.

        Содержит размер структуры, путь pcwszFilePath и опциональный
        дескриптор файла; передаётся через pFile в WINTRUST_DATA.
        """
        _fields_ = [('cbStruct', c_ulong), ('pcwszFilePath', c_wchar_p), ('hFile', c_void_p),
                    ('pgKnownSubject', c_void_p)]

    class WINTRUST_DATA(Structure):
        """ctypes-структура WINTRUST_DATA: параметры вызова WinVerifyTrust.

        Настраивается на безинтерфейсную проверку файла (WTD_UI_NONE) без
        проверки отзыва сертификата, с открытием/закрытием состояния.
        """
        _fields_ = [
            ('cbStruct', c_ulong), ('pPolicyCallbackData', c_void_p), ('pSIPClientData', c_void_p),
            ('dwUIChoice', c_ulong), ('fdwRevocationChecks', c_ulong), ('dwUnionChoice', c_ulong),
            ('pFile', POINTER(WINTRUST_FILE_INFO)), ('dwStateAction', c_ulong), ('hWVTStateData', c_void_p),
            ('pwszURLReference', c_wchar_p), ('dwProvFlags', c_ulong), ('dwUIContext', c_ulong)
        ]

    _wt = winapi.wintrust
    if _wt is not None:
        _wt.WinVerifyTrust.argtypes = [c_void_p, POINTER(GUID), POINTER(WINTRUST_DATA)]

    class CRYPT_BLOB(Structure):
        """ctypes-структура CRYPTOAPI_BLOB (CRYPT_DATA_BLOB): cbData + pbData.

        DER-закодированные байты издателя/серийного номера сертификата;
        та же раскладка у CERT_NAME_BLOB и CRYPT_INTEGER_BLOB.
        """
        _fields_ = [('cbData', c_ulong), ('pbData', c_void_p)]

    class CRYPT_ALGORITHM_IDENTIFIER(Structure):
        """ctypes-структура CRYPT_ALGORITHM_IDENTIFIER: OID + параметры."""
        _fields_ = [('pszObjId', ctypes.c_char_p), ('Parameters', CRYPT_BLOB)]

    class CMSG_SIGNER_INFO(Structure):
        """Префикс структуры CMSG_SIGNER_INFO: версия, издатель, серийник.

        Для поиска сертификата подписанта используются только первые
        три поля — их смещения (0/8/24) совпадают с настоящей структурой.
        """
        _fields_ = [('dwVersion', c_ulong), ('Issuer', CRYPT_BLOB),
                    ('SerialNumber', CRYPT_BLOB), ('HashAlgorithm', CRYPT_ALGORITHM_IDENTIFIER)]

    class CERT_INFO(Structure):
        """Префикс структуры CERT_INFO до Issuer включительно.

        CertFindCertificateInStore(CERT_FIND_SUBJECT_CERT) читает из
        CERT_INFO только SerialNumber (смещение 8) и Issuer (48) —
        смещения в этом префиксе совпадают с настоящей структурой.
        """
        _fields_ = [('dwVersion', c_ulong), ('SerialNumber', CRYPT_BLOB),
                    ('SignatureAlgorithm', CRYPT_ALGORITHM_IDENTIFIER), ('Issuer', CRYPT_BLOB)]


def verify_file(path):
    """Проверить Authenticode-подпись файла через WinVerifyTrust (без UI).

    Использует политику GENERIC_VERIFY_V2, отключает диалоги (WTD_UI_NONE)
    и проверку отзыва; после проверки состояние закрывается повторным
    вызовом (WTD_STATE_ACTION_CLOSE). Возвращает True (подпись валидна),
    False (невалидна/отсутствует) или None (не-Windows, нет wintrust,
    ошибка вызова).
    """
    if not NT or winapi.wintrust is None:
        return None
    try:
        action = GUID(*WINTRUST_ACTION_GENERIC_VERIFY_V2)
        fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(path), None, None)
        wd = WINTRUST_DATA()
        wd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        wd.dwUIChoice = WTD_UI_NONE
        wd.fdwRevocationChecks = WTD_REVOKE_NONE
        wd.dwUnionChoice = WTD_CHOICE_FILE
        wd.pFile = POINTER(WINTRUST_FILE_INFO)(fi)
        wd.dwStateAction = WTD_STATE_ACTION_VERIFY
        rc = winapi.wintrust.WinVerifyTrust(None, byref(action), byref(wd))
        wd.dwStateAction = WTD_STATE_ACTION_CLOSE
        winapi.wintrust.WinVerifyTrust(None, byref(action), byref(wd))
        return rc == 0
    except Exception:
        return None


def signer_subject(path):
    """Извлечь субъект подписавшего сертификата из подписи PE-файла.

    Канонический поток Windows (как в Get-AuthenticodeSignature):
    CryptQueryObject (11 параметров, флаг PKCS7_SIGNED_EMBED) даёт
    хранилище сертификатов и дескриптор PKCS7-сообщения;
    CryptMsgGetParam(CMSG_SIGNER_INFO) — издателя и серийный номер
    подписанта; CertFindCertificateInStore(CERT_FIND_SUBJECT_CERT) —
    контекст сертификата; CertGetNameStringW(SIMPLE_DISPLAY) — имя.
    v3.8.2 и раньше вызов был сдвинут на один слот от настоящего
    прототипа из 11 параметров и использовал флаг PKCS7_SIGNED
    (отсоединённая подпись) вместо EMBED — на настоящей Windows
    функция всегда возвращала None. Всё освобождается в finally.
    Возвращает строку субъекта либо None (нет подписи, не-Windows,
    ошибка).
    """
    if not NT or winapi.crypt32 is None:
        return None
    c32 = winapi.crypt32
    store = ctypes.c_void_p()
    msg = ctypes.c_void_p()
    try:
        enc = ctypes.c_ulong(0)
        ok = c32.CryptQueryObject(CERT_QUERY_OBJECT_FILE, str(path),
                                  CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                  CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                                  ctypes.byref(enc), None, None,
                                  ctypes.byref(store), ctypes.byref(msg), None)
        if not ok or not store.value or not msg.value:
            return None
        # 1) издатель + серийный номер подписанта из PKCS7-сообщения
        need = ctypes.c_ulong(0)
        if not c32.CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None,
                                    ctypes.byref(need)) or not need.value:
            return None
        if need.value < ctypes.sizeof(CMSG_SIGNER_INFO):
            return None
        sbuf = ctypes.create_string_buffer(need.value)
        if not c32.CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, sbuf,
                                    ctypes.byref(need)):
            return None
        si = ctypes.cast(sbuf, ctypes.POINTER(CMSG_SIGNER_INFO)).contents
        ci = CERT_INFO()
        ci.SerialNumber.cbData = si.SerialNumber.cbData
        ci.SerialNumber.pbData = si.SerialNumber.pbData
        ci.Issuer.cbData = si.Issuer.cbData
        ci.Issuer.pbData = si.Issuer.pbData
        # 2) сертификат подписанта в хранилище сообщения
        ctx = c32.CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                             0, CERT_FIND_SUBJECT_CERT,
                                             ctypes.byref(ci), None)
        if not ctx:
            return None
        try:
            # 3) отображаемое имя субъекта сертификата
            n = c32.CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None, 0)
            if n <= 1:
                return None
            buf = ctypes.create_unicode_buffer(n + 4)
            if not c32.CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None,
                                          buf, n + 4):
                return None
            return buf.value or None
        finally:
            c32.CertFreeCertificateContext(ctx)
    except Exception:
        return None
    finally:
        if msg.value:
            try:
                c32.CryptMsgClose(msg)
            except Exception:
                pass
        if store.value:
            try:
                c32.CertCloseStore(store, 0)
            except Exception:
                pass


def vendor_of(path, extra_vendors=()):
    """Определить издателя файла по субъекту подписи.

    Ищет вхождение одного из VENDOR_ALLOWLIST (+ extra_vendors) в нижний
    регистр субъекта; возвращает совпавшего вендора, иначе полный субъект,
    либо None, если подписи нет. Используется для отсева доверенных
    издателей при поведенческом детекте.
    """
    subj = signer_subject(path)
    if not subj:
        return None
    low = subj.lower()
    from core.consts import VENDOR_ALLOWLIST
    for v in tuple(VENDOR_ALLOWLIST) + tuple(extra_vendors):
        if v in low:
            return v
    return subj


def is_trusted_or_protected(path, extra_vendors=()):
    """Проверить, подписан ли файл валидной подписью доверенного издателя.

    Комбинирует verify_file и vendor_of: при валидной подписи возвращает
    (True, вендор или ''), иначе (False, None). Граница безопасности: такие
    файлы исключаются из автоагрессивных действий клинера.
    """
    ok = verify_file(path)
    if ok is True:
        v = vendor_of(path, extra_vendors)
        if v:
            return True, v
        return True, ''
    return False, None
