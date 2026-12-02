import ctypes
import gc
import os
import threading
from ctypes import (POINTER, Structure, Union, byref, c_byte, c_double, c_float, c_int, c_long,
                    c_longlong, c_short, c_ubyte, c_uint, c_ulong, c_ulonglong, c_ushort, c_void_p,
                    c_wchar_p, c_bool, sizeof)

from core import winapi

NT = winapi.NT
available = False

VT_EMPTY = 0
VT_NULL = 1
VT_I2 = 2
VT_I4 = 3
VT_R4 = 4
VT_R8 = 5
VT_BSTR = 8
VT_DISPATCH = 9
VT_BOOL = 11
VT_UNKNOWN = 13
VT_I8 = 20
VT_UI8 = 21

DISPATCH_METHOD = 1
DISPATCH_PROPERTYGET = 2
DISPATCH_PROPERTYPUT = 4
DISPATCH_PROPERTYPUTREF = 8
DISPID_NEWENUM = -4
DISPID_PROPERTYPUT = -3

CLSCTX_ALL = 0x17
COINIT_APARTMENTTHREADED = 0x2
COINIT_MULTITHREADED = 0x0

IID_NULL = (c_ubyte * 16)()


class _V(Union):
    """C-union с вариантным значением VARIANT для OLE Automation.

    Поля перекрывают общую память: целые, указатели BSTR/IDispatch/IUnknown,
    bool, double, float и сырой ptr.
    """
    _fields_ = [
        ('lVal', c_long), ('bstrVal', c_void_p), ('pdispVal', c_void_p), ('punkVal', c_void_p),
        ('boolVal', c_short), ('llVal', c_longlong), ('intVal', c_int), ('dblVal', c_double),
        ('fltVal', c_float), ('ui8', c_ulonglong), ('ptr', c_void_p)
    ]


class VARIANT(Structure):
    """Структура Win32 VARIANT для обмена значениями с COM через IDispatch.

    Содержит тип vt, зарезервированные поля, union-значение v и выравнивающий pad.
    """
    _fields_ = [
        ('vt', c_ushort), ('wReserved1', c_ushort), ('wReserved2', c_ushort), ('wReserved3', c_ushort),
        ('v', _V), ('pad', c_byte * 8)
    ]


class DISPPARAMS(Structure):
    """Структура DISPPARAMS: аргументы вызова IDispatch::Invoke.

    Хранит массив VARIANT, массив именованных DISPID и их счётчики.
    """
    _fields_ = [
        ('rgvarg', POINTER(VARIANT)), ('rgdispidNamedArgs', POINTER(c_int)),
        ('cArgs', c_uint), ('cNamedArgs', c_uint)
    ]


class EXCEPINFO(Structure):
    """Структура EXCEPINFO с информацией об ошибке COM-вызова.

    Содержит код wCode, строки bstrSource/bstrDescription/bstrHelpFile (требуют
    освобождения SysFreeString) и scode.
    """
    _fields_ = [
        ('wCode', c_ushort), ('wReserved', c_ushort), ('bstrSource', c_void_p),
        ('bstrDescription', c_void_p), ('bstrHelpFile', c_void_p), ('dwHelpContext', c_ulong),
        ('pvReserved', c_void_p), ('pfnDeferredFillIn', c_void_p), ('scode', c_long)
    ]


class GUID(Structure):
    """Структура Win32 GUID (идентификатор интерфейса или класса COM).

    Поля Data1..Data4 совместимы с CLSID/IID по бинарной раскладке.
    """
    _fields_ = [
        ('Data1', c_ulong), ('Data2', c_ushort), ('Data3', c_ushort),
        ('Data4', c_ubyte * 8)
    ]


HRESULT_T = ctypes.HRESULT if NT else c_long

if NT:
    WF = ctypes.WINFUNCTYPE

    class IDispatchVT(Structure):
        """Таблица виртуальных функций IDispatch для вызовов через ctypes.

        Описывает слоты QueryInterface/AddRef/Release/GetTypeInfo*/GetIDsOfNames/Invoke
        как WINFUNCTYPE-указатели поверх сырого указателя интерфейса.
        """
        _fields_ = [
            ('QueryInterface', WF(HRESULT_T, c_void_p, c_void_p, c_void_p)),
            ('AddRef', WF(HRESULT_T, c_void_p)),
            ('Release', WF(HRESULT_T, c_void_p)),
            ('GetTypeInfoCount', WF(HRESULT_T, c_void_p, POINTER(c_uint))),
            ('GetTypeInfo', WF(HRESULT_T, c_void_p, c_uint, c_ulong, c_void_p)),
            ('GetIDsOfNames', WF(HRESULT_T, c_void_p, c_void_p, POINTER(c_wchar_p), c_uint, c_ulong, POINTER(c_int))),
            ('Invoke', WF(HRESULT_T, c_void_p, c_int, c_void_p, c_ulong, c_ushort, POINTER(DISPPARAMS), POINTER(VARIANT), POINTER(EXCEPINFO), POINTER(c_uint)))
        ]

    class IEnumVARIANTVT(Structure):
        """Таблица виртуальных функций IEnumVARIANT для перебора COM-коллекций.

        Слоты QueryInterface/AddRef/Release/Next/Skip/Reset/Clone; используется
        Disp.iter для пакетного чтения элементов по 16 штук.
        """
        _fields_ = [
            ('QueryInterface', WF(HRESULT_T, c_void_p, c_void_p, c_void_p)),
            ('AddRef', WF(HRESULT_T, c_void_p)),
            ('Release', WF(HRESULT_T, c_void_p)),
            ('Next', WF(HRESULT_T, c_void_p, c_ulong, POINTER(VARIANT), POINTER(c_ulong))),
            ('Skip', WF(HRESULT_T, c_void_p, c_ulong)),
            ('Reset', WF(HRESULT_T, c_void_p)),
            ('Clone', WF(HRESULT_T, c_void_p, c_void_p))
        ]

    ole32 = winapi.ole32
    oleaut32 = winapi.oleaut32
    _SysAllocString = oleaut32.SysAllocString
    _SysAllocString.argtypes = [c_wchar_p]
    _SysAllocString.restype = c_void_p
    _SysFreeString = oleaut32.SysFreeString
    _SysFreeString.argtypes = [c_void_p]
    _CoInitializeEx = ole32.CoInitializeEx
    _CoInitializeEx.argtypes = [c_void_p, c_ulong]
    _CoCreateInstance = ole32.CoCreateInstance
    _CoCreateInstance.argtypes = [c_void_p, c_void_p, c_ulong, c_void_p, c_void_p]
    _CoGetObject = ole32.CoGetObject
    _CoGetObject.argtypes = [c_wchar_p, c_void_p, c_void_p, c_void_p]
    _CLSIDFromProgID = ole32.CLSIDFromProgID
    _CLSIDFromProgID.argtypes = [c_wchar_p, c_void_p]

    _disp_vt = ctypes.POINTER(IDispatchVT)
    _enum_vt = ctypes.POINTER(IEnumVARIANTVT)
    _CoUninitialize = ole32.CoUninitialize
    _tls = threading.local()


class ComError(Exception):
    """Исключение при сбоях COM-операций (Invoke, QI, создание объекта).

    Текст содержит имя операции и HRESULT в шестнадцатеричном виде.
    """
    pass


def _vtbl(ptr, vt_type=None):
    """Вернуть таблицу виртуальных функций COM-интерфейса (vtable) по ABI.

    КОРНЕВОЙ ФИКС ACCESS VIOLATION (v3.8.6): ABI COM двуслоен — указатель
    интерфейса указывает на объект, а ПЕРВЫЙ ЧЛЕН объекта — указатель на
    vtable. Раньше код трактовал сам указатель интерфейса как адрес
    vtable и читал слоты QueryInterface/AddRef/Release/GetIDsOfNames/
    Invoke прямо из тела объекта: для настоящих COM-объектов (Task
    Scheduler и любые прокси локальных серверов) это дикие вызовы чужой
    памяти — «Windows fatal exception: access violation» в логе тестов,
    а реальный аудит планировщика всегда заканчивался ComError и пустым
    результатом. Теперь: *ptr → vtable, из неё — слоты. Нулевые
    указатели дают ComError (вместо дикого вызова).
    """
    if not ptr:
        raise ComError('null interface pointer')
    vt_type = vt_type if vt_type is not None else _disp_vt
    vp = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
    if not vp:
        raise ComError('null vtable pointer')
    return ctypes.cast(vp, vt_type)


class Disp:
    """Обёртка над сырым указателем IDispatch без учёта ссылок на этапе создания.

    Даёт позднее связывание call/get/put/iter и явное освобождение release();
    очистка памяти интерфейса выполняется через vtable (ctypes).
    """
    __slots__ = ('ptr', '_owner')

    def __init__(self, ptr):
        """Принять сырой указатель IDispatch и сохранить его в self.ptr.

        Нулевой или нечисловой указатель вызывает ComError('null dispatch pointer');
        ссылка не AddRef-ится — вызывающий передаёт владение. Запоминается
        поток-владелец квартиры (v3.7.7 _home, v3.8.1 _owner): Release()
        выполняется на нём сразу или откладывается в его очередь.
        """
        if not isinstance(ptr, int) or ptr in (0, None):
            raise ComError('null dispatch pointer')
        self.ptr = ptr
        self._owner = threading.get_ident()

    def call(self, name, *args):
        """Вызвать метод name с аргументами args (METHOD|PROPERTYGET).

        Возвращает Python-значение, сконвертированное из VARIANT; ошибки COM
        поднимаются как ComError.
        """
        return _invoke(self.ptr, name, args, DISPATCH_METHOD | DISPATCH_PROPERTYGET)

    def get(self, name):
        """Прочитать свойство name через DISPATCH_PROPERTYGET.

        Возвращает значение свойства, сконвертированное в Python-тип.
        """
        return _invoke(self.ptr, name, (), DISPATCH_PROPERTYGET)

    def put(self, name, value):
        """Записать значение в свойство name через DISPATCH_PROPERTYPUT.

        Значение конвертируется в VARIANT; ошибки поднимаются как ComError.
        """
        return _invoke(self.ptr, name, (value,), DISPATCH_PROPERTYPUT)

    def iter(self):
        """Перебрать COM-коллекцию через скрытое свойство _NewEnum (DISPID -4).

        Выполняет QueryInterface на IEnumVARIANT и читает элементы пакетами по 16;
        возвращает список Python-значений. Ошибки — ComError; интерфейс освобождается.
        """
        unk = _invoke(self.ptr, '', (), DISPATCH_PROPERTYGET, dispid=DISPID_NEWENUM)
        if unk is None:
            raise ComError('_NewEnum failed')
        p = unk.ptr if isinstance(unk, Disp) else unk
        if not p:
            raise ComError('_NewEnum failed')
        iid = _iid_enum_variant()
        out = c_void_p()
        vt = _vtbl(p)
        rc = vt.contents.QueryInterface(p, byref(iid), byref(out))
        vt.contents.Release(p)
        if rc != 0 or not out.value:
            raise ComError('IEnumVARIANT QI failed 0x%08x' % (rc & 0xffffffff))
        ep = out.value
        evt = _vtbl(ep, _enum_vt)
        res = []
        try:
            batch = 16
            arr = (VARIANT * batch)()
            fetched = c_ulong(0)
            while True:
                rc = evt.contents.Next(ep, batch, arr, byref(fetched))
                if rc not in (0, 1) or fetched.value == 0:
                    break
                for i in range(fetched.value):
                    res.append(_variant_to_py(arr[i]))
        finally:
            evt.contents.Release(ep)
        return res

    def release(self):
        """Освободить COM-интерфейс: сразу на владельце, иначе отложенно.

        КОРНЕВОЙ ФИКС ACCESS VIOLATION (v3.7.7): native-вызов Release()
        выполняется ТОЛЬКО на потоке-создателе объекта и только пока
        COM-квартира этого потока жива. v3.8.1 — вместо молчаливой утечки
        при Release из чужого потока/мёртвой квартиры указатель кладётся
        в очередь владельца (механизм отложенных Release): поток-владелец
        выполнит его при своём следующем release() или uninit_thread()
        в ЖИВОЙ квартире. Если владелец уже не вернётся — утечка
        интерфейса безвредна (OS освободит его при завершении процесса),
        а падение процесса — нет. Повторный вызов безопасен.
        """
        if not getattr(self, 'ptr', 0):
            return
        cur = threading.get_ident()
        if cur == getattr(self, '_owner', None) and _com_alive():
            try:
                vt = _vtbl(self.ptr)
                vt.contents.Release(self.ptr)
                global _RELEASED
                _RELEASED += 1
            except Exception:
                _note_leak()
            finally:
                self.ptr = 0
            # квартира жива — заодно обслуживаем очередь этого потока
            _drain_deferred(cur)
            return
        _defer_release(getattr(self, '_owner', None), self.ptr)
        self.ptr = 0

    def __del__(self):
        """Деструктор: вызывает release(), подавляя любые исключения.

        Нужен чтобы не терять COM-интерфейс при сборке мусора; сбой деинициализации
        игнорируется.
        """
        try:
            self.release()
        except Exception:
            pass

    def __repr__(self):
        """Вернуть отладочное представление '<Disp 0x...>' с адресом указателя.

        Если ptr уже не число, выводится как есть.
        """
        return f'<Disp {hex(self.ptr) if isinstance(self.ptr, int) else self.ptr}>'


def _com_alive():
    """Проверить, инициализирован ли COM в текущем потоке.

    Возвращает True, только если это Windows и _tls.inited установлен; вне NT — False.
    """
    return getattr(_tls, 'inited', 0) > 0 if NT else False


def init():
    """Инициализировать COM в текущем потоке (CoInitializeEx) один раз.

    Сначала пробует APARTMENTTHREADED, при отказе MULTITHREADED; успех — S_OK/S_FALSE.
    Возвращает True при успехе, False вне Windows или при неудаче; ставит available=True.
    """
    global available
    if not NT:
        return False
    if not getattr(_tls, 'inited', 0):
        rc = _CoInitializeEx(None, COINIT_APARTMENTTHREADED)
        if rc not in (0, 1):
            rc = _CoInitializeEx(None, COINIT_MULTITHREADED)
            if rc not in (0, 1):
                return False
        _tls.inited = 1
    available = True
    return True


def uninit_thread():
    """Деинициализировать COM в текущем потоке: collect → drain → CoUninitialize.

    Порядок (v3.7.8 → v3.8.1): 1) gc.collect() — все деструкторы Disp
    выполняются, пока квартира потока ещё жива (Release с проверкой
    владельца проходит штатно; Release из чужих потоков попадает в
    очередь владельца); 2) drain — отложенные Release очереди ЭТОГО
    потока выполняются в живой квартире; 3) сброс флага; 4) сам
    CoUninitialize. До 3.7.8 CoUninitialize на потоке с живыми Disp
    оставлял зомби-объекты; до 3.8.1 очередь чужих Release не обслуживалась.
    """
    if not NT:
        _drain_deferred(threading.get_ident())  # без COM очередь просто сбрасывается
        return
    if not getattr(_tls, 'inited', 0):
        return
    try:
        gc.collect()
    except Exception:
        pass
    _drain_deferred(threading.get_ident())
    _tls.inited = 0
    try:
        _CoUninitialize()
    except Exception:
        pass


# --- DeepClean 3.7.8/3.8.1: диагностика и отложенные Release COM-слоя ---------

_RELEASED = 0
_LEAKED = 0
_DEFERRED = {}
_DEFERRED_LOCK = threading.Lock()


def _note_leak():
    """Зафиксировать осознанную утечку (Release не удалось выполнить)."""
    global _LEAKED
    _LEAKED += 1


def _defer_release(owner_tid, ptr):
    """Поставить Release указателя в очередь его потока-владельца (3.8.1).

    Release COM-интерфейса валиден только в квартире потока-создателя;
    чужие и мёртвые потоки кладут указатель сюда — владелец выполнит его
    при своём следующем release()/uninit_thread() в живой квартире.
    """
    if not owner_tid or not ptr:
        return
    with _DEFERRED_LOCK:
        _DEFERRED.setdefault(owner_tid, []).append(int(ptr))


def _drain_deferred(tid):
    """Выполнить отложенные Release очереди потока tid — только его очередь.

    Вызывается из живой квартиры потока-владельца (release на месте или
    uninit_thread перед CoUninitialize). Каждый указатель обрабатывается
    ровно один раз; вне Windows очередь просто сбрасывается — без COM
    Release не существует.
    """
    with _DEFERRED_LOCK:
        queued = _DEFERRED.pop(tid, None) or []
    if not queued or not NT:
        return
    for ptr in queued:
        try:
            vt = _vtbl(ptr)
            vt.contents.Release(ptr)
            global _RELEASED
            _RELEASED += 1
        except Exception:
            _note_leak()


def _deferred_pending():
    """Сколько Release ещё ждут свои потоки-владельцы (диагностика/тесты)."""
    with _DEFERRED_LOCK:
        return sum(len(v) for v in _DEFERRED.values())


def stats():
    """Диагностика COM-слоя: release/leak/отложенные (для тестов 3.8.0+)."""
    return {'released': _RELEASED, 'leaked': _LEAKED, 'deferred_pending': _deferred_pending()}


def _free_bstr(v):
    """Освободить BSTR из VARIANT v вызовом SysFreeString и занулить поле.

    Обнуление bstrVal исключает повторное освобождение того же указателя.
    """
    if v.v.bstrVal:
        _SysFreeString(c_void_p(v.v.bstrVal))
        v.v.bstrVal = None


def _free_excepinfo(exc):
    """Освободить BSTR-поля EXCEPINFO (Source, Description, HelpFile).

    Ошибки SysFreeString изолируются, поля обнуляются для исключения повторного освобождения.
    """
    for attr in ('bstrSource', 'bstrDescription', 'bstrHelpFile'):
        p = getattr(exc, attr, None)
        if p:
            try:
                _SysFreeString(c_void_p(p))
            except Exception:
                pass
            setattr(exc, attr, None)


def _bstr_to_str(p):
    """Сконвертировать указатель BSTR в Python-строку.

    Нулевой указатель даёт ''; чтение через ctypes.cast(c_wchar_p).
    """
    if not p:
        return ''
    return ctypes.cast(c_void_p(p), c_wchar_p).value or ''


def _iid_dispatch():
    """Вернуть GUID интерфейса IID_IDispatch (00020400-...).

    Используется при QueryInterface и CoCreateInstance для запроса IDispatch.
    """
    g = GUID(0x00020400, 0x0000, 0x0000, (0xC0, 0, 0, 0, 0, 0, 0, 0x46))
    return g


def _iid_enum_variant():
    """Вернуть GUID интерфейса IID_IEnumVARIANT (00020404-...).

    Используется в Disp.iter для QueryInterface на перечислитель коллекции.
    """
    g = GUID(0x00020404, 0x0000, 0x0000, (0xC0, 0, 0, 0, 0, 0, 0x46))
    return g


def _py_to_variant(val, v):
    """Заполнить VARIANT v значением Python val с корректным типом vt.

    Поддержаны None (VT_EMPTY), bool, int (VT_I4/VT_I8 по диапазону), float,
    str (SysAllocString) и Disp (VT_DISPATCH с AddRef). Неизвестные типы — VT_EMPTY.
    """
    ctypes.memset(byref(v), 0, sizeof(VARIANT))
    if val is None:
        v.vt = VT_EMPTY
    elif isinstance(val, bool):
        v.vt = VT_BOOL
        v.v.boolVal = -1 if val else 0
    elif isinstance(val, int):
        if -2**31 <= val < 2**31:
            v.vt = VT_I4
            v.v.lVal = val
        else:
            v.vt = VT_I8
            v.v.llVal = val
    elif isinstance(val, float):
        v.vt = VT_R8
        v.v.dblVal = val
    elif isinstance(val, str):
        v.vt = VT_BSTR
        v.v.bstrVal = _SysAllocString(val)
    elif isinstance(val, Disp):
        v.vt = VT_DISPATCH
        v.v.pdispVal = val.ptr
        vt = _vtbl(val.ptr)
        vt.contents.AddRef(val.ptr)
    else:
        v.vt = VT_EMPTY


def _variant_to_py(v):
    """Сконвертировать VARIANT v в Python-значение по полю vt.

    BSTR даёт str, VT_I4/I2 — int, VT_BOOL — bool, R4/R8 — double, I8/UI8 — int.
    VT_DISPATCH возвращает Disp с AddRef; пустые и неизвестные типы — None;
    освобождение BSTR остаётся на вызывающем.
    """
    t = v.vt
    if t in (VT_EMPTY, VT_NULL):
        return None
    if t == VT_BSTR:
        p = v.v.bstrVal
        if not p:
            return ''
        s = ctypes.cast(c_void_p(p), c_wchar_p).value
        return s or ''
    if t == VT_I4 or t == VT_I2:
        return v.v.lVal
    if t == VT_BOOL:
        return bool(v.v.boolVal)
    if t == VT_R8 or t == VT_R4:
        return v.v.dblVal
    if t == VT_I8 or t == VT_UI8:
        return v.v.llVal
    if t in (VT_DISPATCH, VT_UNKNOWN):
        p = v.v.pdispVal
        if not p:
            return None
        if t == VT_DISPATCH:
            vt = _vtbl(p)
            vt.contents.AddRef(p)
            return Disp(p)
        return p
    return None


def _get_ids(ptr, name):
    """Получить DISPID имени name через IDispatch::GetIDsOfNames.

    При неудаче (HRESULT не 0) поднимает ComError с кодом ошибки; иначе возвращает dispid.
    """
    names = (c_wchar_p * 1)(name)
    dispids = (c_int * 1)(0)
    vt = _vtbl(ptr)
    rc = vt.contents.GetIDsOfNames(ptr, byref(IID_NULL), names, 1, 0, dispids)
    if rc != 0:
        raise ComError(f'GetIDsOfNames({name}) failed 0x{rc & 0xffffffff:08x}')
    return dispids[0]


def _invoke(ptr, name, args, flags, dispid=None):
    """Вызвать IDispatch::Invoke с аргументами args и флагами flags.

    Аргументы конвертируются в VARIANT (позиционные — в обратном порядке, для
    PROPERTYPUT добавляется DISPID_PROPERTYPUT); после вызова освобождает BSTR и
    интерфейсы аргументов, при ошибке поднимает ComError с описанием из EXCEPINFO.
    Возвращает результат, сконвертированный в Python.
    """
    vt = _vtbl(ptr)
    did = dispid if dispid is not None else _get_ids(ptr, name)
    n = len(args)
    put = bool(flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF))
    arr = (VARIANT * max(n, 1))()
    for i, a in enumerate(args):
        _py_to_variant(a, arr[n - 1 - i] if not put else arr[i])
    dp = DISPPARAMS()
    dp.rgvarg = arr
    dp.cArgs = n
    dispids_named = (c_int * 1)(DISPID_PROPERTYPUT)
    if put:
        dp.rgdispidNamedArgs = dispids_named
        dp.cNamedArgs = 1
    result = VARIANT()
    exc = EXCEPINFO()
    argerr = c_uint(0)
    rc = vt.contents.Invoke(ptr, did, byref(IID_NULL), 0, flags, byref(dp), byref(result), byref(exc), byref(argerr))
    for i in range(n):
        if arr[i].vt == VT_BSTR:
            _free_bstr(arr[i])
        elif arr[i].vt in (VT_DISPATCH, VT_UNKNOWN) and not (flags & DISPATCH_PROPERTYPUTREF):
            p = arr[i].v.pdispVal
            if p:
                try:
                    if arr[i].vt == VT_DISPATCH:
                        _vtbl(p).contents.Release(p)
                    arr[i].v.pdispVal = None
                    arr[i].vt = VT_EMPTY
                except Exception:
                    pass
    if rc != 0:
        desc = None
        if exc.bstrDescription:
            desc = ctypes.cast(c_void_p(exc.bstrDescription), c_wchar_p).value
        _free_excepinfo(exc)
        raise ComError(f'Invoke({name}) failed 0x{rc & 0xffffffff:08x}: {desc}')
    val = _variant_to_py(result)
    if result.vt == VT_BSTR:
        _free_bstr(result)
    return val


def create_object(progid):
    """Создать COM-объект по ProgID (CLSIDFromProgID + CoCreateInstance).

    Требует инициализации COM (init()); при недоступности COM, неизвестном ProgID
    или ошибке создания поднимает ComError. Возвращает обёртку Disp с IDispatch.
    """
    if not init():
        raise ComError('COM unavailable')
    clsid = GUID()
    if isinstance(progid, str):
        rc = _CLSIDFromProgID(progid, byref(clsid))
        if rc != 0:
            raise ComError(f'CLSIDFromProgID({progid}) failed')
    iid = _iid_dispatch()
    p = c_void_p()
    rc = _CoCreateInstance(byref(clsid), None, CLSCTX_ALL, byref(iid), byref(p))
    if rc != 0 or not p.value:
        raise ComError(f'CoCreateInstance({progid}) failed 0x{rc & 0xffffffff:08x}')
    return Disp(p.value)


def get_object(moniker):
    """Получить существующий COM-объект по моникеру через CoGetObject.

    Инициализирует COM при необходимости; при ошибке поднимает ComError с HRESULT.
    Возвращает обёртку Disp с запрошенным интерфейсом IDispatch.
    """
    if not init():
        raise ComError('COM unavailable')
    iid = _iid_dispatch()
    p = c_void_p()
    rc = _CoGetObject(moniker, None, byref(iid), byref(p))
    if rc != 0 or not p.value:
        raise ComError(f'CoGetObject({moniker}) failed 0x{rc & 0xffffffff:08x}')
    return Disp(p.value)
