import sys
import threading
import time

BAR_W = 24


class Progress:
    """Потокобезопасный индикатор прогресса в консоли (полоса + процент).

    Пишет в поток (по умолчанию stderr) под блокировкой; ошибки записи
    (OSError, например закрытый пайп) изолируются, чтобы вывод не ломал
    логику очистки. Отключается флагом enabled либо подклассом NullProgress.
    """

    def __init__(self, enabled=True, stream=None):
        """Инициализировать индикатор: флаг включения, поток вывода и блокировка.

        stream=False полностью отключает вывод (используется NullProgress);
        по умолчанию пишется в sys.stderr. Блокировка защищает вывод из
        нескольких потоков сканирования.
        """
        self.enabled = enabled and stream is not False
        self.stream = stream or sys.stderr
        self.lock = threading.Lock()
        self._phase = ''
        self._last = 0.0

    def phase(self, text):
        """Объявить новую фазу операции и напечатать её отдельной строкой.

        Стирает текущую строку прогресса, выводит '== текст' и запоминает
        фазу для последующих update(). Ошибки записи изолируются.
        """
        self._phase = str(text)
        self._line(f'== {self._phase}')

    def update(self, cur, total, label=''):
        """Перерисовать строку прогресса для позиции cur из total.

        Рисует полосу из BAR_W символов '#'/ '-' и процент; строка обрезается
        до 110 символов, вывод через '\r' без перевода строки. При total=0
        считается завершённым (100%); если вывод отключён — сразу выход.
        """
        if not self.enabled:
            return
        frac = min(1.0, cur / total) if total else 1.0
        filled = int(BAR_W * frac)
        bar = '#' * filled + '-' * (BAR_W - filled)
        pct = int(frac * 100)
        txt = f'\r[{bar}] {pct:3d}% {cur}/{total} {label} {self._phase}'[:110]
        with self.lock:
            try:
                self.stream.write(txt)
                self.stream.flush()
            except OSError:
                pass

    def _line(self, text):
        """Вывести отдельную строку, предварительно стерев строку прогресса.

        Перед печатью затирает 110 символов пробелами, чтобы не оставлять
        артефактов от полосы прогресса. Текст обрезается до 110 символов;
        ошибки записи изолируются, ничего не возвращает.
        """
        if not self.enabled:
            return
        with self.lock:
            try:
                self.stream.write('\r' + ' ' * 110 + '\r')
                self.stream.write(text[:110] + '\n')
                self.stream.flush()
            except OSError:
                pass

    def info(self, text):
        """Вывести информационное сообщение отдельной строкой с отступом.

        Обёртка над _line: текст обрезается до 100 символов и выводится с
        тремя пробелами префикса; ошибки записи изолируются внутри _line.
        """
        self._line('   ' + str(text)[:100])

    def close(self):
        """Стереть строку прогресса по завершении работы.

        Затирает 110 символов и сбрасывает буфер потока; ошибки записи
        (OSError) изолируются, чтобы завершение не падало при закрытом пайпе.
        """
        if self.enabled:
            try:
                self.stream.write('\r' + ' ' * 110 + '\r')
                self.stream.flush()
            except OSError:
                pass


class NullProgress(Progress):
    """Заглушка индикатора прогресса: полностью отключённый вывод.

    Используется в тихом/программном режиме (GUI, автопилот, тесты), где
    консольный вывод не нужен. Методы переопределены пустыми, чтобы
    не тратить время на форматирование строк.
    """

    def __init__(self):
        """Создать индикатор с отключённым выводом (enabled=False, stream=False).

        stream=False дополнительно гарантирует отсутствие записи в sys.stderr
        даже при случайном включении enabled в родительских методах.
        """
        super().__init__(enabled=False, stream=False)

    def phase(self, text):
        """Пустая замена phase(): игнорирует текст фазы, ничего не выводит.

        Переопределена, чтобы не сохранять состояние и не обращаться к потоку
        вывода в тихом режиме.
        """
        pass

    def info(self, text):
        """Пустая замена info(): игнорирует информационное сообщение.

        Ничего не возвращает и не пишет в поток.
        """
        pass

    def close(self):
        """Пустая замена close(): не выполняет очистку строки прогресса.

        Отсутствие вывода делает стирание ненужным.
        """
        pass
