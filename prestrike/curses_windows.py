"""Lo justo de curses para que consola.py ande en Windows, que no lo trae: dibuja con códigos ANSI y lee el teclado con msvcrt."""
from __future__ import annotations

import msvcrt
import shutil
import sys
import time
from collections.abc import Callable
from typing import Any

COLORS = 256
COLOR_GREEN, COLOR_YELLOW, COLOR_MAGENTA, COLOR_CYAN, COLOR_WHITE = 2, 3, 5, 6, 7
A_BOLD, A_REVERSE = 1 << 8, 1 << 9
KEY_DOWN, KEY_UP, KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_BACKSPACE, KEY_NPAGE, KEY_PPAGE, KEY_ENTER, KEY_END = range(1000, 1010)
TECLAS = {"H": KEY_UP, "P": KEY_DOWN, "K": KEY_LEFT, "M": KEY_RIGHT, "I": KEY_PPAGE, "Q": KEY_NPAGE, "G": KEY_HOME, "O": KEY_END}
_pares: dict[int, int] = {}


class error(Exception):          # mismo nombre que en curses
    pass


def has_colors() -> bool:
    return True


def use_default_colors() -> None:
    pass


def set_escdelay(_: int) -> None:
    pass


def curs_set(_: int) -> None:          # el cursor lo esconde wrapper
    pass


def init_pair(numero: int, frente: int, _fondo: int) -> None:
    _pares[numero] = frente


def color_pair(numero: int) -> int:
    return numero


class Pantalla:
    def __init__(self) -> None:
        self.espera, self.filas, self.dibujado = 0.2, {}, ""

    def getmaxyx(self) -> tuple[int, int]:
        ancho, alto = shutil.get_terminal_size()
        return alto, ancho

    def timeout(self, ms: int) -> None:
        self.espera = ms / 1000

    def erase(self) -> None:
        self.filas = {}

    def addnstr(self, y: int, x: int, texto: str, largo: int, estilo: int = 0) -> None:
        codigos = [c for bit, c in ((A_BOLD, "1"), (A_REVERSE, "7")) if estilo & bit]
        if color := _pares.get(estilo & 0xFF):
            codigos.append(f"38;5;{color}")
        self.filas[y] = self.filas.get(y, "") + f"\033[{y + 1};{x + 1}H\033[{';'.join(['0', *codigos])}m{texto[:largo]}\033[0m"

    def refresh(self) -> None:
        alto, ancho = self.getmaxyx()
        nuevo = f"{ancho}" + "".join(f"\033[{y + 1};1H\033[2K{self.filas.get(y, '')}" for y in range(alto))
        if nuevo != self.dibujado:          # si no cambió nada no redibuja, así no parpadea
            self.dibujado = nuevo
            sys.stdout.write("\033[?25l" + nuevo[len(str(ancho)):])
            sys.stdout.flush()

    def get_wch(self) -> int | str:
        limite = time.monotonic() + self.espera
        while not msvcrt.kbhit():
            if time.monotonic() > limite:
                raise error
            time.sleep(0.01)
        tecla = msvcrt.getwch()
        if tecla in ("\x00", "\xe0"):
            return TECLAS.get(msvcrt.getwch(), 0)
        if tecla == "\x03":
            raise KeyboardInterrupt
        return tecla


def wrapper(funcion: Callable[..., None], *datos: Any) -> None:
    sys.stdout.write("\033[?1049h\033[?25l")
    try:
        funcion(Pantalla(), *datos)
    finally:
        sys.stdout.write("\033[0m\033[?25h\033[?1049l")
        sys.stdout.flush()
