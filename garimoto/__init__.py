"""GariMoto. Autonomous automotive pentesting agent for CAN and UDS.

Bench and lab use only, with written authorization.

The core (transport, protocol, sim, agent, workers, evidence, report) runs on
the Python standard library alone. Real hardware backends and LLM providers are
optional extras, imported lazily where they are used.
"""

from __future__ import annotations

import sys

__version__ = "0.2.0"

# "Bloody" figlet art. Dripping, deliberately menacing.
_ART = r"""
  ▄████  ▄▄▄       ██▀███   ██▓ ███▄ ▄███▓ ▒█████  ▄▄▄█████▓ ▒█████
 ██▒ ▀█▒▒████▄    ▓██ ▒ ██▒▓██▒▓██▒▀█▀ ██▒▒██▒  ██▒▓  ██▒ ▓▒▒██▒  ██▒
▒██░▄▄▄░▒██  ▀█▄  ▓██ ░▄█ ▒▒██▒▓██    ▓██░▒██░  ██▒▒ ▓██░ ▒░▒██░  ██▒
░▓█  ██▓░██▄▄▄▄██ ▒██▀▀█▄  ░██░▒██    ▒██ ▒██   ██░░ ▓██▓ ░ ▒██   ██░
░▒▓███▀▒ ▓█   ▓██▒░██▓ ▒██▒░██░▒██▒   ░██▒░ ████▓▒░  ▒██▒ ░ ░ ████▓▒░
 ░▒   ▒  ▒▒   ▓▒█░░ ▒▓ ░▒▓░░▓  ░ ▒░   ░  ░░ ▒░▒░▒░   ▒ ░░   ░ ▒░▒░▒░
  ░   ░   ▒   ▒▒ ░  ░▒ ░ ▒░ ▒ ░░  ░      ░  ░ ▒ ▒░     ░      ░ ▒ ▒░
░ ░   ░   ░   ▒     ░░   ░  ▒ ░░      ░   ░ ░ ░ ▒    ░      ░ ░ ░ ▒
      ░       ░  ░   ░      ░         ░       ░ ░               ░ ░
"""

_SKULL = r"""
            ___
          .=   =.      G A R I M O T O
         /  .-.  \   autonomous automotive pentest
         |=(   )=|   ──────────────────────────────
          \ `-' /    it talks to the bus. the bus talks back.
           `===`     bench only. authorized targets only.
"""


def banner(color: "bool | None" = None) -> str:
    """The startup banner. Red when writing to a terminal that can show it."""
    if color is None:
        color = sys.stdout.isatty()
    if not color:
        return _ART + _SKULL
    red = "\033[1;31m"      # bold red
    dim = "\033[2;31m"      # dim red
    reset = "\033[0m"
    return f"{red}{_ART}{reset}{dim}{_SKULL}{reset}"


# Kept for backward compatibility; prefer banner().
BANNER = _ART + _SKULL
