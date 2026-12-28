"""Minimal terminal formatting for the original interactive wizard."""

import os
import sys


def color(code):
    def paint(text):
        if "NO_COLOR" in os.environ or not sys.stdout.isatty():
            return text
        return f"\033[{code}m{text}\033[0m"

    return paint


red = color(31)
green = color(32)
yellow = color(33)
