"""Find a server's blocked words in message text, including disguised forms.

Each blocked word matches as a whole word, so "ass" does not match "class". These
disguises still match:

- spacing and punctuation inside the word: "s c a m", "s.c.a.m", "sc-am"
- one piece per message: "s", "c", "a", "m" or "fox", "name" sent one after another
- repeated letters: "scaaam"
- letters swapped for digits or symbols: "$c4m", "5cam"
- accents, styled or full-width letters, lookalike Cyrillic or Greek letters and hidden
  characters: "scám", "𝐬𝐜𝐚𝐦", "ｓｃａｍ", "ѕсаm", "sc​am"
- "dot" written out: "scam dot com" matches "scam.com"

Short pieces (3 characters or fewer), and pieces sent as a message of their own, can be
joined to spell a word. Longer pieces inside a message must be whole words, so "the
rapist" does not spell "therapist".

A "*" at the start or end of a blocked word lets it match inside a longer word: "scam*"
matches "scammer". Words in scripts written without spaces, such as Thai, Chinese or
Japanese, match anywhere in the text.
"""

from __future__ import annotations

import re
import unicodedata
from collections import deque
from collections.abc import Hashable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import groupby
from typing import Any

MAX_WORDS = 500  # per server
MAX_WORD_LENGTH = 100
# Pieces this short may be joined to spell a word. So may a piece of any length that is
# a whole message: sending "fox" then "name" is a deliberate split of "foxname".
MAX_PIECE = 3
# Words treated as punctuation: "scam dot com" reads as "scam.com".
SEPARATOR_WORDS = frozenset({"dot"})
# How far back a word spelled across several messages is looked for.
SPLIT_WINDOW = timedelta(seconds=90)
SPLIT_MESSAGES = 30
# Pieces before the newest message that a match may start in: enough for a long word
# spelled one letter per message.
LOOKBACK_PIECES = 60

# Accents and other marks laid over Latin letters (also used for "Zalgo" text). Marks in
# other scripts, such as Thai vowels, are part of the letters and are kept.
_LATIN_MARKS = ((0x0300, 0x036F), (0x1AB0, 0x1AFF), (0x1DC0, 0x1DFF), (0x20D0, 0x20FF))
_LATIN_MARKS += ((0xFE20, 0xFE2F),)
# Scripts written without spaces between words.
_UNSPACED = (
    (0x0E00, 0x0EFF),  # Thai, Lao
    (0x1000, 0x109F),  # Myanmar
    (0x1780, 0x17FF),  # Khmer
    (0x3040, 0x30FF),  # Hiragana, Katakana
    (0x3400, 0x4DBF),  # CJK
    (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF),
)
# Cyrillic and Greek letters that look like Latin ones.
_LOOKALIKES = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "е": "e",
        "ё": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ԛ": "q",
        "ԝ": "w",
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
    }
)
# Digits and symbols used as letters. The text is checked with and without these, so
# "$c4m" matches "scam" while "costs $5" is still read normally.
_LEET = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
        "€": "e",
    }
)
# Discord markup: mentions and timestamps are dropped, custom emoji keep their name.
_MENTION = re.compile(r"<(?:@[!&]?|#)\d+>|<t:-?\d+(?::\w)?>")
_EMOJI = re.compile(r"<a?:(\w+):\d+>")


def _in(ch: str, ranges: Sequence[tuple[int, int]]) -> bool:
    code = ord(ch)
    return any(low <= code <= high for low, high in ranges)


def _is_letter(ch: str) -> bool:
    return ch.isalnum() or unicodedata.category(ch) in ("Mn", "Mc")


def clean(text: str) -> str:
    """Lowercase text with accents, styled letters, lookalikes and hidden characters undone."""
    text = _EMOJI.sub(r" \1 ", _MENTION.sub(" ", text))
    text = unicodedata.normalize("NFKD", text)
    text = "".join(
        ch for ch in text if not _in(ch, _LATIN_MARKS) and unicodedata.category(ch) != "Cf"
    )
    return text.casefold().translate(_LOOKALIKES)


def pieces(text: str) -> list[str]:
    """The runs of letters and digits in cleaned text, without separator words."""
    found, current = [], []
    for ch in text + " ":
        if _is_letter(ch):
            current.append(ch)
        elif current:
            piece = "".join(current)
            if piece not in SEPARATOR_WORDS:
                found.append(piece)
            current = []
    return found


def _pattern(word: str, prefix: bool, suffix: bool) -> re.Pattern[str]:
    """Match the word with each letter repeated any number of times: "scam" -> "scaaam"."""
    body = "".join(f"{re.escape(ch)}{{{len(list(run))},}}" for ch, run in groupby(word))
    return re.compile(("\\w*" if prefix else "") + body + ("\\w*" if suffix else ""))


@dataclass(frozen=True)
class BlockedWord:
    text: str  # as the admin wrote it
    key: str  # the cleaned form, so the same word is not added twice
    words: tuple[str, ...] = ()  # a phrase is several words
    prefix: bool = False  # starts with "*"
    suffix: bool = False  # ends with "*"
    squashed: str = ""  # for scripts without spaces: matched anywhere
    patterns: dict[tuple[int, int], re.Pattern[str]] = field(
        default_factory=dict, compare=False, repr=False
    )

    @property
    def first(self) -> str:
        """The letter a match starts with, or "" when it may start with any."""
        return "" if self.prefix or not self.words else self.words[0][0]

    def pattern(self, start: int, end: int) -> re.Pattern[str]:
        """Words start to end written together: "free nitro" also as "freenitro"."""
        found = self.patterns.get((start, end))
        if found is None:
            found = _pattern(
                "".join(self.words[start:end]),
                self.prefix and start == 0,
                self.suffix and end == len(self.words),
            )
            self.patterns[start, end] = found
        return found


def compile_word(text: str) -> BlockedWord | None:
    """A blocked word ready for matching, or None if it has no letters or digits."""
    text = " ".join(text.split())
    cleaned = clean(text)
    prefix, suffix = cleaned.startswith("*"), cleaned.endswith("*")
    core = cleaned.strip("*")
    if any(_in(ch, _UNSPACED) for ch in core):
        squashed = "".join(pieces(core))
        return BlockedWord(text, f"~{squashed}", squashed=squashed) if squashed else None
    words = tuple(pieces(core))
    if not words:
        return None
    key = ("*" if prefix else "") + " ".join(words) + ("*" if suffix else "")
    return BlockedWord(text, key, words, prefix, suffix)


def problem(text: str) -> str | None:
    """Why the text cannot be a blocked word, or None if it can."""
    text = text.strip()
    if not text:
        return "Give a word to block."
    if len(text) > MAX_WORD_LENGTH:
        return f"A blocked word can be at most {MAX_WORD_LENGTH} characters."
    if "*" in text.strip("*"):
        return 'Use "*" only at the start or end of a word, as in `scam*`.'
    if compile_word(text) is None:
        return f'`{text}` needs letters or digits to look for (the word "dot" counts as a dot).'
    return None


@dataclass(frozen=True)
class Match:
    word: str  # the blocked word as the admin wrote it
    sources: range  # the checked texts it was found in, including any between


@dataclass(frozen=True)
class _Text:
    pieces: list[str]
    sources: list[int]  # which text each piece came from
    newest: int  # index of the first piece of the newest text
    joinable: list[bool]  # whether each piece may be joined with others to spell a word


def _split(texts: Sequence[str], leet: bool) -> _Text:
    """The pieces of the newest text and up to LOOKBACK_PIECES before it."""

    def split(text: str) -> list[str]:
        cleaned = clean(text)
        return pieces(cleaned.translate(_LEET) if leet else cleaned)

    def joinable(found: list[str]) -> list[bool]:
        return [len(found) == 1 or len(piece) <= MAX_PIECE for piece in found]

    newest = len(texts) - 1
    older: list[tuple[int, list[str]]] = []
    count = 0
    for index in range(newest - 1, -1, -1):
        if count >= LOOKBACK_PIECES:
            break
        found = split(texts[index])
        older.append((index, found))
        count += len(found)
    all_pieces: list[str] = []
    sources: list[int] = []
    joins: list[bool] = []
    for index, found in [*reversed(older), (newest, split(texts[newest]))]:
        if index == newest:
            start = len(all_pieces)
        all_pieces += found
        sources += [index] * len(found)
        joins += joinable(found)
    return _Text(all_pieces, sources, start, joins)


class WordList:
    """One server's blocked words."""

    def __init__(self, words: Iterable[str]) -> None:
        self.words = [w for w in map(compile_word, words) if w is not None]
        self.by_first: dict[str, list[BlockedWord]] = {}
        self.anywhere: list[BlockedWord] = []  # start with "*"
        self.unspaced: list[BlockedWord] = []
        for word in self.words:
            if word.squashed:
                self.unspaced.append(word)
            elif word.first:
                self.by_first.setdefault(word.first, []).append(word)
            else:
                self.anywhere.append(word)

    def __bool__(self) -> bool:
        return bool(self.words)

    def find(self, texts: Sequence[str]) -> Match | None:
        """The first blocked word found in the texts read in order, as if sent as one.

        Only matches that include part of the last text count, since earlier texts were
        already checked on their own.
        """
        if not self.words or not texts:
            return None
        for leet in (False, True):
            # Most messages have no digits or symbols to read as letters.
            if leet and not any(t.translate(_LEET) != t for t in texts):
                break
            text = _split(texts, leet)
            if match := self._find_words(text) or self._find_unspaced(text):
                return match
        return None

    def _find_words(self, text: _Text) -> Match | None:
        items = text.pieces
        for start in range(max(0, text.newest - LOOKBACK_PIECES), len(items)):
            for word in (*self.by_first.get(items[start][0], ()), *self.anywhere):
                end = _match_words(text, start, word, 0)
                if end is not None:
                    return Match(word.text, range(text.sources[start], text.sources[end - 1] + 1))
        return None

    def _find_unspaced(self, text: _Text) -> Match | None:
        if not self.unspaced:
            return None
        joined = "".join(text.pieces)
        owners = [s for piece, s in zip(text.pieces, text.sources, strict=True) for _ in piece]
        newest = len("".join(text.pieces[: text.newest]))
        for word in self.unspaced:
            at = joined.find(word.squashed, max(0, newest - len(word.squashed) + 1))
            if at != -1:
                return Match(word.text, range(owners[at], owners[at + len(word.squashed) - 1] + 1))
        return None


def _match_words(text: _Text, start: int, word: BlockedWord, done: int) -> int | None:
    """Where a match of word.words[done:] starting at text.pieces[start] ends, or None.

    One whole piece, or several joinable pieces joined, spells one or more of the words.
    The match must reach the newest text.
    """
    items = text.pieces
    if done == len(word.words):
        return start if start > text.newest else None
    if start >= len(items):
        return None
    for upto in range(done + 1, len(word.words) + 1):
        pattern = word.pattern(done, upto)
        if pattern.fullmatch(items[start]):
            end = _match_words(text, start + 1, word, upto)
            if end is not None:
                return end
        joined, end = "", start
        # Room for repeated letters, and for the rest of a word ending in "*".
        limit = 3 * sum(map(len, word.words[done:upto])) + MAX_PIECE
        while end < len(items) and text.joinable[end] and len(joined) < limit:
            joined += items[end]
            end += 1
            if end - start >= 2 and pattern.fullmatch(joined):
                found = _match_words(text, end, word, upto)
                if found is not None:
                    return found
    return None


@dataclass
class _Recent:
    at: datetime
    message: Any
    text: str


class RecentMessages:
    """Each member's last few messages in a channel, to find words spelled across them."""

    def __init__(self, window: timedelta = SPLIT_WINDOW, size: int = SPLIT_MESSAGES) -> None:
        self.window = window
        self.size = size
        self.recent: dict[Hashable, deque[_Recent]] = {}

    def add(self, key: Hashable, message: Any, text: str, now: datetime) -> list[tuple[Any, str]]:
        """Record a message. Return the recent messages under the key, oldest first."""
        if len(self.recent) > 10_000:
            for old in [k for k, v in self.recent.items() if not v or now - v[-1].at > self.window]:
                del self.recent[old]
        history = self.recent.setdefault(key, deque(maxlen=self.size))
        while history and now - history[0].at > self.window:
            history.popleft()
        history.append(_Recent(now, message, text))
        return [(item.message, item.text) for item in history]

    def forget(self, key: Hashable, messages: Iterable[Any]) -> None:
        """Drop messages already dealt with, so they are not matched again."""
        history = self.recent.get(key)
        if history is None:
            return
        ids = {id(message) for message in messages}
        kept = [item for item in history if id(item.message) not in ids]
        history.clear()
        history.extend(kept)
