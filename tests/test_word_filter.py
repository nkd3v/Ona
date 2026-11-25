import unittest
from datetime import UTC, datetime, timedelta

import word_filter as wf


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.words = wf.WordList(
            ["scam", "scam.com", "ass", "therapist", "free nitro", "hack*", "*coin", "โกง"]
        )

    def found(self, *texts):
        match = self.words.find(list(texts))
        return match and match.word

    def test_disguised_words_match(self):
        for text in (
            "this is a scam",
            "SCAM!!",
            "s c a m",
            "s.c.a.m",
            "s_c-a~m",
            "sc am",
            "scaaaam",
            "$c4m",
            "5cam",
            "scám",
            "s̷c̷a̷m̷",
            "𝐬𝐜𝐚𝐦",
            "ｓｃａｍ",
            "ѕсаm",  # Cyrillic lookalikes
            "sc​am",
            "||scam||",
            "<:scam:123456789>",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.found(text), "scam")

    def test_whole_words_only(self):
        for text in (
            "class pass bass",
            "the rapist",
            "scams",  # no "*"
            "scampi",
            "costs $5",
            "<@1234567890> hi",
            "as is",
            "",
        ):
            with self.subTest(text=text):
                self.assertIsNone(self.found(text))

    def test_phrases_domains_and_wildcards(self):
        self.assertEqual(self.found("get free nitro now"), "free nitro")
        self.assertEqual(self.found("freenitro"), "free nitro")
        self.assertEqual(self.found("free n i t r o"), "free nitro")
        self.assertIsNone(self.found("free stuff, nitro later"))
        self.assertEqual(self.found("visit scam dot com"), "scam")  # "scam" comes first
        self.assertEqual(wf.WordList(["scam.com"]).find(["scam dot com"]).word, "scam.com")
        self.assertEqual(wf.WordList(["scam.com"]).find(["scam(.)com"]).word, "scam.com")
        self.assertEqual(self.found("he is a hacker"), "hack*")
        self.assertEqual(self.found("buy bitcoin"), "*coin")
        self.assertIsNone(self.found("shack"))

    def test_unspaced_scripts_match_anywhere(self):
        self.assertEqual(self.found("คนนี้โกงเงิน"), "โกง")
        self.assertEqual(self.found("คนนี้โ ก ง"), "โกง")
        self.assertIsNone(self.found("คนนี้ใจดี"))

    def test_split_across_messages(self):
        match = wf.WordList(["scam.com"]).find(["hi", "s", "c", "A", "M", "dot", "com"])
        self.assertEqual(match.word, "scam.com")
        self.assertEqual(match.sources, range(1, 7))  # includes the "dot" message
        self.assertEqual(self.words.find(["sca", "m"]).sources, range(0, 2))
        # A piece sent as a message of its own joins whatever its length.
        foxname = wf.WordList(["foxname"])
        self.assertEqual(foxname.find(["fox", "name"]).sources, range(0, 2))
        self.assertEqual(foxname.find(["hi", "fox", "name!"]).sources, range(1, 3))
        self.assertEqual(foxname.find(["f", "oxna", "me"]).sources, range(0, 3))
        self.assertIsNone(foxname.find(["fox name"]))  # a long piece inside a message
        self.assertEqual(foxname.find(["my fox", "name"]).sources, range(0, 2))
        # "foxx" is longer than 3 characters and not a message of its own.
        self.assertIsNone(foxname.find(["my foxx", "name"]))
        self.assertIsNone(self.found("the rapist"))
        self.assertIsNone(self.found("s", "hi", "c"))
        self.assertIsNone(self.found("lol", "ok", "ya"))

    def test_only_matches_reaching_the_newest_text(self):
        # Already checked on their own when they were sent.
        self.assertIsNone(self.found("scam", "hello"))
        self.assertEqual(self.found("hello", "scam"), "scam")

    def test_compile_and_problems(self):
        self.assertEqual(wf.compile_word("  Free   NITRO ").key, "free nitro")
        self.assertEqual(wf.compile_word("ＳＣＡＭ").key, wf.compile_word("scam").key)
        self.assertEqual(wf.compile_word("scam*").key, "scam*")
        self.assertIsNone(wf.compile_word("..."))
        self.assertIsNone(wf.problem("scam"))
        self.assertIsNone(wf.problem("*coin"))
        self.assertIn("start or end", wf.problem("sc*am"))
        self.assertIn("letters or digits", wf.problem("!!!"))
        self.assertIn("letters or digits", wf.problem("dot"))
        self.assertIn("at most", wf.problem("x" * 101))
        self.assertFalse(wf.WordList([]))

    def test_long_history_stays_fast(self):
        words = wf.WordList([f"{chr(97 + i % 26)}word{i}" for i in range(wf.MAX_WORDS)])
        texts = ["the quick brown fox jumps over the lazy dog a b c " * 35] * 30
        start = datetime.now(UTC)
        self.assertIsNone(words.find(texts))
        self.assertLess(datetime.now(UTC) - start, timedelta(seconds=1))


class RecentMessagesTests(unittest.TestCase):
    def test_keeps_a_short_window_per_key(self):
        recent = wf.RecentMessages(window=timedelta(seconds=90), size=3)
        now = datetime(2026, 1, 1, tzinfo=UTC)
        recent.add("a", "m1", "s", now)
        recent.add("b", "other", "c", now)
        self.assertEqual(recent.add("a", "m2", "c", now), [("m1", "s"), ("m2", "c")])
        later = now + timedelta(seconds=91)
        self.assertEqual(recent.add("a", "m3", "a", later), [("m3", "a")])
        for i in range(5):
            history = recent.add("a", f"x{i}", "x", later)
        self.assertEqual(len(history), 3)

    def test_forget(self):
        recent = wf.RecentMessages()
        now = datetime(2026, 1, 1, tzinfo=UTC)
        first, second = object(), object()
        recent.add("a", first, "s", now)
        recent.add("a", second, "c", now)
        recent.forget("a", [first])
        recent.forget("missing", [first])
        self.assertEqual(recent.add("a", "m", "a", now), [(second, "c"), ("m", "a")])


if __name__ == "__main__":
    unittest.main()
