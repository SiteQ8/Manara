"""The page has its own copy of the lessons and the quiz. A correction made on one side only fails here."""
import json
import os
import unittest

from manara.lessons import LESSONS
from manara.quiz import QUESTIONS

PAGE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "app", "lessons.js")


class TestSameWords(unittest.TestCase):
    def setUp(self):
        with open(PAGE, encoding="utf-8") as fh:
            self.page = fh.read()

    def there(self, text):
        self.assertTrue(json.dumps(text, ensure_ascii=False) in self.page, "not on the page: " + text)

    def test_lessons(self):
        for lesson in LESSONS:
            for text in (lesson.title, lesson.summary, lesson.explanation, lesson.takeaway):
                with self.subTest(lesson=lesson.id):
                    self.there(text)

    def test_quiz(self):
        for question in QUESTIONS:
            for text in [question["q"], question["why"]] + question["options"]:
                with self.subTest(question=question["q"]):
                    self.there(text)


if __name__ == "__main__":
    unittest.main()
