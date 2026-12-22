"""The catalog of lessons.

Each lesson pairs a short explanation and a defensive takeaway from a topic
module with a title and a one-line summary. The order is a suggested path from
the most fundamental idea to the more applied ones.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List

from . import (bruteforce, csrf, encoding, entropy, hashing, headers, phishing,
               sessions, sqli, tlscert, traffic, xss)


@dataclass
class Lesson:
    id: str
    title: str
    summary: str
    module: object

    @property
    def explanation(self) -> str:
        return self.module.explain()

    @property
    def takeaway(self) -> str:
        return self.module.TAKEAWAY


LESSONS: List[Lesson] = [
    Lesson("hashing", "Hashing and passwords",
           "Why a site keeps a hash of your password, why the same password "
           "always gives the same hash, and what a salt changes.",
           hashing),
    Lesson("strength", "The strength of a password",
           "Measure a password in bits, and see why length counts for more than symbols.",
           entropy),
    Lesson("bruteforce", "Brute force and rate limiting",
           "Work out how long a PIN holds against somebody who guesses, then "
           "add a lock and see the answer change.",
           bruteforce),
    Lesson("encoding", "Encoding is not encryption",
           "Base64, a Caesar shift, and XOR can all be undone without a secret, so they hide nothing.",
           encoding),
    Lesson("phish", "Spot the phish",
           "Find the part of a link that says where it really goes, whatever is written around it.",
           phishing),
    Lesson("sqli", "SQL injection, safely",
           "See what happens when a query is built from what a visitor "
           "types, and how parameters stop it.",
           sqli),
    Lesson("xss", "Cross-site scripting",
           "Watch a comment break into a page and run, then see escaping turn it into plain text.",
           xss),
    Lesson("csrf", "Cross-site request forgery",
           "See how a hidden form on another site can act as you, and the two defenses that stop it.",
           csrf),
    Lesson("sessions", "Cookies and sessions",
           "A session cookie works like a key. Set its flags one by one and "
           "see which attacks they stop.",
           sessions),
    Lesson("headers", "Security headers",
           "Turn on the security headers one by one and see which attack each of them blocks.",
           headers),
    Lesson("tls", "TLS and certificates",
           "See the three checks a browser runs on a certificate, and why each warning appears.",
           tlscert),
    Lesson("traffic", "Reading traffic",
           "Find a port scan in a connection log by hand, the way NetHawk finds one in a capture.",
           traffic),
]

BY_ID = {lesson.id: lesson for lesson in LESSONS}
