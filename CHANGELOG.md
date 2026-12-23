# Changelog

## Unreleased

- `manara list | head` ends quietly. It used to print an error of Python when the
  pipe closed.
- The words of the lessons and of the quiz are edited, and they are the same in
  the browser and in the terminal. A test compares them.
- The terminal gives the time a PIN holds as the browser does: 12 minutes, or 8
  days with the lock.
- The browser lessons are laid out again, in navy and white, and they can be printed.
  The first page opens with an exercise, the list of the lessons stays in view
  beside each of them, and there is a tour.
- The page about Manara has lesson 6 on it, to be done on the spot in Arabic or in
  English, and a film of the same lesson.
- Spot the phish finds the real domain under country endings such as .com.kw and
  .gov.sa. It used to stop at two labels and name com.kw itself. It also points out
  a whole address in front of the real one, reads a backslash and a question mark
  as a browser does, and no longer suspects a link for having bank in its name.
- The PIN exercise shows minutes and days as they are. The terminal rounded the
  time without a lock to 0 hours.
- The salt exercise no longer cracks a salted hash.
- The strength of a password says where it is enough, at a login that limits
  tries, and where it is not, once the hash is stolen.
- The certificate lesson says correctly what the key in a certificate is for, and
  its valid certificate lasts one year, as real ones may.
- `manara serve` opens the About page and refuses a path outside the pages.

69 tests pass.

## 0.3.0

Completes the web attack trio and makes each lesson self checking.

- New lesson, cross site request forgery, the third of the trio after SQL
  injection and cross site scripting. Watch a hidden form on an attacker's page
  make your bank transfer money using your own logged in session, then turn on a
  CSRF token or a SameSite cookie and watch the forged request get refused. It
  pays off the SameSite flag from the sessions lesson. No real requests are made.
- Every lesson now ends with a quick check, one or two questions drawn from the
  quiz bank, so you can test what you just saw without leaving the lesson.
- The full quiz grows to seventeen questions across all twelve lessons.

Twelve lessons in all. 63 tests pass. Still zero dependencies, still sandboxed
with no real attack tooling and no live targets.

## 0.2.0

Adds a keystone lesson and a way to check what you have learned.

- New lesson, cross site scripting. Post a comment to a guestbook and watch a
  script inside it run in a vulnerable page, then turn on escaping and watch the
  same comment become plain text. It is the sibling of the SQL injection lesson,
  and it ties together the Content Security Policy and HttpOnly cookie lessons as
  its defenses in depth. The danger is described and shown safely, never run.
- New quiz mode. Fifteen questions across all eleven lessons, with an
  explanation after every answer and a running score. In the browser it is one
  click from the lesson list; in the terminal it is manara quiz.

Eleven lessons in all, and the browser still remembers which you have finished.
Everything is sandboxed for learning, with no real attack tooling and no live
targets. 56 tests pass.

## 0.1.0

First release. Manara is a hands on cybersecurity learning tool: short lessons,
each pairing a plain explanation with an interactive exercise and a defensive
takeaway. It runs in the browser with nothing to install, and the same lessons
run offline as a zero dependency Python command line tool.

Ten lessons, a suggested path from fundamentals to applied topics: hashing and
passwords, password strength, brute force and rate limiting, encoding is not
encryption, spotting a phishing link, SQL injection in a safe sandbox, cookies
and sessions, security headers, TLS and certificates, and reading traffic for a
port scan. The browser version remembers which lessons you have completed.
