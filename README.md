# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> Manara

<!-- film -->
![Ten seconds of Manara: in lesson 6 a pretend login refuses a wrong password, is fooled by a line of text, and refuses the same line once it is repaired](docs/about/flow.gif)

Twelve short lessons on protecting yourself, each with something to try.

**[Open it](https://siteq8.github.io/Manara/)** | [How it works](https://siteq8.github.io/Manara/about/) | [بالعربية](#بالعربية)
<!-- /film -->

They are for people who are starting out. Each lesson explains an idea in plain words, gives you something to try in the browser, and ends with the habit that protects you. The film shows lesson 6, and [the page about Manara](https://siteq8.github.io/Manara/about/) lets you do the same lesson on the spot, in English or in Arabic. The name is Arabic for a lighthouse (منارة).

## The lessons

| No. | Lesson | What you do in it |
| --- | --- | --- |
| 1 | Hashing and passwords | Type a password, see its hash and crack it with a short word list, then add a salt and see the same list fail |
| 2 | The strength of a password | Compare a short clever password with a long plain one, in bits and in time |
| 3 | Brute force and rate limiting | Let an attacker guess a PIN, then lock the account after three wrong tries, and 12 minutes become 8 days |
| 4 | Encoding is not encryption | Scramble a text with base64, a Caesar shift and XOR, and undo each one without a secret |
| 5 | Spot the phish | Type a link and see the part of it that says where it really goes |
| 6 | SQL injection, safely | Break into a pretend login, then let it use parameters and try again |
| 7 | Cross-site scripting | Post a comment with a script in it, then let the site escape it |
| 8 | Cross-site request forgery | Send a bank transfer from somebody else's page, then stop it with a token or a SameSite cookie |
| 9 | Cookies and sessions | Set HttpOnly, Secure and SameSite on a cookie and see which attack each one stops |
| 10 | Security headers | Turn on five headers one by one and read what each of them closes |
| 11 | TLS and certificates | Run three checks on a valid, an expired, a wrongly named and a self-signed certificate |
| 12 | Reading traffic | Find the port scan in a short connection log |

A lesson ends with one or two questions, and a quiz of 17 questions covers them all. The browser remembers which lessons you finished, and nothing you type leaves it.

## In a terminal

The same lessons run with Python 3.9 or later and nothing else, so they suit a classroom with no internet:

```bash
git clone https://github.com/SiteQ8/Manara.git
cd Manara
python3 -m manara list
python3 -m manara learn phish
python3 -m manara quiz
python3 -m manara serve --open
```

`serve` puts the browser lessons on http://127.0.0.1:8100. It needs the clone, because the pages are not in the installed package. The other commands also work after `pipx install git+https://github.com/SiteQ8/Manara.git`, for example `manara learn phish`.

## What is simplified

- The login that you break into is a small imitation of a database, made for this one lesson.
- The strength of a password is counted letter by letter. Four words picked from a list of 2,048 are worth 44 bits, not the 165 that the lesson shows.
- The PIN is guessed in order, from 0000. A real attacker begins with 1234 and with years of birth.
- Some browsers treat a cookie with no SameSite flag as Lax, so the forged transfer in the lesson fails in them.
- A browser checks more of a certificate than the three points in the lesson, such as the whole chain and whether it was withdrawn.
- Finding the real domain covers the common country endings, such as `.com.kw` and `.gov.sa`. The full list of endings has thousands.

There is no real attack and no live target in it. Try what you learn only on systems you own or have written permission to test.

## Tests

```bash
python3 -m unittest discover -s tests
```

They cover the Python side. The browser has its own copy of the lessons in `docs/app/lessons.js`, so a correction goes into both, and one of the tests fails when the words of the two differ.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The password and its salt go into the chapter on cryptography in my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), the PIN and its lock into the one on identity, the three attacks on websites into application security, and reading a link into the chapter on people.

Manara is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
اثنا عشر درسا قصيرا تحمي بها نفسك، وفي كل درس شيء تجربه بيدك.

**[افتحها](https://siteq8.github.io/Manara/)** | [شرحها](https://siteq8.github.io/Manara/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

تدخل كلمة المرور وملحها فصل التشفير من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، ويدخل الرقم السري وقفله فصل الهوية والمصادقة، والهجمات الثلاثة على المواقع فصل أمن التطبيقات، وقراءة الرابط فصل العنصر البشري والتوعية.

منارة من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
