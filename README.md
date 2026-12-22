<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Manara">
  </picture>
</p>
<!-- /logo -->

# Manara

Manara (منارة is Arabic for a lighthouse) is twelve short security lessons for people who are starting out. Each one explains an idea in plain words, gives you something to try in the browser, and ends with the habit that protects you.

**[Open the lessons](https://siteq8.github.io/Manara/)**

![The SQL injection lesson: a pretend login, the query that ran and what it let in](docs/screenshots/sql-injection.png)

## The lessons

| | Lesson | What you do in it |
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
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Manara is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). A step at which people keep stumbling needs a clearer explanation, in the lesson and in the matching example in the book. It adds:

- A four-digit PIN against somebody who guesses, first with no lock on the account and then with one (chapter 6, Identity, Access and National Digital Identity)
- Two people with one password and one hash, and what a salt changes (chapter 7, Cryptography and Trust Infrastructure)
- Three attacks on a website that students try and then stop: SQL injection, cross-site scripting and forged requests (chapter 9, Application Security and Open Banking)
- Where a link really goes: how to read an address from its end, also when it ends in com.kw or gov.sa (chapter 21, People, Culture and Workforce)

The [About page](https://siteq8.github.io/Manara/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

تضم منارة 12 درسا قصيرا في أمن المعلومات للمبتدئين، يشرح كل درس فكرة ثم يعطيك ما تجربه بيدك في المتصفح، وينتهي بالعادة التي تحميك.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

الخطوة التي يتعثر عندها من يجرب الدروس تحتاج إلى شرح أوضح، في الدرس وفي المثال الذي يقابله في الكتاب.

- كلمتا مرور متطابقتان وبصمة واحدة لهما، ثم ماذا يغير الملح العشوائي (الفصل 5، التشفير)
- رمز من أربعة أرقام أمام من يخمنه، بلا قفل ثم مع قفل للحساب (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- ثلاثة هجمات على موقع واحد يجربها الطالب ثم يوقفها: حقن SQL والبرمجة النصية عبر المواقع والطلبات المزورة (الفصل 9، أمن التطبيقات والتطوير الآمن)
- أين يذهب الرابط فعلا: كيف يقرأ العنوان من آخره، ولو كان آخره com.kw أو gov.sa (الفصل 17، العنصر البشري والتوعية الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/Manara/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
