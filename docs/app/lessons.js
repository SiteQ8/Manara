// The lessons in the browser. Each one draws its own exercise, and nothing typed here leaves the page.
(function () {
  "use strict";
  function el(tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html != null) e.innerHTML = html;
    return e;
  }
  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  /* ---- shared logic, ported from the Python core ---- */
  async function sha256Hex(text) {
    var buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.prototype.map.call(new Uint8Array(buf),
      function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  var COMMON_PASSWORDS = ["123456", "password", "123456789", "12345678", "qwerty",
    "abc123", "111111", "iloveyou", "admin", "welcome", "monkey", "dragon",
    "letmein", "football", "sunshine", "princess", "password1", "hunter2"];

  var LOWER = /[a-z]/, UPPER = /[A-Z]/, DIGIT = /[0-9]/;
  function charsetSize(pw) {
    var pool = 0;
    if (LOWER.test(pw)) pool += 26;
    if (UPPER.test(pw)) pool += 26;
    if (DIGIT.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
    return pool;
  }
  function entropyBits(pw) {
    if (!pw) return 0;
    var pool = charsetSize(pw);
    return pool <= 1 ? 0 : pw.length * Math.log2(pool);
  }
  function humanTime(seconds) {
    if (!isFinite(seconds)) return "effectively forever";
    if (seconds < 1) return "less than a second";
    var units = [["year", 31536000], ["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];
    var years = seconds / 31536000;
    if (years >= 1e12) return "trillions of years";
    if (years >= 1e9) return "billions of years";
    if (years >= 1e6) return "millions of years";
    if (years >= 1e3) return "thousands of years";
    for (var i = 0; i < units.length; i++) {
      if (seconds >= units[i][1]) {
        var v = Math.floor(seconds / units[i][1]);
        return v + " " + units[i][0] + (v !== 1 ? "s" : "");
      }
    }
    return "less than a second";
  }
  function strengthLabel(bits) {
    if (bits < 28) return ["very weak", "bad"];
    if (bits < 36) return ["weak", "bad"];
    if (bits < 60) return ["enough only where tries are limited", "warn"];
    if (bits < 128) return ["strong", "good"];
    return ["very strong", "good"];
  }

  var BRANDS = ["paypal", "apple", "google", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "outlook", "office365", "dhl", "fedex"];
  var CONFUSABLE = { "0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t" };
  // under a country ending these are not names of their own: the owner is one step further left, as in example.gov.kw
  var SHARED_ENDINGS = ["com", "net", "org", "gov", "edu", "mil", "co", "ac", "sch", "med"];
  function regDomain(host) {
    var labels = host.split("."), n = labels.length;
    var three = n >= 3 && labels[n - 1].length === 2 && SHARED_ENDINGS.indexOf(labels[n - 2]) >= 0;
    return n >= 2 ? labels.slice(three ? -3 : -2).join(".") : host;
  }
  function isIp(host) {
    var p = host.split(".");
    if (p.length === 4 && p.every(function (x) { return /^\d+$/.test(x) && +x <= 255; })) return true;
    return host.indexOf(":") >= 0;
  }
  function analyzeUrl(url) {
    url = url.trim();
    var full = url.indexOf("://") >= 0 ? url : "http://" + url;
    var scheme = full.split("://", 1)[0].toLowerCase();
    var authority = full.slice(full.indexOf("://") + 3).split(/[\/?#\\]/, 1)[0];
    var place = authority.split("@").pop().toLowerCase();
    var host = place[0] === "[" ? place.slice(1).split("]")[0] : place.split(":")[0];
    var signals = [];
    function danger(t, d) { signals.push({ level: "danger", title: t, detail: d }); }
    function note(t, d) { signals.push({ level: "note", title: t, detail: d }); }
    if (authority.indexOf("@") >= 0) {
      var last = authority.lastIndexOf("@"), shown = authority.slice(0, last), real = authority.slice(last + 1);
      danger("The part before the @ is ignored",
        "A browser sends you to what comes after the @ sign. Here that is " + (real || "the real host") +
        ", not " + (shown || "the text you see") + ".");
    }
    if (host.indexOf("xn--") >= 0)
      danger("Punycode in the domain",
        "xn-- marks a domain written in non-Latin letters. The browser can show it as a name that looks the same as a real one while it leads elsewhere.");
    if (isIp(host))
      danger("The address is a raw IP, not a name",
        "Real services almost always use a domain name. A bare IP address in a link is a common sign of something hiding.");
    var reg = isIp(host) ? host : regDomain(host);
    if (!isIp(host) && host.split(".").length - reg.split(".").length >= 2)
      note("Many subdomains",
        "A long stack of subdomains can bury the real domain, which is at the right-hand end, here " + reg + ".");
    var front = host.slice(0, -reg.length - 1), named = false;
    for (var i = 0; i < BRANDS.length; i++) {
      if (host.indexOf(BRANDS[i]) >= 0 && reg.indexOf(BRANDS[i]) < 0) {
        named = true;
        danger("A brand name sits in the subdomain",
          "The name " + BRANDS[i] + " appears, but the real domain is " + reg + ", not " + BRANDS[i] +
          ". Anyone can put a brand in front of their own domain.");
        break;
      }
    }
    if (!named && front.split(".").slice(1).some(function (x) { return SHARED_ENDINGS.indexOf(x) >= 0; }))
      danger("Another address sits in front of the real one",
        "The link starts with " + front + ", which reads like a whole address, but the real domain is " + reg + ".");
    var stripped = host.replace(/\./g, "");
    outer: for (var b = 0; b < BRANDS.length; b++) {
      for (var d in CONFUSABLE) {
        var faked = BRANDS[b].split(CONFUSABLE[d]).join(d);
        if (faked !== BRANDS[b] && stripped.indexOf(faked) >= 0) {
          danger("A lookalike of a known brand",
            "This contains " + faked + ", a version of " + BRANDS[b] + " with a digit standing in for a letter to fool a quick glance.");
          break outer;
        }
      }
    }
    if (/[^\x00-\x7F]/.test(host))
      danger("Non-standard characters in the domain",
        "The domain uses characters outside the plain Latin set, which can be chosen to look like ordinary letters.");
    if (scheme === "http")
      note("Not using https", "The link is plain http, so the connection is not encrypted. On its own this is not phishing, but sensitive sites should always use https.");
    var verdict = signals.some(function (s) { return s.level === "danger"; }) ? "suspicious" : "looks ok";
    return { registered_domain: reg, signals: signals, verdict: verdict };
  }

  var USERS = [["admin", "s3cr3t-admin-pw"], ["maryam", "correct horse battery"], ["khaled", "hunter2"]];
  function splitTop(clause, keyword) {
    var parts = [], buf = "", i = 0, inStr = false, up = clause.toUpperCase(), key = " " + keyword.toUpperCase() + " ";
    while (i < clause.length) {
      var ch = clause[i];
      if (ch === "'") { inStr = !inStr; buf += ch; i++; continue; }
      if (!inStr && up.substr(i, key.length) === key) { parts.push(buf); buf = ""; i += key.length; continue; }
      buf += ch; i++;
    }
    parts.push(buf);
    return parts;
  }
  function resolveTok(tok, row) {
    tok = tok.trim();
    if (tok.length >= 2 && tok[0] === "'" && tok[tok.length - 1] === "'") return tok.slice(1, -1);
    if (tok in row) return row[tok];
    return tok;
  }
  function evalAtom(atom, row) {
    atom = atom.trim().replace(/^\(+|\)+$/g, "").trim();
    if (atom.indexOf("=") < 0) return false;
    var idx = atom.indexOf("="), left = atom.slice(0, idx), right = atom.slice(idx + 1);
    return resolveTok(left, row) === resolveTok(right, row);
  }
  function evalWhere(clause, row) {
    var ors = splitTop(clause, "OR");
    for (var i = 0; i < ors.length; i++) {
      var ands = splitTop(ors[i], "AND");
      if (ands.every(function (a) { return evalAtom(a, row); })) return true;
    }
    return false;
  }
  function vulnerableLogin(u, p) {
    var query = "SELECT * FROM users WHERE username='" + u + "' AND password='" + p + "'";
    var where = query.split(" WHERE ")[1];
    var matched = USERS.filter(function (r) { return evalWhere(where, { username: r[0], password: r[1] }); });
    return { query: query, granted: matched.length > 0, matched: matched };
  }
  function safeLogin(u, p) {
    var granted = USERS.some(function (r) { return r[0] === u && r[1] === p; });
    return { query: "SELECT * FROM users WHERE username=? AND password=?", params: [u, p], granted: granted };
  }

  function b64e(s) { return btoa(unescape(encodeURIComponent(s))); }
  function b64d(s) { try { return decodeURIComponent(escape(atob(s))); } catch (e) { return "(not valid base64)"; } }
  var ALPHA = "abcdefghijklmnopqrstuvwxyz";
  function caesar(text, shift) {
    return text.replace(/[a-z]/gi, function (ch) {
      var low = ch.toLowerCase(), idx = ALPHA.indexOf(low);
      if (idx < 0) return ch;
      var nc = ALPHA[(idx + shift % 26 + 26) % 26];
      return ch === ch.toUpperCase() ? nc.toUpperCase() : nc;
    });
  }
  function xorHex(text, key) {
    var out = "";
    for (var i = 0; i < text.length; i++) {
      var c = text.charCodeAt(i) ^ (key.length ? key.charCodeAt(i % key.length) : 0);
      out += c.toString(16).padStart(2, "0");
    }
    return out;
  }

  var HEADERS = {
    "Content-Security-Policy": ["Lists exactly where scripts, styles, and other content may load from.",
      "Cross-site scripting, where injected script runs in your page.", "default-src 'self'"],
    "X-Content-Type-Options": ["Tells the browser to trust the declared content type and not guess.",
      "MIME sniffing, where a file is treated as script because the browser guessed.", "nosniff"],
    "X-Frame-Options": ["Controls whether your page may be placed inside a frame.",
      "Clickjacking, where your page is framed invisibly over a decoy.", "DENY"],
    "Strict-Transport-Security": ["Forces every future visit to use https, even if a link says http.",
      "Downgrade and interception on a plain http request.", "max-age=63072000; includeSubDomains"],
    "Referrer-Policy": ["Limits how much of your URL is sent when a user follows a link away.",
      "Leaking paths and query strings, which can hold tokens, to other sites.", "strict-origin-when-cross-origin"]
  };

  function simulatePin(secret, lockoutAfter, lockoutSeconds, gps) {
    var width = secret.length, space = Math.pow(10, width), tries = 0;
    for (var n = 0; n < space; n++) { tries++; if (String(n).padStart(width, "0") === secret) break; }
    var noLimit = tries / gps;
    var withLockout = null;
    if (lockoutAfter) withLockout = tries / gps + Math.floor((tries - 1) / lockoutAfter) * lockoutSeconds;
    return { width: width, space: space, tries: tries, noLimit: noLimit, withLockout: withLockout };
  }

  function analyzeSession(flags) {
    var httpOnly = !!flags.HttpOnly, secure = !!flags.Secure, sameSite = !!flags.SameSite;
    var risks = [], safe = [];
    (httpOnly ? safe : risks).push(httpOnly
      ? { title: "Hidden from page scripts", detail: "HttpOnly is set, so page scripts cannot read the cookie, which blocks theft through cross-site scripting." }
      : { title: "Readable by page scripts", detail: "Without HttpOnly, any script on the page can read the cookie. A single cross-site scripting bug then hands the whole session to an attacker." });
    (secure ? safe : risks).push(secure
      ? { title: "Sent only over https", detail: "Secure is set, so the cookie is only ever sent over https and cannot be sniffed in the clear." }
      : { title: "Sent over plain http", detail: "Without Secure, the cookie rides along on any plain http request, where anyone on the network path can read it." });
    (sameSite ? safe : risks).push(sameSite
      ? { title: "Held back on cross-site requests", detail: "SameSite is set, so the cookie is not sent on requests started by other sites, which blocks cross-site request forgery." }
      : { title: "Sent on cross-site requests", detail: "Without SameSite, the browser attaches the cookie even to requests started by another site, which is what makes cross-site request forgery work." });
    return { risks: risks, safe: safe, exposure: risks.length, protected: safe.length };
  }

  var TRUSTED_CAS = ["Example Trust CA", "Global Root CA"];
  function hostMatches(pattern, hostname) {
    pattern = pattern.toLowerCase(); hostname = hostname.toLowerCase();
    if (pattern === hostname) return true;
    if (pattern.indexOf("*.") === 0) {
      var base = pattern.slice(2), parts = hostname.split(/\.(.+)/);
      return parts.length >= 2 && parts[1] === base;
    }
    return false;
  }
  function validateCert(cert, hostname, today) {
    var checks = [];
    var notExpired = cert.valid_from <= today && today <= cert.valid_to;
    checks.push({ name: "Within its validity dates", ok: notExpired,
      note: notExpired ? "Valid from " + cert.valid_from + " to " + cert.valid_to + "."
        : "Today is " + today + ", outside " + cert.valid_from + " to " + cert.valid_to + ". An expired certificate is no longer trusted." });
    var hostOk = hostMatches(cert.subject, hostname);
    checks.push({ name: "Issued for this hostname", ok: hostOk,
      note: hostOk ? "The certificate names " + cert.subject + ", which matches " + hostname + "."
        : "The certificate names " + cert.subject + ", but you connected to " + hostname + ". A certificate for the wrong name proves nothing about this site." });
    var trustedIssuer = (!cert.self_signed) && TRUSTED_CAS.indexOf(cert.issuer) >= 0;
    var issuerNote = cert.self_signed ? "The certificate signed itself. Anyone can make one, so it proves no independent identity."
      : trustedIssuer ? "Signed by " + cert.issuer + ", a trusted authority."
      : "Signed by " + cert.issuer + ", which is not a trusted authority, so the chain of trust is broken.";
    checks.push({ name: "Signed by a trusted authority", ok: trustedIssuer, note: issuerNote });
    return { hostname: hostname, subject: cert.subject, checks: checks, trusted: checks.every(function (c) { return c.ok; }) };
  }
  var CERT_SCENARIOS = {
    valid: { label: "A normal, valid certificate", hostname: "shop.example.com",
      cert: { subject: "shop.example.com", issuer: "Example Trust CA", valid_from: "2025-06-01", valid_to: "2026-06-01", self_signed: false } },
    expired: { label: "An expired certificate", hostname: "shop.example.com",
      cert: { subject: "shop.example.com", issuer: "Example Trust CA", valid_from: "2023-01-01", valid_to: "2024-01-01", self_signed: false } },
    wrong_host: { label: "A certificate for the wrong site", hostname: "shop.example.com",
      cert: { subject: "other-site.example", issuer: "Global Root CA", valid_from: "2025-06-01", valid_to: "2026-06-01", self_signed: false } },
    self_signed: { label: "A self-signed certificate", hostname: "shop.example.com",
      cert: { subject: "shop.example.com", issuer: "shop.example.com", valid_from: "2025-06-01", valid_to: "2026-06-01", self_signed: true } }
  };
  var CERT_TODAY = "2025-09-01";

  var SAMPLE_LOG = [
    ["10.0.0.5", "10.0.0.20", 443], ["10.0.0.5", "10.0.0.20", 443],
    ["10.0.0.7", "10.0.0.20", 80], ["10.0.0.7", "10.0.0.21", 443],
    ["10.0.0.9", "10.0.0.20", 443]
  ];
  [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443].forEach(function (p) {
    SAMPLE_LOG.push(["10.0.0.66", "10.0.0.20", p]);
  });
  SAMPLE_LOG.push(["10.0.0.8", "10.0.0.21", 443]);
  function summarizeLog(log) {
    var by = {};
    log.forEach(function (r) {
      var e = by[r[0]] || (by[r[0]] = { source: r[0], ports: {}, hosts: {}, connections: 0 });
      e.ports[r[2]] = 1; e.hosts[r[1]] = 1; e.connections++;
    });
    var rows = Object.keys(by).map(function (k) {
      var e = by[k];
      return { source: e.source, distinct_ports: Object.keys(e.ports).length,
        distinct_hosts: Object.keys(e.hosts).length, connections: e.connections,
        ports: Object.keys(e.ports).map(Number).sort(function (a, b) { return a - b; }) };
    });
    rows.sort(function (a, b) { return b.distinct_ports - a.distinct_ports; });
    return rows;
  }
  function detectPortScan(log, threshold) {
    threshold = threshold || 15;
    var rows = summarizeLog(log), scanners = [];
    rows.forEach(function (r) {
      if (r.distinct_ports >= threshold)
        scanners.push({ source: r.source, distinct_ports: r.distinct_ports,
          target: r.distinct_hosts === 1 ? "a single host" : null, sample_ports: r.ports.slice(0, 12) });
    });
    return { rows: rows, scanners: scanners, threshold: threshold };
  }

  var XSS_TRIGGERS = [
    [/<script/i, "a <script> block, which runs immediately"],
    [/on\w+\s*=/i, "an inline event handler such as onerror or onload, which runs on the element"],
    [/javascript:/i, "a javascript: URL, which runs when followed"],
    [/<iframe/i, "an injected iframe, which can load hostile content"]
  ];
  function escapeHtml(text) {
    return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function xssTriggers(comment) {
    var hits = [];
    XSS_TRIGGERS.forEach(function (t) { if (t[0].test(comment)) hits.push(t[1]); });
    return hits;
  }
  function renderUnsafe(comment) {
    var t = xssTriggers(comment);
    return { inserted: comment, would_execute: t.length > 0, triggers: t, safe: false };
  }
  function renderSafe(comment) {
    return { inserted: escapeHtml(comment), would_execute: false, triggers: [], safe: true };
  }

  var QUIZ = [
    { lesson: "hashing", q: "Why is storing a bare SHA-256 of a password still risky?",
      options: ["It can be decrypted with the right key", "The same password always hashes the same, so common ones can be matched from a precomputed list", "SHA-256 is too slow to be practical", "It cannot store long passwords"],
      answer: 1, why: "Hashes are deterministic, so identical passwords share a hash, and one word list can be matched against many users at once." },
    { lesson: "hashing", q: "What does adding a per-user salt achieve?",
      options: ["It encrypts the password", "It makes the hash shorter", "It makes each hash unique, so a precomputed list must be redone for every user", "It removes the need for a slow hash"],
      answer: 2, why: "A unique salt per user defeats precomputation, though a slow password hash is still needed to make each guess expensive." },
    { lesson: "strength", q: "Which password is strongest against guessing?",
      options: ["A short one with symbols like P@ss1!", "A long passphrase of several ordinary words", "A common word with a number on the end", "Anything with a capital letter"],
      answer: 1, why: "Length adds far more entropy than complexity, so a long passphrase beats a short scramble of symbols." },
    { lesson: "bruteforce", q: "How does a lockout after a few wrong tries help against brute force?",
      options: ["It makes the secret longer", "It encrypts the attempts", "It slows the guess rate to a crawl and raises alarms", "It hides the login page"],
      answer: 2, why: "Rate limiting changes the guesses per second, turning a fast attack into a slow, noisy one." },
    { lesson: "encoding", q: "Why is base64 not a way to keep something secret?",
      options: ["It is too short", "Anyone can decode it, since no key is needed", "It only works on text", "It changes every time"],
      answer: 1, why: "Encoding needs no secret to reverse, so it hides nothing. Only encryption with a key keeps data secret." },
    { lesson: "phish", q: "In http://paypal.com.secure-login.example/verify, where does the link really go?",
      options: ["paypal.com", "secure-login.example", "verify", "It is safe because it says paypal"],
      answer: 1, why: "The real domain is the last two parts of the name before the first slash, here secure-login.example. The brand in front is decoration." },
    { lesson: "phish", q: "What is the safest habit when a link looks suspicious?",
      options: ["Click it to check", "Trust it if it uses https", "Do not click; go to the site yourself", "Forward it to a friend first"],
      answer: 2, why: "https says that the connection is encrypted, and nothing about who is at the other end. Type the address yourself instead of clicking." },
    { lesson: "sqli", q: "Why does entering ' OR '1'='1 as a password bypass a naive login?",
      options: ["It guesses the real password", "It closes the string and adds a condition that is always true, so the query matches every row", "It crashes the database", "It is a known admin backdoor"],
      answer: 1, why: "The input breaks out of the string and changes the query's logic to something always true." },
    { lesson: "sqli", q: "What actually stops SQL injection?",
      options: ["Filtering out bad words", "Parameterized queries that treat input as data, never as query text", "Hiding error messages", "Using a longer password"],
      answer: 1, why: "Parameters send the query and the values separately, so input can never become part of the command." },
    { lesson: "xss", q: "What makes cross-site scripting possible?",
      options: ["A weak password", "Input placed into a page without escaping, so markup in it runs", "An expired certificate", "A missing salt"],
      answer: 1, why: "Unescaped output lets a comment's script tag or event handler become part of the page and execute." },
    { lesson: "xss", q: "What is the primary fix for cross-site scripting?",
      options: ["Escape output for its context so input is shown as text", "Rename the input fields", "Use a faster server", "Block all HTML forms"],
      answer: 0, why: "Escaping output turns markup into harmless text. A Content Security Policy and HttpOnly cookies are defense in depth." },
    { lesson: "csrf", q: "How does cross-site request forgery make a bank act as you?",
      options: ["It steals your password", "The browser attaches your session cookie even to a request started by another site", "It reads your screen", "It guesses your session id"],
      answer: 1, why: "The browser sends your session cookie automatically, so a hidden form on another site can post as you." },
    { lesson: "csrf", q: "Which pair of defenses stops cross-site request forgery?",
      options: ["A longer password and a captcha", "A secret CSRF token in your forms, and SameSite cookies", "Hiding the transfer button", "Encrypting the database"],
      answer: 1, why: "A CSRF token cannot be known by the attacker's page, and a SameSite cookie is not sent cross-site at all." },
    { lesson: "sessions", q: "What does the HttpOnly flag on a session cookie prevent?",
      options: ["The cookie being sent over http", "Page scripts reading the cookie, blocking theft through cross-site scripting", "The user logging out", "The cookie expiring"],
      answer: 1, why: "HttpOnly hides the cookie from JavaScript, so an XSS bug cannot steal the session." },
    { lesson: "headers", q: "Which header most directly limits where scripts may load from?",
      options: ["Referrer-Policy", "Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security"],
      answer: 1, why: "A Content Security Policy restricts script sources, which is the strongest defense a header gives against injected script." },
    { lesson: "tls", q: "A site's certificate is valid and unexpired but issued for another hostname. What should happen?",
      options: ["The browser trusts it anyway", "The browser warns, because identity is not proven for this site", "It is fine as long as it is https", "The connection is faster"],
      answer: 1, why: "A certificate for the wrong name proves nothing about this site, so the browser cannot trust the identity." },
    { lesson: "traffic", q: "In a connection log, what is the signature of a port scan?",
      options: ["One source reaching many different ports or hosts in a short span", "A single connection to port 443", "Two users talking to the same server", "A slow download"],
      answer: 0, why: "An ordinary client uses a port or two. A scanner tries many ports, or many machines, one after the other." }
  ];
  function gradeQuiz(answers) {
    var correct = 0, results = [];
    QUIZ.forEach(function (q, i) {
      var chosen = i < answers.length ? answers[i] : null;
      var ok = chosen === q.answer;
      if (ok) correct++;
      results.push({ lesson: q.lesson, chosen: chosen, answer: q.answer, correct: ok, why: q.why });
    });
    return { score: correct, total: QUIZ.length, results: results };
  }

  var CSRF_TOKEN = "tok-7f3a9c21";
  function attemptTransfer(crossSite, token, csrfProtection, sameSiteCookie, loggedIn) {
    if (loggedIn === undefined) loggedIn = true;
    var cookieSent = loggedIn && !(crossSite && sameSiteCookie);
    var authenticated = cookieSent;
    var tokenOk = (!csrfProtection) || (token === CSRF_TOKEN);
    var executed = authenticated && tokenOk;
    var blockedBy = null, explanation;
    if (executed) {
      explanation = crossSite
        ? "The forged request went through. The session cookie rode along automatically and nothing else was checked, so the bank acted as you."
        : "A normal request from the real site, with the session and the right token.";
    } else if (!authenticated) {
      blockedBy = "SameSite cookie";
      explanation = "The session cookie was marked SameSite, so the browser did not attach it to a request from another site. The server saw no session and refused.";
    } else {
      blockedBy = "CSRF token";
      explanation = "The request reached the server with a session but without the secret token the real forms carry. The attacker's page cannot know it, so the server refused.";
    }
    return { cross_site: crossSite, cookie_sent: cookieSent, authenticated: authenticated,
      token_ok: tokenOk, executed: executed, blocked_by: blockedBy, explanation: explanation };
  }

  /* ---- the lessons, in the order they are taught ---- */
  var LESSONS = [
    { id: "hashing", title: "Hashing and passwords",
      summary: "Why a site keeps a hash of your password, why the same password always gives the same hash, and what a salt changes.",
      explain: "A hash turns a password into a fixed fingerprint that cannot be turned back into it. A site that keeps only the hash does not give everyone's password away at once when its database is stolen. But the same password always gives the same hash, so an attacker can hash a list of common passwords once and look for matches. A salt is a random value stored with each user and hashed together with the password. Two people with the same password then have different hashes, and a list prepared in advance is useless. A slow hash built for passwords, such as bcrypt, scrypt, or Argon2, makes each try expensive as well.",
      takeaway: "Store passwords with a slow, salted password hash such as bcrypt, scrypt, or Argon2. Never use a bare MD5 or SHA-256, and never store the password itself." },
    { id: "strength", title: "The strength of a password",
      summary: "Measure a password in bits, and see why length counts for more than symbols.",
      explain: "What makes a password strong is the number of possibilities an attacker has to go through. That number is its entropy, measured in bits, and each extra bit doubles the work. Length adds bits far faster than symbols do, which is why a long passphrase of ordinary words beats a short scramble of symbols. The measure assumes that every character was picked at random. A password built on a common word is much weaker than its number says, because an attacker tries words before characters.",
      takeaway: "Choose length over tricks. Give each account a long passphrase of its own, keep them in a password manager, and turn on two-factor authentication." },
    { id: "bruteforce", title: "Brute force and rate limiting",
      summary: "Work out how long a PIN holds against somebody who guesses, then add a lock and see the answer change.",
      explain: "A brute force attack tries every possibility. Whether that is hopeless or easy depends on two numbers: how many possibilities there are, and how many the attacker can try each second. A four-digit PIN has only ten thousand, and it falls in minutes when nothing limits the guessing. Rate limiting changes the second number. If the system refuses further tries for some minutes after a few wrong ones, the same PIN takes days and a six-digit one takes years, and every lock on the way is an alarm.",
      takeaway: "Slow down failed tries, and lock the account after a few. Even a short secret then becomes impractical to guess, and the attack shows up in the logs." },
    { id: "encoding", title: "Encoding is not encryption",
      summary: "Base64, a Caesar shift, and XOR can all be undone without a secret, so they hide nothing.",
      explain: "Encoding changes how data is written so that it can travel safely, and obfuscation scrambles it so that it is not obvious at a glance. Neither is encryption, because neither needs a secret to undo. Base64 is a way to write bytes with a safe alphabet, and anyone can decode it. A Caesar shift, or an XOR with a key that is known, comes undone as soon as the method is known. Encryption is different: everybody may know the method, and without the key they still cannot undo it.",
      takeaway: "Base64, hex, and simple XOR protect nothing. Data that has to stay secret needs real encryption with a key, such as AES, from a library that others have reviewed." },
    { id: "phish", title: "Spot the phish",
      summary: "Find the part of a link that says where it really goes, whatever is written around it.",
      explain: "A phishing link looks like one thing and leads to another. The habit to learn is to find the real domain: the last two parts of the name before the first single slash, or the last three under a country ending such as .com.kw or .gov.sa. Attackers dress it up. They put a trusted brand in a subdomain, swap letters for lookalike digits or foreign characters, hide the true host after an @ sign, or use a raw IP address. None of this changes where you land, only how the link reads at a glance.",
      takeaway: "Read a link from the right. Find the real domain just before the first slash, two parts long, or three under an ending such as .com.kw, and do not trust the rest. When unsure, do not click, and go to the site yourself." },
    { id: "sqli", title: "SQL injection, safely",
      summary: "See what happens when a query is built from what a visitor types, and how parameters stop it.",
      explain: "When an application pastes what a visitor typed into the text of a database query, the input can break out of its place and change what the query does. The classic example is a login where the attacker enters, as the password, a quote that closes the string and then a condition that is always true. The database now sees a WHERE clause that every row passes. Filtering out bad words does not fix this. A parameterized query does: it sends the query and the values separately, so input stays data and can never become part of the command.",
      takeaway: "Never build a query by joining its text with input. Use parameterized queries, also called prepared statements, so that input is always data." },
    { id: "xss", title: "Cross-site scripting",
      summary: "Watch a comment break into a page and run, then see escaping turn it into plain text.",
      explain: "Cross-site scripting is the same mistake as SQL injection in another place: there the input broke into a database query, here it breaks into the HTML of a page. When a site takes something a visitor typed, such as a comment, a name, or a search term, and puts it into the page without escaping, any markup in it becomes part of the page. A comment with a script tag or an event handler in it then runs in the browser of every visitor, where it can read their session cookie or act as them. The fix follows the same idea: treat input as data. Escape it for the place it is going to, so that a script tag is shown as text and never runs. A Content Security Policy and an HttpOnly cookie, which have lessons of their own further on, are the second line behind that.",
      takeaway: "Escape output for the place it goes to, or use a framework that does it by default. Add a Content Security Policy and HttpOnly cookies as a second line of defense." },
    { id: "csrf", title: "Cross-site request forgery",
      summary: "See how a hidden form on another site can act as you, and the two defenses that stop it.",
      explain: "This attack steals no password and injects no code. It uses something your browser does by itself: it attaches your session cookie to every request for a site, even a request that another site started. So if you are logged in to your bank and then visit an attacker's page, a hidden form there can post a transfer to the bank, and your session goes with it. The bank sees a request that looks like yours. Two defenses stop it. A CSRF token is a secret that the real site puts in its own forms and checks when they come back, and the attacker's page cannot know it. A SameSite cookie, explained in the lesson on sessions, is not sent with requests from other sites, so the forged request arrives with no session.",
      takeaway: "Protect every request that changes something with a CSRF token or SameSite cookies, and never let a plain GET change anything." },
    { id: "sessions", title: "Cookies and sessions",
      summary: "A session cookie works like a key. Set its flags one by one and see which attacks they stop.",
      explain: "After you log in, the server gives your browser a session cookie, a random id that stands in for you on every later request. It saves you from typing the password again, and it also means that whoever holds the cookie is you. Three flags decide how well it is guarded. HttpOnly keeps page scripts from reading it, so a cross-site scripting bug cannot steal it. Secure keeps it off plain http, so nobody on the network can read it on the way. SameSite keeps it from being sent with requests started by other sites, which stops cross-site request forgery. Each flag that is missing leaves its attack open.",
      takeaway: "Set HttpOnly, Secure, and SameSite on session cookies, and give sessions a short life and a logout that really ends them." },
    { id: "headers", title: "Security headers",
      summary: "Turn on the security headers one by one and see which attack each of them blocks.",
      explain: "A web server can send a handful of response headers that tell the browser how to protect the page. They cost nothing, and each one closes one door. A Content Security Policy limits where scripts may come from. nosniff stops the browser from guessing the type of a file and running it as a script. X-Frame-Options stops your page from being used in a clickjacking overlay. Strict-Transport-Security keeps the site on https. A Referrer-Policy keeps your URLs, which may carry tokens, from leaking to other sites. A missing header is not a breach in itself, but it leaves the browser without that protection.",
      takeaway: "Set the security headers on every response. Try the Content Security Policy on a test copy first, because it can block your own scripts too." },
    { id: "tls", title: "TLS and certificates",
      summary: "See the three checks a browser runs on a certificate, and why each warning appears.",
      explain: "When you connect over https, the site sends a certificate that does two jobs. It carries the site's public key, with which your browser checks that the other end holds the matching private key, and it names the site that this key belongs to. Your browser accepts it only if three things hold. The certificate must be within its validity dates, it must be issued for the exact hostname you visited, and it must be signed by an authority your browser already trusts, through an unbroken chain. If one of them fails, the connection may still be encrypted, but the identity is unproven, and that is what the warning tells you. A self-signed certificate fails the last check, because anyone can make one.",
      takeaway: "A certificate warning means that the site could not prove who it is. Do not click through it on anything that matters, because your data may go encrypted to a stranger." },
    { id: "traffic", title: "Reading traffic",
      summary: "Find a port scan in a connection log by hand, the way NetHawk finds one in a capture.",
      explain: "A defender reads a lot of traffic, and the first pattern to learn is the port scan. Normal clients talk to a service or two on their usual ports. A scanner does the opposite: one source tries a long list of ports on a target, or the same port on many machines, to learn what is open. You can see it without any tool. Group the log by source, and count how many different ports or machines each one touched. The address with a count far above the rest is the scanner. NetHawk does the same counting over a real capture.",
      takeaway: "Group the connections by source, and count the ports and machines each one reached. One connection says nothing on its own. A source that reached many ports, or many machines, is scanning." }
  ];

  /* ---- pieces the exercises share ---- */
  // a line that says how it came out: kind is good, bad or plain. rest is markup and comes escaped
  function verdict(kind, head, rest) { return "<p class='verdict " + kind + "'><b>" + esc(head) + "</b>" + (rest ? " " + rest : "") + "</p>"; }
  function item(kind, title, detail) { return "<li class='" + kind + "'><b>" + esc(title) + "</b>" + (detail ? "<span>" + esc(detail) + "</span>" : "") + "</li>"; }
  function items(list) { return "<ul class='items'>" + list.join("") + "</ul>"; }
  function shown(label, text) { return "<p class='small'>" + label + "</p><pre dir='auto'>" + esc(text) + "</pre>"; }
  function out(root) { var o = el("div", "out"); o.setAttribute("aria-live", "polite"); root.appendChild(o); return o; }
  function field(root, label, value, tag) {
    var l = el("label", "field", esc(label)), n = el(tag || "input");
    if (!tag) { n.type = "text"; n.autocomplete = "off"; n.spellcheck = false; }
    n.dir = "auto"; n.value = value;
    l.appendChild(n); root.appendChild(l);
    return n;
  }
  function lower(s) { return /^[A-Z][a-z]/.test(s) ? s.charAt(0).toLowerCase() + s.slice(1) : s; }
  function choice(root, label, options) {
    var l = el("label", "field", esc(label)), n = el("select");
    options.forEach(function (o) { var x = el("option", null, esc(o[1])); x.value = o[0]; n.appendChild(x); });
    l.appendChild(n); root.appendChild(l);
    return n;
  }
  function tick(root, title, detail, on, change) {
    var l = el("label", "tick"), n = el("input");
    n.type = "checkbox"; n.checked = on;
    n.onchange = function () { change(n.checked); };
    l.appendChild(n);
    l.appendChild(el("span", null, "<b>" + esc(title) + "</b>" + (detail ? "<small>" + esc(detail) + "</small>" : "")));
    root.appendChild(l);
    return n;
  }
  function row(root) { var d = el("div", "row"); root.appendChild(d); return d; }
  function button(root, text, press, first) { var b = el("button", first ? "btn first" : "btn", esc(text)); b.type = "button"; b.onclick = press; root.appendChild(b); return b; }
  function track(root) { var t = el("div", "track"), i = el("i"); t.appendChild(i); root.appendChild(t); return function (share, kind) { i.style.setProperty("--w", share); i.className = kind; }; }

  // the link as it was typed, with light on the part that says where it goes
  function lightUp(url) {
    var from = url.indexOf("://") >= 0 ? url.indexOf("://") + 3 : 0;
    var stop = url.slice(from).search(/[\/?#\\]/), to = stop < 0 ? url.length : from + stop;
    var at = url.lastIndexOf("@", to - 1);
    if (at >= from) from = at + 1;
    var port = url.slice(from, to).search(/:\d*$/);
    if (port >= 0) to = from + port;
    var host = url.slice(from, to), real = isIp(host) ? host : regDomain(host), cut = to - real.length;
    return "<p class='link'>" + esc(url.slice(0, cut)) + "<mark>" + esc(url.slice(cut, to)) + "</mark>" + esc(url.slice(to)) + "</p>";
  }
  var LINKS = [["http://paypal.com.secure-login.example/verify", "A brand in front"], ["https://paypa1.com/login", "A digit for a letter"],
    ["http://example.com.kw.renew-id.example/login", "A familiar ending"], ["https://paypal.com@renew-id.example/login", "An @ sign"], ["http://192.168.0.5/reset", "Only numbers"], ["https://ebank.example.com.kw/login", "An honest one"]];
  function linkExercise(root, brief) {
    var inp = field(root, "Type a link, or try one of these", LINKS[0][0]), ex = row(root), o = out(root);
    LINKS.forEach(function (l) { button(ex, l[1], function () { inp.value = l[0]; draw(); }); });
    function draw() {
      var url = inp.value.trim();
      if (!url) { o.innerHTML = verdict("plain", "Type a link to see where it goes."); return; }
      var r = analyzeUrl(url), bad = r.signals.filter(function (s) { return s.level === "danger"; });
      o.innerHTML = lightUp(url) + verdict(bad.length ? "bad" : "good", "It goes to " + r.registered_domain + ".", bad.length ? "" : "Nothing in it tries to hide that.") +
        items((brief ? bad.slice(0, 1) : r.signals).map(function (s) { return item(s.level === "danger" ? "bad" : "plain", s.title, s.detail); }));
    }
    inp.oninput = draw; draw();
  }

  /* ---- the exercises ---- */
  var EXERCISES = {
    hashing: { title: "Type a password and watch it hash", hint: "Try a common one such as password or hunter2, then crack it.", draw: function (root) {
      var inp = field(root, "A password", "hunter2"), o = out(root), controls = row(root), salt = "";
      button(controls, "Crack it with a word list", crack, true);
      var salting = button(controls, "Add a salt", function () { salt = salt ? "" : Math.random().toString(16).slice(2, 10); salting.textContent = salt ? "Remove the salt" : "Add a salt"; res.innerHTML = ""; draw(); });
      var res = out(root);
      async function draw() {
        var pw = inp.value, h = await sha256Hex(pw), sh = salt ? await sha256Hex(salt + pw) : "";
        o.innerHTML = shown("Its SHA-256. Anyone else who types the same password gets the same one.", h) + (salt ? shown("The same password with the salt " + esc(salt) + ", stored for this user only", sh) : "");
      }
      async function crack() {
        var target = await sha256Hex(salt + inp.value), n = COMMON_PASSWORDS.length;
        for (var i = 0; i < n; i++) {
          // a thief with a ready-made list has hashed the words without this user's salt
          if (await sha256Hex(COMMON_PASSWORDS[i]) === target) { res.innerHTML = verdict("bad", "Cracked.", "It was word " + (i + 1) + " of a list of " + n + ": " + esc(COMMON_PASSWORDS[i]) + "."); return; }
        }
        res.innerHTML = verdict("good", "Not found.", salt ? "The ready-made list of hashes is useless here. It would have to be made again for this one user." : "It is not among the " + n + " words of the list. A real list has millions.");
      }
      inp.oninput = function () { res.innerHTML = ""; draw(); };
      draw();
    } },
    strength: { title: "Build a password and watch its strength", hint: "Compare a short clever one with a long plain one.", draw: function (root) {
      var inp = field(root, "A password", "P@ss1!"), ex = row(root), bar = track(root), o = out(root);
      [["P@ss1!", "Short and clever"], ["correct horse battery staple", "Long and plain"], ["Tr0ub4dour&3", "The famous one"]].forEach(function (p) { button(ex, p[1], function () { inp.value = p[0]; draw(); }); });
      function draw() {
        var pw = inp.value, bits = entropyBits(pw), lab = strengthLabel(bits), kind = lab[1] === "warn" ? "plain" : lab[1];
        bar(Math.min(1, bits / 128), kind);
        if (!pw) { o.innerHTML = verdict("plain", "Type a password to see its strength."); return; }
        var time = Math.pow(2, bits) / 2 / 1e11;
        o.innerHTML = verdict(kind, bits.toFixed(0) + " bits, " + lab[0] + ".", "If its hash is stolen, 100 billion tries a second " + (isFinite(time) ? "find it in " + humanTime(time) + " on average." : "never find it.")) +
          "<p class='small'>" + (pw.length === 1 ? "1 character, one of " + charsetSize(pw) + "." : pw.length + " characters, each one of " + charsetSize(pw) + ". This counts them as if they were picked at random, so a word from a dictionary is weaker than it looks.") + "</p>";
      }
      inp.oninput = draw; draw();
    } },
    bruteforce: { title: "Pick a PIN and let an attacker guess it", hint: "The attacker tries 0000, then 0001, ten times a second.", draw: function (root) {
      var inp = field(root, "A PIN of up to six digits", "7391"), lock = true; inp.maxLength = 6; inp.inputMode = "numeric";
      tick(root, "Lock the account for five minutes after three wrong tries", "", true, function (on) { lock = on; run(); });
      var o = out(root);
      function run() {
        var pin = inp.value.replace(/\D/g, "") || "0000", s = simulatePin(pin, lock ? 3 : null, 300, 10), locks = Math.floor((s.tries - 1) / 3);
        o.innerHTML = "<p>A PIN of " + s.width + (s.width === 1 ? " digit" : " digits") + " is one of " + s.space.toLocaleString("en") + ". Guessing in order reaches " + esc(pin) + " at try " + s.tries.toLocaleString("en") + ".</p>" +
          (lock ? verdict("good", "With the lock: " + humanTime(s.withLockout) + ".", locks ? "The account locks " + (locks === 1 ? "once" : locks.toLocaleString("en") + " times") + " on the way, and each lock is an alarm." : "It fell before the first lock.") : verdict("bad", "With no lock: " + humanTime(s.noLimit) + ".", "Nobody has to notice."));
      }
      inp.oninput = run; run();
    } },
    encoding: { title: "Scramble some text and watch it come back", hint: "None of the three needs a secret to be undone.", draw: function (root) {
      var inp = field(root, "Some text", "attack at dawn", "textarea");
      var how = choice(root, "How to scramble it", [["base64", "base64"], ["caesar", "Caesar, three letters forward"], ["xor", "XOR with the word key"]]), o = out(root);
      function draw() {
        var t = inp.value, enc, dec;
        if (how.value === "base64") { enc = b64e(t); dec = b64d(enc); }
        else if (how.value === "caesar") { enc = caesar(t, 3); dec = caesar(enc, -3); }
        else { enc = xorHex(t, "key"); dec = (enc.match(/.{2}/g) || []).map(function (h, i) { return String.fromCharCode(parseInt(h, 16) ^ "key".charCodeAt(i % 3)); }).join(""); }
        o.innerHTML = shown("What it looks like", enc) + shown("And undone, by anyone who knows the method", dec) + verdict("bad", "Not secret.", "Hiding the method is not the same as having a key.");
      }
      inp.oninput = draw; how.onchange = draw; draw();
    } },
    phish: { title: "Find where a link really goes", hint: "The light falls on the real domain. Everything else in the link is only what somebody chose to write.", draw: function (root) { linkExercise(root, false); } },
    sqli: { title: "Break into a pretend login", hint: "The table has three users and it is not a real database. The password below is the classic injection.", draw: function (root) {
      var u = field(root, "User name", "admin"), p = field(root, "Password", "' OR '1'='1");
      var how = choice(root, "How the site builds its query", [["paste", "It pastes the input into the query"], ["safe", "It sends the input separately, as parameters"]]), c = row(root), o = out(root);
      button(c, "Try to log in", go, true);
      button(c, "Use the injection again", function () { p.value = "' OR '1'='1"; go(); });
      function go() {
        var safe = how.value === "safe", r = safe ? safeLogin(u.value, p.value) : vulnerableLogin(u.value, p.value), all = !safe && r.matched.length === USERS.length;
        o.innerHTML = shown("The query that ran", r.query) + (safe ? shown("The values, sent apart from it", r.params.join("\n")) : "") +
          (r.granted ? verdict(all || p.value.indexOf("'") >= 0 ? "bad" : "plain", "You are in.", all ? "Every row matched, so the whole table leaked." : "") : verdict("good", "Refused.", safe && p.value.indexOf("'") >= 0 ? "The injection was compared with the password like any other text." : ""));
      }
      how.onchange = go; go();
    } },
    xss: { title: "Post a comment in a guest book", hint: "Nothing you write here runs. The page only tells you what would have run.", draw: function (root) {
      var steal = "<script>fetch('/steal?c='+document.cookie)<\/script>", image = "<img src=x onerror=\"fetch('/steal?c='+document.cookie)\">";
      var inp = field(root, "Your comment", steal, "textarea");
      var how = choice(root, "What the site does with it", [["raw", "It puts the comment into the page as it is"], ["safe", "It escapes the comment first"]]), c = row(root), o = out(root);
      button(c, "Post the comment", go, true);
      button(c, "A script", function () { inp.value = steal; go(); });
      button(c, "A broken picture", function () { inp.value = image; go(); });
      function go() {
        if (how.value === "safe") { o.innerHTML = shown("What is in the page now", renderSafe(inp.value).inserted) + verdict("good", "Nothing runs.", "The markup became characters, so it is only read."); return; }
        var r = renderUnsafe(inp.value);
        o.innerHTML = shown("What is in the page now", r.inserted) + (r.would_execute ? verdict("bad", "This runs in the browser of every visitor.", "It can reach their session cookie, unless the cookie is HttpOnly.") + items(r.triggers.map(function (t) { return item("bad", t.charAt(0).toUpperCase() + t.slice(1)); }))
          : verdict("good", "Nothing to run.", "This comment has no script and no handler in it."));
      }
      how.onchange = go; go();
    } },
    csrf: { title: "Send a transfer from somebody else's page", hint: "You are logged in to your bank, and you open a page with a hidden form in it.", draw: function (root) {
      var state = { csrf: false, samesite: false }, from = true;
      tick(root, "The bank asks for a CSRF token with every transfer", "", false, function (on) { state.csrf = on; draw(); });
      tick(root, "The session cookie is marked SameSite", "", false, function (on) { state.samesite = on; draw(); });
      var c = row(root), o = out(root);
      button(c, "The hidden form sends it", function () { from = true; draw(); }, true);
      button(c, "You send it yourself", function () { from = false; draw(); });
      function draw() {
        var r = attemptTransfer(from, from ? null : CSRF_TOKEN, state.csrf, state.samesite), won = r.executed && from;
        o.innerHTML = verdict(won ? "bad" : "good", won ? "The money is gone." : r.executed ? "Sent, and you meant it." : "Refused, because of the " + r.blocked_by + ".", esc(r.explanation)) +
          items([item("plain", "The request came from", from ? "another site" : "the page of the bank"), item("plain", "Session cookie", r.cookie_sent ? "sent with it" : "held back"), item("plain", "Secret token", !state.csrf ? "not asked for" : r.token_ok ? "right" : "missing")]);
      }
      draw();
    } },
    sessions: { title: "Guard a session cookie", hint: "Each switch closes one way to take the session over.", draw: function (root) {
      var sid = "", state = { HttpOnly: false, Secure: false, SameSite: false };
      for (var i = 0; i < 32; i++) sid += "0123456789abcdef"[Math.floor(Math.random() * 16)];
      var top = el("div", "out"); root.appendChild(top);
      Object.keys(state).forEach(function (n) { tick(root, n, "", false, function (on) { state[n] = on; draw(); }); });
      var o = out(root);
      function draw() {
        var r = analyzeSession(state), flags = Object.keys(state).filter(function (n) { return state[n]; });
        top.innerHTML = shown("The cookie, as the server sends it", ["session=" + sid].concat(flags.map(function (f) { return f === "SameSite" ? "SameSite=Lax" : f; })).join("; "));
        o.innerHTML = verdict(r.exposure ? "bad" : "good", r.exposure ? r.exposure + " of 3 ways in " + (r.exposure === 1 ? "is" : "are") + " open." : "All three are closed.") +
          items(r.risks.map(function (s) { return item("bad", s.title, s.detail); }).concat(r.safe.map(function (s) { return item("good", s.title, s.detail); })));
      }
      draw();
    } },
    headers: { title: "Set the headers of a page", hint: "Each header closes one door.", draw: function (root) {
      var state = {}, names = Object.keys(HEADERS), o = out(root);
      names.forEach(function (n) { state[n] = false; tick(root, n, HEADERS[n][0] + " Stops: " + lower(HEADERS[n][1]), false, function (on) { state[n] = on; draw(); }); });
      function draw() {
        var on = names.filter(function (n) { return state[n]; });
        o.innerHTML = verdict(on.length === names.length ? "good" : on.length ? "plain" : "bad", on.length + " of " + names.length + " set.") +
          (on.length ? shown("What the server sends", on.map(function (n) { return n + ": " + HEADERS[n][2]; }).join("\n")) : "");
      }
      draw();
    } },
    tls: { title: "Check a certificate the way a browser does", hint: "In this exercise today is 1 September 2025.", draw: function (root) {
      var how = choice(root, "The certificate", Object.keys(CERT_SCENARIOS).map(function (k) { return [k, CERT_SCENARIOS[k].label]; })), o = out(root);
      function draw() {
        var sc = CERT_SCENARIOS[how.value], r = validateCert(sc.cert, sc.hostname, CERT_TODAY);
        o.innerHTML = "<p>You opened " + esc(sc.hostname) + ". The certificate names " + esc(sc.cert.subject) + " and was issued by " + esc(sc.cert.issuer) + ".</p>" +
          verdict(r.trusted ? "good" : "bad", r.trusted ? "Trusted, and no warning appears." : "The browser shows a warning.") + items(r.checks.map(function (c) { return item(c.ok ? "good" : "bad", (c.ok ? "Passed: " : "Failed: ") + lower(c.name), c.note); }));
      }
      how.onchange = draw; draw();
    } },
    traffic: { title: "Find the one who is scanning", hint: "Each line is one connection: who, to whom, on which port.", draw: function (root) {
      var log = el("div", "log"); root.appendChild(log);
      log.innerHTML = "<table><thead><tr><th scope='col'>From</th><th scope='col'>To</th><th scope='col'>Port</th></tr></thead><tbody>" + SAMPLE_LOG.map(function (l) { return "<tr><td>" + l.join("</td><td>") + "</td></tr>"; }).join("") + "</tbody></table>";
      log.tabIndex = 0; log.setAttribute("role", "region"); log.setAttribute("aria-label", "The connection log");
      button(row(root), "Group them by who made them", function () {
        var r = detectPortScan(SAMPLE_LOG);
        o.innerHTML = verdict("plain", SAMPLE_LOG.length + " connections from " + r.rows.length + " addresses.") + items(r.rows.map(function (x) {
          var scan = x.distinct_ports >= r.threshold;
          return item(scan ? "bad" : "plain", x.source, x.distinct_ports + (x.distinct_ports === 1 ? " port" : " different ports") + " on " + x.distinct_hosts + (x.distinct_hosts === 1 ? " machine" : " machines") + (scan ? ". This is the scan: ports " + x.ports.join(", ") : ""));
        }));
      }, true);
      var o = out(root);
    } }
  };

  /* ---- the order of the lessons, and what is done ---- */
  var ORDER = LESSONS.map(function (l) { return l.id; });
  var PKEY = "manara_progress_v1";
  function loadProgress() { try { return JSON.parse(localStorage.getItem(PKEY)) || {}; } catch (e) { return {}; } }
  function saveProgress(p) { try { localStorage.setItem(PKEY, JSON.stringify(p)); } catch (e) { /* storage is off, so the page forgets when it closes */ } }
  function isDone(id) { return !!loadProgress()[id]; }
  function setDone(id, done) { var p = loadProgress(); if (done) p[id] = true; else delete p[id]; saveProgress(p); }
  function count() { var p = loadProgress(); return ORDER.filter(function (id) { return p[id]; }).length; }

  /* ---- questions ---- */
  function question(q, done) {
    var box = el("div", "ask"), buttons = [];
    box.appendChild(el("h3", null, esc(q.q)));
    q.options.forEach(function (text, j) {
      buttons.push(button(box, text, function () {
        buttons.forEach(function (b, k) { b.disabled = true; if (k === q.answer) b.classList.add("good"); else if (k === j) b.classList.add("bad"); });
        box.appendChild(el("div", null, verdict(j === q.answer ? "good" : "bad", j === q.answer ? "Right." : "Not quite.", esc(q.why))));
        if (done) done(j);
      }));
      buttons[j].className = "option";
    });
    return box;
  }

  /* ---- the pages: home, a lesson, the quiz ---- */
  var $ = function (id) { return document.getElementById(id); };

  function home() {
    var n = count(), next = LESSONS.filter(function (l) { return !isDone(l.id); })[0] || LESSONS[0];
    $("begin").href = "#" + next.id;
    $("begin").textContent = n && n < ORDER.length ? "Go on with lesson " + (ORDER.indexOf(next.id) + 1) : "Start with lesson 1";
    $("progress").textContent = n ? n + " of " + ORDER.length + " done. This browser remembers them." : "They build on each other, so take them in order. This browser remembers the ones you finish.";
    $("lessons").innerHTML = LESSONS.map(function (l) {
      return "<li><a href='#" + l.id + "'><b>" + esc(l.title) + "</b><span>" + esc(l.summary) + "</span>" + (isDone(l.id) ? "<em>Done</em>" : "") + "</a></li>";
    }).join("");
  }

  function lesson(i) {
    var l = LESSONS[i], x = EXERCISES[l.id], box = $("lesson-page");
    $("index").innerHTML = LESSONS.map(function (m, j) { return "<li><a href='#" + m.id + "'" + (i === j ? " aria-current='page'" : "") + ">" + esc(m.title) + (isDone(m.id) ? "<em>Done</em>" : "") + "</a></li>"; }).join("");
    box.innerHTML = "<h1>" + esc(l.title) + "</h1><p class='small'>Lesson " + (i + 1) + " of " + LESSONS.length + "</p><p class='explain'>" + esc(l.explain) + "</p>";
    var lab = el("section", "lab"); lab.appendChild(el("h2", null, esc(x.title))); lab.appendChild(el("p", "small", esc(x.hint))); box.appendChild(lab); x.draw(lab);
    box.appendChild(el("section", "keep", "<h2>What to remember</h2><p>" + esc(l.takeaway) + "</p>"));
    var ask = QUIZ.filter(function (q) { return q.lesson === l.id; });
    if (ask.length) { var s = el("section", "check"); s.appendChild(el("h2", null, ask.length === 1 ? "One question" : "Two questions")); ask.forEach(function (q) { s.appendChild(question(q)); }); box.appendChild(s); }
    var end = row(box);
    button(end, isDone(l.id) ? "Mark it as not done" : "Mark it as done", function () { setDone(l.id, !isDone(l.id)); lesson(i); $("lesson-page").lastChild.firstChild.focus(); }, !isDone(l.id));
    if (i + 1 < LESSONS.length) end.appendChild(link("#" + LESSONS[i + 1].id, "Next: " + LESSONS[i + 1].title));
    else end.appendChild(link("#quiz", "Take the quiz"));
  }
  function link(to, text) { var a = el("a", "btn", esc(text)); a.href = to; return a; }

  function quiz() {
    var box = $("quiz-list"), right = 0, answered = 0;
    box.textContent = "";
    function score() { $("score").textContent = answered ? right + " right out of " + answered + (answered < QUIZ.length ? ", " + (QUIZ.length - answered) + " to go" : ". That was the last one") + "." : QUIZ.length + " questions, on all twelve lessons."; }
    QUIZ.forEach(function (q) { box.appendChild(question(q, function (j) { answered++; if (j === q.answer) right++; score(); })); });
    score();
  }

  var last;
  function render() {
    var id = location.hash.slice(1), i = ORDER.indexOf(id), page = i >= 0 ? "lesson" : id === "quiz" ? "quiz" : "home";
    ["home", "lesson", "quiz"].forEach(function (p) { $(p + "-view").hidden = p !== page; });
    if (page === "home") home(); else if (page === "lesson") lesson(i); else quiz();
    if (page === "home" && id && $(id)) $(id).scrollIntoView(); else if (last !== undefined) window.scrollTo(0, 0);
    last = id;
    document.title = (i >= 0 ? LESSONS[i].title + ", " : page === "quiz" ? "Quiz, " : "") + "Manara";
  }

  // the tour walks through the front page
  document.addEventListener("click", function (e) {
    if (e.target.closest && e.target.closest("[data-tour]") && $("home-view").hidden) { history.replaceState(null, "", "#"); render(); }
  }, true);
  $("again").onclick = function () { quiz(); window.scrollTo(0, 0); };
  window.addEventListener("hashchange", render);
  linkExercise($("try"), true);
  render();
  window.__MANARA__ = {
    analyzeUrl: analyzeUrl, entropyBits: entropyBits, vulnerableLogin: vulnerableLogin,
    safeLogin: safeLogin, analyzeSession: analyzeSession, validateCert: validateCert,
    detectPortScan: detectPortScan, renderUnsafe: renderUnsafe, renderSafe: renderSafe,
    escapeHtml: escapeHtml, gradeQuiz: gradeQuiz, QUIZ: QUIZ,
    attemptTransfer: attemptTransfer, CSRF_TOKEN: CSRF_TOKEN,
    CERT_SCENARIOS: CERT_SCENARIOS, CERT_TODAY: CERT_TODAY,
    SAMPLE_LOG: SAMPLE_LOG, LESSONS: LESSONS, ORDER: ORDER
  };
})();
