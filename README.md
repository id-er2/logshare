# logshare

A local log redactor written in Python. It masks emails, IP addresses,
credentials, tokens and cookies in a log file before you share that log
with vendor support, a forum, or an AI tool.

Everything runs on your machine. Nothing is sent or uploaded, and there
are no dependencies beyond the Python standard library. The tool does
not keep a copy of the original log; the only file it writes is the
redacted output you ask for with `-o`.

> **Warning:** `--preview` prints the original, unredacted text next to
> the redacted text. Use it only on your own screen, and never copy,
> record, screenshot or share its output. To share a log, use the normal
> output, `-o`, or `--report`.

## See it before you run it

A static demo on my site runs three synthetic logs through this build and
shows the before and after side by side, with a download of the cleaned
sample:

https://mahmood-abdulqhar.pages.dev/logshare-demo

The page takes no input, uploads nothing and has no backend: the three
samples are fixed, and what it shows is the output this tool printed. It
also lists what the tool did *not* catch, so the demo does not promise
more than the rules do.

## Requirements

Python 3, standard library only. There is nothing to install: if
`python3 logshare.py --help` prints the options, you are ready.

## Try it in 20 seconds

Pipe a small fake log straight into the tool. Nothing is written to disk:

    python3 logshare.py <<'EOF'
    2026-11-19 10:12:44 INFO login ok user=bob@example.com from 192.168.1.10
    2026-11-19 10:12:45 WARN retry Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc123def456
    2026-11-19 10:12:46 DEBUG body password=hunter2 api_key=AKIAIOSFODNN7EXAMPLE
    EOF

The redacted log goes to stdout:

    2026-11-19 10:12:44 INFO login ok user=[EMAIL_1] from [IP_1]
    2026-11-19 10:12:45 WARN retry Authorization: Bearer [AUTH_HEADER_1]
    2026-11-19 10:12:46 DEBUG body password=[CREDENTIAL_1] api_key=[CREDENTIAL_2]

and the summary goes to stderr:

    logshare: redacted 5 value(s):
      authorization header   1 redaction(s), 1 unique value(s)
      credential in key=value 2 redaction(s), 2 unique value(s)
      email address          1 redaction(s), 1 unique value(s)
      IPv4 address           1 redaction(s), 1 unique value(s)
    Review the output before sharing it: pattern-based redaction can miss secrets or mask harmless text.

Every value above is invented. If you would rather work from a file, write the
same three lines to your own file and pass it: `python3 logshare.py myfile.log`.

## What it masks

One line in, one line out:

    in : 10:12:44 login ok user=bob@example.com from 192.168.1.10
    out: 10:12:44 login ok user=[EMAIL_1] from [IP_1]

- Email addresses: `bob@example.com` becomes `[EMAIL_1]`
- IPv4 and IPv6 addresses: `192.168.1.10` becomes `[IP_1]`
- Authorization headers (the scheme is kept):
  `Authorization: Bearer ...` becomes `Authorization: Bearer [AUTH_HEADER_1]`
- Credentials in `key=value` form: `password`, `token`, `api_key`,
  `secret`, `client_secret`, `aws_secret_access_key` and similar keys
- Well-known token formats: JWTs, AWS key IDs, GitHub, Slack and
  Google API keys
- Cookie values (the cookie names are kept):
  `sessionid=abc123` becomes `sessionid=[COOKIE_1]`
- Username:password inside URLs: `https://user:pass@host` becomes
  `https://[CREDENTIALS_1]@host`
- PEM private key blocks

The same sensitive value always gets the same placeholder within one
run, so a request or conversation can still be followed through the
log. The mapping from placeholder to real value is kept in memory only
and is never written out.

JSON log lines are parsed as JSON: sensitive fields (`token`,
`authorization`, `cookie`, ...) are masked by field name, and the same
rules are applied inside every other string value. Pass `--no-json` to
treat every line as plain text.

## Usage

Redact a log and print the result:

```
python3 logshare.py app.log
```

Pipe a log in, or paste one (Ctrl-D to finish):

```
cat app.log | python3 logshare.py
```

Write the redacted log to a new file (the original is never modified):

```
python3 logshare.py app.log -o app.clean.log
```

Preview the changes as a before/after diff. This prints the original,
unredacted lines, so keep it private:

```
python3 logshare.py app.log --preview
```

Print only the summary of what was found (counts, never the values):

```
python3 logshare.py app.log --report
```

List the redaction rules:

```
python3 logshare.py --rules
```

Example output:

```
2026-11-19 INFO user [EMAIL_1] logged in from [IP_1]
Authorization: Bearer [AUTH_HEADER_1]
password=[CREDENTIAL_1]
```

and the summary on stderr:

```
logshare: redacted 3 value(s):
  email address          1 redaction(s), 1 unique value(s)
  IPv4 address           1 redaction(s), 1 unique value(s)
  credential in key=value 1 redaction(s), 1 unique value(s)
Review the output before sharing it: pattern-based redaction can miss
secrets or mask harmless text.
```

## Tests

```
python3 -m unittest -v test_logshare
```

31 tests cover the redaction rules, the summary report and the command
line interface. All test data is synthetic.

## What is in this repository

    logshare.py         the whole tool, one file
    test_logshare.py    tests; all test data is synthetic
    README.md
    LICENSE

## Notes

A redactor like this is a filter, not a guarantee. Pattern-based
redaction can miss secrets (an unusual key name, an unexpected format)
and can mask harmless text (a string that only looks like an IP
address). Always review the output yourself before you share it. The
tool never uploads anything and does not keep a copy of the original log
or of the removed values. With `-o` it writes the redacted log only. The
review step is yours.

## License

MIT
