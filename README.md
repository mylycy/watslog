# watslog 0.12

Reads an Apache or Nginx access log and shows what happened in it: who attacked, when, how,
and which log line shows it. It only reads the file: no network access, no changes to the log.
Needs Python 3.9 or newer, nothing else.

## Install

    sudo install -m 755 watslog.py /usr/local/bin/watslog

Without installing, use `python3 watslog.py` in place of `watslog`.

## Try it in one minute

`example.log` is an invented log with a scan, a downloaded backup, SQL injection and password attacks:

    watslog example.log
    watslog pdf example.log

## Commands

    watslog access.log                    full report (same as "watslog report access.log")
    watslog ip 10.0.0.5 access.log        everything one address did, request by request
    watslog path /admin access.log        everything that happened in one folder or page
    watslog secrets access.log            passwords, tokens and personal data left in URLs
    watslog pdf access.log                the report as a PDF, ready to share
    watslog qa tests.csv access.log       QA mode: which of your tests the log showed
    watslog help ip                       help for one command

Every command accepts `--from` and `--to` ("2026-12-27 12:40"), `-o FILE` and `--all`.
Lists show up to 200 items and up to 50 addresses in full. `--all` removes both limits, and also shows
the runs of plain errors that `ip` and `path` hide.

## PDF report

    watslog pdf access.log
    watslog pdf access.log --client "Acme Ltd" --author "Your Name" -o acme.pdf

`--client` and `--author` are optional. Without them, the cover has no names.

The full report and `ip` end with this command, ready to copy. The PDF has a cover with the SHA-256
of the log, a summary with a chart, each finding with evidence and what to do about it, the
addresses involved and how the report was made. `--title` changes the title. Without `-o`, the file
is `access-report.pdf` in the current folder. It never overwrites a file. The secrets that watslog
recognizes are masked, but no list of names is complete. Read the PDF before you share it: the findings are clues, and the pentester has the last word.

## Parts of the report that only show up when there is something to say

| Part | Meaning |
| --- | --- |
| CONFIRM FIRST | A response suggests that an attack worked |
| LOGIN ATTEMPTS | Login attempts by address and page, by level: 1 or 2 within 5 minutes are normal, 3 or more are an alert |
| PASSWORD ATTACK SPREAD OVER MANY ADDRESSES | 10 or more addresses tried the same login page within 5 minutes and opened nothing else |
| OPEN FOLDERS WITH A SENSITIVE NAME | A folder such as `/admin/` or `/restrito/` answered 200 |
| LOOKS FIXED | The same address went from 200 to 401, 403, 404 or 410 and did not open again |
| From tool to person | After the tools, a browser or a command such as wget shows up from the same IP |

All of them are clues, and each one comes with the log lines behind it.

## QA mode

Run the 12 sample tests against the Apache on your own computer, then compare them with the log:

    bash run-tests.sh
    sudo cat /var/log/apache2/access.log > qa.log
    watslog qa tests-example.csv qa.log

To write your own list, copy `tests-example.csv`. The columns are `id;name;type;method;path`,
and `watslog help qa` lists the accepted types. Tag each test in the User-Agent:
`curl -A "QA-T01" ...`.

| Result | Meaning |
| --- | --- |
| DETECTED | watslog recognized the attack in the log |
| DETECTED AS ANOTHER TYPE | Recognized, but under another name |
| LOGGED, NO ALERT | The request is in the log, but nothing in it reveals the attack |
| NO TRACE | No log line came from this test |

## Add a command

Write a function with `@command("name", "summary", ...)` in `watslog.py`. It gets the log and the
arguments, and returns the report as a list of lines. It shows up in `watslog --help` by itself.

## Automatic tests

    python3 test_watslog.py

They check normal use that must not raise an alert, known attacks, private files, login levels, masked
secrets, filters and logs written to harm the reader. Run them after every change. The last line must
start with `OK`.

`expected failures` are attacks that watslog does not see today, kept in the class `KnownGaps` so that
nobody forgets them. They test the tool with invented logs. They do not test your own log.

## Limits

The findings are clues, not proof of a successful attack. A normal access log does not record the
body of POST requests or most headers. Test only your own lab or sites that authorized you in writing.

- The rules know common attacks. A new or well disguised one can pass, for example a remote file without a known
  ending, a login attack slower than one attempt every few minutes, or anything inside a form.
- Ordinary requests can also match a rule: a search such as `?q=email: a; ls`, a download named `clients.csv` or
  `latest.zip`, or photos opened in sequence. A program in `/uploads` is reported, but one in `/images` or `/files`
  is not, because many sites keep their own programs there.
- Secrets are recognized by the name next to them. A value with an unknown name, or alone in the address
  (`/share/abc123`), can stay visible.
- A visitor who gets in is not counted as a wrong password. If the site also redirects wrong passwords and the
  program name changes at every attempt, the attack looks like many people getting in.
- If the site is behind a proxy or CDN and the log keeps only the address of the proxy, all visitors look like one.
- If the server logs the X-Forwarded-For header, the visitor can invent the address. watslog uses the first one.
- A password attack that is slow, or whose addresses also open other pages, may not be recognized as spread.
- A site that answers 200 to any address makes missing files look delivered. Check the size of the response.
- The whole log is kept in memory: 1 million lines need about 1 GB.

## License

MIT. See the file `LICENSE`.
