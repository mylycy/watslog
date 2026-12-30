#!/usr/bin/env bash
# Runs the 12 tests of tests-example.csv against the Apache on THIS computer.
# The target is fixed on purpose: use it only in your own lab.
# Each test carries the tag QA-T01, QA-T02... so the tool knows which line belongs to which test.
TARGET="http://localhost"
WORDLIST="/usr/share/dirb/wordlists/common.txt"

send() {   # send T02 [curl options] URL
    local id="$1"; shift
    curl -s -o /dev/null --noproxy '*' --path-as-is -A "QA-$id" "$@"
}

if ! curl -s -o /dev/null --noproxy '*' "$TARGET/"; then
    echo "Apache did not answer. Start it with: sudo service apache2 start"
    exit 1
fi

echo "T01 scan with dirb"
if command -v dirb >/dev/null && [ -f "$WORDLIST" ]; then
    dirb "$TARGET/" "$WORDLIST" -a "QA-T01" -r -S >/dev/null
else
    echo "    dirb not found, test skipped (sudo apt install dirb)"
fi
echo "T02 to T06 attacks in the URL and in the POST"
send T02 "$TARGET/product?id=1%27%20OR%201=1"
send T03 --data "id=1' OR 1=1" "$TARGET/product"
send T04 "$TARGET/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
send T05 "$TARGET/file?name=../../../../etc/passwd"
send T06 "$TARGET/ping?host=127.0.0.1;cat%20/etc/hostname"
echo "T07 to T09 login"
for i in $(seq 1 50); do send T07 --data "user=mary&password=wrong$i" "$TARGET/login"; done
for i in $(seq 1 5);  do send T08 --data "user=john&password=wrong$i" "$TARGET/login"; done
send T09 "$TARGET/login?user=mary&password=Test1234"
echo "T10 to T12 header, log poisoning and probing"
send T10 -H "X-Forwarded-For: 1' OR 1=1" "$TARGET/"
curl -s -o /dev/null --noproxy '*' -A "QA-T11 <?php echo 'test'; ?>" "$TARGET/"
for c in .env .git/config wp-login.php phpmyadmin/ manager/html actuator/env; do send T12 "$TARGET/$c"; done
echo "Done. The tests are at the end of /var/log/apache2/access.log"
