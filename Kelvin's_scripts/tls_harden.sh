#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Script  : tls_harden.sh
# Author  : Kelvin Arthur Badoo
# Purpose : Put TLS in front of the webmail stack (Postfix, Dovecot, Apache2)
#           and close the database port, so logins can no longer be made in
#           clear text over open ports.
# Usage   : sudo bash tls_harden.sh [-n] [-S] [-d fqdn] [-c cert -k key]
#             -n  dry run (show what would change)
#             -S  strict: also close plain POP3 (110) and IMAP (143) in UFW
#             -d  host name for a new self-signed certificate
#             -c/-k  use an existing certificate and key instead
# ---------------------------------------------------------------------------
set -u
FQDN=mail.webmailwsu.com; CERT=""; KEY=""; STRICT=0; DRY=0
while getopts "d:c:k:Sn" o; do
  case $o in
    d) FQDN=$OPTARG ;; c) CERT=$OPTARG ;; k) KEY=$OPTARG ;; S) STRICT=1 ;; n) DRY=1 ;;
    *) sed -n '2,12p' "$0"; exit 1 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -z "$CERT" ] && [ -z "$KEY" ] || { [ -n "$CERT" ] && [ -n "$KEY" ]; } || { echo "use -c and -k together" >&2; exit 1; }
say() { printf '[tls] %s\n' "$*"; }
BK=/root/tls_backup_$(date +%Y%m%d_%H%M%S)
bak()  { mkdir -p "$BK$(dirname "$1")"; if [ -e "$1" ]; then cp -p "$1" "$BK$1"; else : > "$BK$1.absent"; fi; }
undo() { if [ -e "$BK$1.absent" ]; then rm -f "$1"; elif [ -e "$BK$1" ]; then cp -p "$BK$1" "$1"; fi; }

# ---- certificate -------------------------------------------------------------
if [ -z "$CERT" ]; then
  CERT=/etc/ssl/certs/webmail-tls.crt; KEY=/etc/ssl/private/webmail-tls.key
  if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
    SAN="DNS:$FQDN"; case ${FQDN#*.} in *.*) SAN="$SAN,DNS:${FQDN#*.}" ;; esac
    say "new self-signed certificate for $FQDN"
    [ "$DRY" -eq 1 ] || openssl req -x509 -nodes -newkey rsa:3072 -days 365 -keyout "$KEY" -out "$CERT" \
        -subj "/CN=$FQDN" -addext "subjectAltName=$SAN" 2>/dev/null
  fi
fi
if [ "$DRY" -ne 1 ]; then
  [ -s "$CERT" ] && [ -s "$KEY" ] || { say "FAIL certificate or key missing"; exit 1; }
  [ "$(openssl x509 -noout -pubkey -in "$CERT" | sha256sum)" = "$(openssl pkey -pubout -in "$KEY" | sha256sum)" ] \
    || { say "FAIL certificate and key do not match"; exit 1; }
  chmod 644 "$CERT"; chmod 600 "$KEY"
fi

# ---- Postfix: TLS 1.2+, no AUTH before TLS ------------------------------------
do_postfix() {
  command -v postconf >/dev/null || { say "Postfix not installed - skipped"; return; }
  say "Postfix: certificate and TLS 1.2+ (AUTH needs TLS when SASL is on)"
  [ "$DRY" -eq 1 ] && return
  bak /etc/postfix/main.cf
  postconf -e "smtpd_tls_cert_file=$CERT" "smtpd_tls_key_file=$KEY" "smtpd_tls_security_level=may" \
    "smtpd_tls_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1" \
    "smtpd_tls_mandatory_protocols=!SSLv2, !SSLv3, !TLSv1, !TLSv1.1" \
    "smtpd_tls_loglevel=1" "smtp_tls_security_level=may"
  if [ "$(postconf -h smtpd_sasl_auth_enable)" = yes ]; then
    postconf -e "smtpd_tls_auth_only=yes"
    say "Postfix: SASL is on, so AUTH now needs TLS - test sending from Roundcube"
  fi
  if postfix check 2>/dev/null; then systemctl reload postfix && say "Postfix reloaded"
  else say "FAIL Postfix check - restoring main.cf"; undo /etc/postfix/main.cf; fi
}

# ---- Dovecot: TLS 1.2+, no plaintext login from other machines -------------------
do_dovecot() {
  command -v doveconf >/dev/null || { say "Dovecot not installed - skipped"; return; }
  say "Dovecot: certificate, TLS 1.2+, plaintext login refused unless TLS"
  [ "$DRY" -eq 1 ] && return
  F=/etc/dovecot/conf.d/99-doomsday-tls.conf; bak "$F"
  cat > "$F" <<TLSEOF
ssl = yes
ssl_cert = <$CERT
ssl_key = <$KEY
ssl_min_protocol = TLSv1.2
disable_plaintext_auth = yes
TLSEOF
  if doveconf -n >/dev/null 2>&1; then systemctl reload dovecot && say "Dovecot reloaded"
  else say "FAIL Dovecot config test - restoring"; undo "$F"; fi
}

# ---- Apache: HTTPS with TLS 1.2+ -------------------------------------------------
do_apache() {
  command -v apache2ctl >/dev/null || { say "Apache not installed - skipped"; return; }
  say "Apache: HTTPS site, TLS 1.2+"
  [ "$DRY" -eq 1 ] && return
  SITE=/etc/apache2/sites-available/default-ssl.conf; CONF=/etc/apache2/conf-available/doomsday-tls.conf
  bak "$SITE"; bak "$CONF"; NEWSITE=0
  a2enmod ssl >/dev/null
  printf 'SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4\nSSLHonorCipherOrder on\n' > "$CONF"
  a2enconf doomsday-tls >/dev/null
  if [ -f "$SITE" ]; then
    sed -i -E "s|^([[:space:]]*SSLCertificateFile[[:space:]]+).*|\1$CERT|; s|^([[:space:]]*SSLCertificateKeyFile[[:space:]]+).*|\1$KEY|" "$SITE"
    apache2ctl -S 2>&1 | grep -q ':443' || { a2ensite default-ssl >/dev/null; NEWSITE=1; }
  fi
  if apache2ctl configtest >/dev/null 2>&1; then systemctl reload apache2 && say "Apache reloaded"
  else
    say "FAIL Apache config test - restoring"
    a2disconf doomsday-tls >/dev/null 2>&1; [ "$NEWSITE" -eq 1 ] && a2dissite default-ssl >/dev/null 2>&1
    undo "$SITE"; undo "$CONF"
  fi
}

# ---- MariaDB: never reachable from the network -----------------------------------
do_db() {
  bad=$(ss -ltnH 2>/dev/null | awk '$4 ~ /:3306$/ && $4 !~ /^(127\.0\.0\.1|\[::1\]):/ { print $4 }')
  if [ -n "$bad" ]; then
    say "MariaDB is listening on $bad - restricting it to 127.0.0.1"
    [ "$DRY" -eq 1 ] && return
    F=/etc/mysql/mariadb.conf.d/99-doomsday-bind.cnf; bak "$F"
    printf '[mysqld]\nbind-address = 127.0.0.1\n' > "$F"
    systemctl restart mariadb && say "MariaDB restarted" || { say "FAIL restart - restoring"; undo "$F"; systemctl restart mariadb; }
  else
    say "MariaDB is not exposed (ok)"
  fi
  if command -v ufw >/dev/null && ufw status | grep -q 3306; then
    say "removing the UFW rule for 3306"
    [ "$DRY" -eq 1 ] || { ufw --force delete allow 3306/tcp >/dev/null 2>&1; ufw --force delete allow 3306 >/dev/null 2>&1; }
  fi
  if [ "$STRICT" -eq 1 ] && command -v ufw >/dev/null; then
    say "strict: closing plain POP3 (110) and IMAP (143)"
    [ "$DRY" -eq 1 ] || { ufw --force delete allow 110/tcp >/dev/null 2>&1; ufw --force delete allow 143/tcp >/dev/null 2>&1; }
  fi
}

# ---- checks ---------------------------------------------------------------------
tls_test() {   # port [starttls protocol]
  (exec 3<>/dev/tcp/127.0.0.1/"$1") 2>/dev/null || { say "SKIP  port $1 is not listening"; return; }
  if echo | timeout 8 openssl s_client -connect 127.0.0.1:"$1" ${2:+-starttls $2} 2>/dev/null \
       | grep -Eq 'Protocol *: *TLSv1\.[23]|New, TLSv1\.[23]'; then say "PASS  port $1 negotiates TLS 1.2+"
  else say "FAIL  port $1 did not negotiate TLS 1.2+"; fi
}

do_postfix; do_dovecot; do_apache; do_db
if [ "$DRY" -eq 1 ]; then say "dry run only - nothing was changed"; exit 0; fi
say "checks:"
tls_test 443; tls_test 993; tls_test 25 smtp; tls_test 587 smtp; tls_test 143 imap
command -v doveconf >/dev/null && doveconf -n 2>/dev/null | grep -E '^(ssl|disable_plaintext_auth|ssl_min_protocol) '
command -v postconf >/dev/null && postconf -n | grep -E '^smtpd_tls_(auth_only|protocols|security_level) '
say "backups are in $BK  (copy a file back to undo a change)"