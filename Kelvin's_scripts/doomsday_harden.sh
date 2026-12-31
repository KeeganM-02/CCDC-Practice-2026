#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Script  : doomsday_harden.sh
# Author  : Kelvin Arthur Badoo
# Purpose : Automates the repeatable steps of the CCDC Doomsday list for the
#           Ubuntu webmail server (Postfix, Dovecot, Roundcube, Apache2,
#           MariaDB). Anything that needs a human decision is reported, not
#           changed, and listed again at the end.
# Usage   : sudo bash doomsday_harden.sh [options]        (try -n first)
#   -n        dry run: show what would change, change nothing
#   -y        do not ask for confirmation
#   -i IPS    team and scoring-engine IPs for Fail2Ban "ignoreip"
#             (space or comma separated; Fail2Ban is skipped without it)
#   -A NAME   create an admin user NAME (asks for its password)
#   -P        prompt for new passwords: root and every regular user
#   -R        also run the slow rootkit and package-integrity scans
#   -L        make auth.log and mail.log append-only
#   -t        also run tls_harden.sh from this folder
#   -d FQDN   mail host name (default mail.webmailwsu.com)
# ---------------------------------------------------------------------------
set -u

FQDN=mail.webmailwsu.com; IGN=""; ADMIN=""; PW=0; ROOTKIT=0; APPEND_LOGS=0; RUN_TLS=0; DRY=0; YES=0
while getopts "nyi:A:PRLtd:h" o; do
  case $o in
    n) DRY=1 ;; y) YES=1 ;; i) IGN=$OPTARG ;; A) ADMIN=$OPTARG ;; P) PW=1 ;; R) ROOTKIT=1 ;;
    L) APPEND_LOGS=1 ;; t) RUN_TLS=1 ;; d) FQDN=$OPTARG ;;
    h) sed -n '2,22p' "$0"; exit 0 ;;
    *) sed -n '2,22p' "$0"; exit 1 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
re_user='^([a-z_][a-z0-9_-]{0,31})?$'
[[ $ADMIN =~ $re_user ]] || { echo "bad admin name: $ADMIN" >&2; exit 1; }
IGN=${IGN//,/ }
for ip in $IGN; do [[ $ip =~ ^[0-9A-Fa-f:.]+(/[0-9]+)?$ ]] || { echo "bad address in -i: $ip" >&2; exit 1; }; done
[[ $FQDN =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || { echo "bad host name: $FQDN" >&2; exit 1; }
SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# ---- helpers ------------------------------------------------------------------
MANUAL=()
say()    { printf '[hard] %s\n' "$*"; }
sec()    { printf '\n== %s ==\n' "$*"; }
warn()   { printf '[hard] WARN: %s\n' "$*"; }
todo()   { MANUAL+=("$*"); }
apply()  { [ "$DRY" -eq 0 ]; }
indent() { sed 's/^/[hard]    /'; }
BK=/root/doomsday_backup_$(date +%Y%m%d_%H%M%S)
bak()    { apply || return 0; mkdir -p "$BK$(dirname "$1")"; if [ -e "$1" ]; then cp -p "$1" "$BK$1"; else : > "$BK$1.absent"; fi; }
undo()   { if [ -e "$BK$1.absent" ]; then rm -f "$1"; elif [ -e "$BK$1" ]; then cp -p "$BK$1" "$1"; fi; }
svc_reload() { systemctl reload "$1" 2>/dev/null || systemctl restart "$1" 2>/dev/null; }
listening()  { ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"; }
need_pkg() {
  dpkg -s "$1" >/dev/null 2>&1 && return 0
  apply || { say "would install $1"; return 0; }
  DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq "$1" >/dev/null 2>&1 \
    && say "installed $1" || { warn "could not install $1 (no internet?)"; return 1; }
}

if [ "$DRY" -eq 0 ] && [ "$YES" -eq 0 ]; then
  echo "This changes SSH, the firewall, accounts and service configs on $(hostname)."
  echo "Backups go to $BK. Keep one SSH session open. Run with -n first to preview."
  read -r -p "Continue? [y/N] " ans </dev/tty
  [[ $ans =~ ^[Yy]$ ]] || { echo "cancelled"; exit 1; }
fi
apply && { mkdir -p "$BK"; chmod 700 "$BK"; }

# ---- steps --------------------------------------------------------------------
step_backup() {
  sec "Backup"
  apply || { say "would back up configs, web files, mail and databases to $BK"; return; }
  tar czf "$BK/configs.tar.gz" /etc/postfix /etc/dovecot /etc/apache2 /etc/roundcube /etc/mysql /etc/ssh \
      /etc/ufw /etc/fail2ban /etc/audit /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d /var/www 2>/dev/null
  tar czf "$BK/mail.tar.gz" /var/mail /home/*/Maildir 2>/dev/null
  chmod 600 "$BK"/*.tar.gz 2>/dev/null
  say "configs and mail saved in $BK"
  if command -v mysqldump >/dev/null; then
    if mysqldump --all-databases --result-file="$BK/db.sql" 2>/dev/null; then chmod 600 "$BK/db.sql"; say "databases dumped"
    else rm -f "$BK/db.sql"; todo "Database not backed up (root needs a password): mysqldump -u root -p --all-databases --result-file=$BK/db.sql"; fi
  fi
}

step_passwords() {
  sec "Passwords (root and regular users)"
  if [ "$PW" -ne 1 ]; then
    say "skipped (use -P to be prompted)"
    todo "Change the root and user passwords: passwd root; passwd USER (check the competition rules for accounts the scorer uses)"
    return
  fi
  warn "accounts the scoring engine logs in with may need the new password registered; check the rules"
  for u in root $(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd); do
    if apply; then echo "-- new password for $u"; passwd "$u" || warn "password for $u was not changed"
    else say "would prompt for a new password for $u"; fi
  done
}

step_admin() {
  [ -n "$ADMIN" ] || return 0
  sec "New admin user: $ADMIN"
  apply || { say "would create $ADMIN, set a password, and add it to the sudo group"; return; }
  id "$ADMIN" >/dev/null 2>&1 || useradd -m -s /bin/bash "$ADMIN" || { warn "could not create $ADMIN"; return; }
  echo "-- set the password for $ADMIN"
  if passwd "$ADMIN"; then usermod -aG sudo "$ADMIN" && say "$ADMIN is ready and in the sudo group"
  else warn "no password set for $ADMIN - not added to sudo"; fi
}

step_sudo() {
  sec "Sudo access (report)"
  say "sudo group members: $(getent group sudo | cut -d: -f4)"
  hits=$(grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/ --exclude=README 2>/dev/null)
  if [ -n "$hits" ]; then
    echo "$hits" | indent; warn "passwordless sudo found"
    todo "Remove the NOPASSWD entries listed above (visudo, or visudo -f /etc/sudoers.d/FILE)"
  else say "no NOPASSWD entries"; fi
  todo "Review the sudo group members and remove anyone who should not have it: gpasswd -d USER sudo"
}

step_accounts() {
  sec "Accounts"
  while IFS=: read -r name _ uid _ _ _ shell; do
    { [ "$uid" -lt 1000 ] && [ "$name" != root ]; } || continue
    case $shell in */nologin|/bin/false) continue ;; esac
    if id -nG "$name" 2>/dev/null | grep -qwE 'sudo|admin' || [ "$(passwd -S "$name" 2>/dev/null | awk '{print $2}')" = P ]; then
      say "account '$name' (uid $uid) looks like a real login (sudo member or has a password) - left alone"
      todo "Check account '$name': UID below 1000 with a login shell"
      continue
    fi
    say "system account '$name' has login shell $shell -> /usr/sbin/nologin"
    apply && usermod -s /usr/sbin/nologin "$name"
  done < /etc/passwd
  extra=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
  if [ -n "$extra" ]; then
    warn "extra UID 0 accounts: $extra"; todo "Remove the extra UID 0 account(s): $extra (userdel -r NAME)"
  else say "no extra UID 0 accounts"; fi
  empty=$(awk -F: '$2 == "" {print $1}' /etc/shadow)
  if [ -n "$empty" ]; then
    for u in $empty; do say "account '$u' has an EMPTY password -> locking it"; apply && passwd -l "$u" >/dev/null; done
    todo "Accounts with empty passwords were locked ($empty): give them real passwords or delete them"
  else say "no empty passwords"; fi
  say "accounts that can log in:"
  awk -F: '$3 >= 1000 && $3 < 65534 && $7 !~ /(nologin|false)$/ {print $1 " (uid " $3 ", " $7 ")"}' /etc/passwd | indent
  todo "Delete or lock regular accounts you do not recognize (userdel -r NAME, or passwd -l NAME to keep the mailbox)"
}

step_ssh() {
  sec "SSH"
  CFG=/etc/ssh/sshd_config; DROP=/etc/ssh/sshd_config.d/00-doomsday-ssh.conf
  SSHD=$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null)
  if [ ! -f "$CFG" ] || [ -z "$SSHD" ]; then say "no sshd here - skipped"; return; fi
  adm=""
  for u in $(getent group sudo | cut -d: -f4 | tr , ' '); do
    [ "$u" = root ] && continue
    case $(getent passwd "$u" | cut -d: -f7) in ""|*/nologin|/bin/false) continue ;; esac
    [ "$(passwd -S "$u" 2>/dev/null | awk '{print $2}')" = P ] && adm="$adm $u"
  done
  if [ -z "$adm" ]; then
    warn "SSH hardening skipped: no other sudo user with a password exists, so disabling root login could lock you out"
    todo "Create an admin user (re-run with -A NAME), then re-run to disable root SSH login"
    return
  fi
  say "other sudo users who can log in:$adm"
  say "setting: root login off, no empty passwords, 3 tries, 30 s grace time, no X11"
  apply || return 0
  BLOCK='LoginGraceTime 30
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 3
MaxStartups 3:50:10
X11Forwarding no
UsePAM yes'
  bak "$CFG"; bak "$DROP"
  if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$CFG"; then
    mkdir -p /etc/ssh/sshd_config.d; printf '%s\n' "$BLOCK" > "$DROP"; chmod 644 "$DROP"
  else
    sed -i '/# DOOMSDAY-SSH-BEGIN/,/# DOOMSDAY-SSH-END/d' "$CFG"
    { echo '# DOOMSDAY-SSH-BEGIN'; printf '%s\n' "$BLOCK"; echo '# DOOMSDAY-SSH-END'; cat "$CFG"; } > "$CFG.new" \
      && cat "$CFG.new" > "$CFG"; rm -f "$CFG.new"
  fi
  mkdir -p /run/sshd
  if "$SSHD" -t 2>/dev/null; then
    svc_reload ssh || svc_reload sshd || say "could not reload sshd - reload it by hand"
    eff=$("$SSHD" -T 2>/dev/null | awk '$1 == "permitrootlogin" {print $2}')
    if [ "$eff" = no ]; then say "root SSH login is off (sshd -T confirms)"
    else warn "sshd -T reports permitrootlogin=$eff - another file may override it"; fi
  else
    warn "sshd config test failed - restoring"; undo "$CFG"; undo "$DROP"
  fi
}

step_firewall() {
  sec "Firewall (UFW)"
  command -v ufw >/dev/null || need_pkg ufw || return
  sshp=22
  [ -n "${SSHD:-}" ] && sshp=$("$SSHD" -T 2>/dev/null | awk '$1 == "port" {print $2; exit}')
  sshp=${sshp:-22}
  ports="$sshp 25 80 143 443 993"
  for p in 587 465 110 995; do listening "$p" && ports="$ports $p"; done
  say "allowing: $ports  (587, 465, 110, 995 only when something listens there)"
  if apply; then
    ufw allow "$sshp"/tcp >/dev/null          # first, so SSH stays reachable
    ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
    for p in $ports; do ufw allow "$p"/tcp >/dev/null; done
    ufw --force delete allow 3306/tcp >/dev/null 2>&1; ufw --force delete allow 3306 >/dev/null 2>&1
    ufw --force enable >/dev/null && say "UFW enabled" || warn "UFW did not enable"
  else say "would deny incoming by default, allow the ports above, remove any 3306 rule, enable UFW"; fi
  ufw status numbered 2>/dev/null | indent
  other=$(iptables -S 2>/dev/null | grep -vE '^-[PN] |ufw')
  if [ -n "$other" ]; then say "iptables rules not created by UFW:"; echo "$other" | indent; todo "Review the non-UFW iptables rules listed above"; fi
}

step_services() {
  sec "Unused services"
  found=0
  for s in telnet.socket telnetd inetd xinetd vsftpd proftpd pure-ftpd tftpd-hpa rpcbind.socket rpcbind \
           avahi-daemon.socket avahi-daemon cups.socket cups cups-browsed smbd nmbd snmpd nfs-server rsh.socket rexec.socket; do
    if systemctl is-active --quiet "$s" 2>/dev/null || systemctl is-enabled --quiet "$s" 2>/dev/null; then
      found=1; say "$s is on -> stop, disable and mask it"
      apply && { systemctl disable --now "$s" >/dev/null 2>&1; systemctl mask "$s" >/dev/null 2>&1; }
    fi
  done
  [ "$found" -eq 1 ] || say "none of the usual unnecessary services are running"
  todo "Skim the enabled services for anything unfamiliar: systemctl list-unit-files --type=service --state=enabled"
}

step_fail2ban() {
  sec "Fail2Ban"
  if [ -z "$IGN" ]; then
    say "skipped: give -i 'TEAM_IPS SCORING_ENGINE_IP' so Fail2Ban can never ban the scorer"
    todo "Set up Fail2Ban: re-run with -i 'IP IP ...' (your team and the scoring engine)"
    return
  fi
  need_pkg fail2ban || return
  J=/etc/fail2ban/jail.local
  conf="[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 $IGN
bantime  = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled = true"
  jails="sshd"
  if [ -f /var/log/mail.log ]; then
    for j in postfix postfix-sasl dovecot; do
      conf="$conf

[$j]
enabled = true
backend = auto
logpath = /var/log/mail.log"
      jails="$jails, $j"
    done
  fi
  if [ -f /var/log/apache2/error.log ]; then
    conf="$conf

[apache-auth]
enabled = true
backend = auto"
    jails="$jails, apache-auth"
  fi
  say "jails: $jails; never banned: $IGN"
  apply || return 0
  bak "$J"; mkdir -p "$(dirname "$J")"; printf '%s\n' "$conf" > "$J"
  if fail2ban-client -t >/dev/null 2>&1; then
    systemctl enable --now fail2ban >/dev/null 2>&1; systemctl restart fail2ban && say "Fail2Ban running"
  else warn "Fail2Ban config test failed - restoring"; undo "$J"; fi
  fail2ban-client status 2>/dev/null | indent
}

step_mariadb() {
  sec "MariaDB"
  command -v mysql >/dev/null || { say "MariaDB client not found - skipped"; return; }
  if ! mysql -e 'SELECT 1' >/dev/null 2>&1; then
    warn "cannot log in to MariaDB as root without a password"
    todo "MariaDB: run mysql_secure_installation, then list accounts (SELECT user,host FROM mysql.user;) and drop unknown ones"
    return
  fi
  say "accounts:"; mysql -N -B -e "SELECT CONCAT(user,'@',host) FROM mysql.user" | indent
  drops=$(mysql -N -B -e "SELECT CONCAT('DROP USER ',CHAR(39),user,CHAR(39),'@',CHAR(39),host,CHAR(39),';') FROM mysql.user WHERE user='' OR (user='root' AND host NOT IN ('localhost','127.0.0.1','::1'))")
  if [ -n "$drops" ]; then
    say "anonymous and remote-root accounts:"
    if apply; then printf '%s\n' "$drops" | mysql && say "dropped"; else printf '%s\n' "$drops" | indent; fi
  else say "no anonymous or remote root accounts"; fi
  apply && mysql -e "DROP DATABASE IF EXISTS test; DELETE FROM mysql.db WHERE Db='test' OR Db LIKE 'test\\_%'; FLUSH PRIVILEGES;" 2>/dev/null
  if ss -ltnH 2>/dev/null | awk '$4 ~ /:3306$/ && $4 !~ /^(127\.0\.0\.1|\[::1\]):/' | grep -q .; then
    warn "MariaDB listens on a network address"
    todo "Restrict MariaDB to localhost (bind-address = 127.0.0.1): re-run with -t, or edit /etc/mysql/mariadb.conf.d/50-server.cnf"
  fi
  todo "Change the MariaDB root and Roundcube database passwords, then update the password in Roundcube's config (debian-db.php or config.inc.php)"
}

step_postfix() {
  sec "Postfix"
  command -v postconf >/dev/null || { say "Postfix not installed - skipped"; return; }
  host=$(postconf -h myhostname)
  say "myhostname = $host"
  [ "$host" = "$FQDN" ] || todo "Check Postfix myhostname (is $host, expected $FQDN): postconf -e 'myhostname = $FQDN'"
  mn=$(postconf -h mynetworks | tr ',' ' ')
  say "mynetworks = $mn"
  changes=(); wide=0
  for e in $mn; do
    case $e in 127.0.0.0/8|127.*|\[::1\]/128|::1/128|\[::ffff:127.0.0.0\]/104|::ffff:127.0.0.0/104) ;; *) wide=1 ;; esac
  done
  if [ "$wide" -eq 1 ]; then
    warn "mynetworks has more than loopback (open relay risk) -> loopback only"
    changes+=("mynetworks=127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128")
  fi
  case $(postconf -h smtpd_relay_restrictions) in
    *defer_unauth_destination*|*reject_unauth_destination*) ;;
    *) warn "smtpd_relay_restrictions does not block unauthorized relaying -> fixing"
       changes+=("smtpd_relay_restrictions=permit_mynetworks permit_sasl_authenticated defer_unauth_destination") ;;
  esac
  [ "$(postconf -h disable_vrfy_command)" = yes ] || changes+=("disable_vrfy_command=yes")
  changes+=('smtpd_banner=$myhostname ESMTP')
  say "settings: ${changes[*]}"
  if apply; then
    bak /etc/postfix/main.cf
    postconf -e "${changes[@]}"
    if postfix check 2>/dev/null; then svc_reload postfix && say "Postfix reloaded"
    else warn "Postfix check failed - restoring main.cf"; undo /etc/postfix/main.cf; fi
  fi
  pipes=$(grep -nE '^[^#].*\|' /etc/aliases 2>/dev/null)
  if [ -n "$pipes" ]; then echo "$pipes" | indent; warn "aliases that pipe mail to a program"; todo "Remove the piping lines in /etc/aliases, then run newaliases"; fi
  fwd=$(find /home -maxdepth 2 -name .forward 2>/dev/null)
  if [ -n "$fwd" ]; then echo "$fwd" | indent; warn ".forward files found"; todo "Check the .forward files listed above and delete suspicious ones"; fi
  say "mail queue: $(postqueue -p 2>/dev/null | tail -1)"
}

step_dovecot() {
  sec "Dovecot (report)"
  command -v doveconf >/dev/null || { say "Dovecot not installed - skipped"; return; }
  doveconf -n 2>/dev/null | grep -E '^(protocols|listen|ssl|disable_plaintext_auth|auth_mechanisms|mail_location) ' | indent
  say "sessions right now:"; doveadm who 2>/dev/null | indent
  dpkg -s dovecot-pop3d >/dev/null 2>&1 && todo "POP3 is installed: remove it if it is not scored (apt purge dovecot-pop3d)"
}

step_apache() {
  sec "Apache2"
  command -v apache2ctl >/dev/null || { say "Apache not installed - skipped"; return; }
  say "hide version info, no TRACE, no directory listings, drop status and autoindex modules"
  apply || return 0
  CONF=/etc/apache2/conf-available/zz-doomsday-security.conf; bak "$CONF"
  printf 'ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n<Directory /var/www/>\n    Options -Indexes\n</Directory>\n' > "$CONF"
  a2enconf zz-doomsday-security >/dev/null 2>&1
  mods=""; for m in status autoindex; do a2query -m "$m" >/dev/null 2>&1 && mods="$mods $m"; done
  [ -n "$mods" ] && a2dismod -q $mods >/dev/null 2>&1
  if apache2ctl configtest >/dev/null 2>&1; then svc_reload apache2 && say "Apache reloaded"
  else
    warn "Apache config test failed - restoring"
    a2disconf zz-doomsday-security >/dev/null 2>&1; undo "$CONF"
    [ -n "$mods" ] && a2enmod -q $mods >/dev/null 2>&1
  fi
  apache2ctl -S 2>&1 | grep -E 'port|namevhost' | indent
}

step_roundcube() {
  sec "Roundcube and web root"
  for d in /var/www/html/roundcube /var/www/roundcube /usr/share/roundcube; do
    [ -d "$d/installer" ] || continue
    say "installer folder found in $d -> move it to $BK/removed"
    apply && { mkdir -p "$BK/removed"; mv "$d/installer" "$BK/removed/installer.$(echo "$d" | tr / _)"; }
  done
  while IFS= read -r f; do
    say "config permissions: $f -> root:www-data 640"
    apply && { chown root:www-data "$f"; chmod 640 "$f"; }
  done < <(find /etc/roundcube /var/www /usr/share/roundcube \( -name config.inc.php -o -name debian-db.php \) -type f 2>/dev/null)
  say "PHP files changed in the last 7 days:"
  find /var/www /usr/share/roundcube -name '*.php' -mtime -7 -ls 2>/dev/null | head -15 | indent
  say "PHP files using risky functions (a few hits in genuine Roundcube code are normal):"
  grep -rIlE 'eval\(|base64_decode\(|shell_exec\(|passthru\(|system\(' /var/www --include='*.php' 2>/dev/null | head -15 | indent
  say "world-writable files in /var/www:"
  find /var/www -type f -perm -o+w 2>/dev/null | head -15 | indent
  if dpkg -s roundcube-core >/dev/null 2>&1; then say "modified Roundcube package files:"; dpkg -V roundcube-core 2>/dev/null | head -15 | indent; fi
  todo "Roundcube: put a new des_key in config.inc.php (openssl rand -base64 18) and check default_host, smtp_host and plugins; look at any PHP files listed above"
}

step_tls() {
  if [ "$RUN_TLS" -ne 1 ]; then
    todo "Enforce TLS and close plaintext paths: run tls_harden.sh (or re-run this script with -t)"; return 0
  fi
  sec "TLS (tls_harden.sh)"
  T="$SELF_DIR/tls_harden.sh"
  [ -f "$T" ] || { warn "tls_harden.sh not found next to this script"; return; }
  args=(-d "$FQDN"); [ "$DRY" -eq 1 ] && args+=(-n)
  bash "$T" "${args[@]}"
}

step_auditd() {
  sec "auditd"
  need_pkg auditd || return
  rules=""
  for spec in /etc/passwd:identity /etc/shadow:identity /etc/group:identity /etc/sudoers:sudoers \
              /etc/sudoers.d:sudoers /etc/ssh/sshd_config:sshd /etc/postfix:postfix /etc/dovecot:dovecot \
              /etc/apache2:apache /etc/roundcube:roundcube /var/www:webroot /etc/crontab:cron \
              /var/spool/cron/crontabs:cron; do
    p=${spec%%:*}; k=${spec##*:}
    [ -e "$p" ] && rules="$rules-w $p -p wa -k $k
"
  done
  say "watching: $(printf '%s' "$rules" | awk '{print $2}' | tr '\n' ' ')"
  apply || return 0
  R=/etc/audit/rules.d/doomsday.rules; bak "$R"
  printf '%s' "$rules" > "$R"
  systemctl enable --now auditd >/dev/null 2>&1
  if augenrules --load >/dev/null 2>&1; then say "audit rules loaded ($(auditctl -l 2>/dev/null | wc -l) active)"
  else warn "augenrules --load reported an error"; fi
  todo "Read audit events with: ausearch -k identity -i | tail   (keys: identity, sudoers, sshd, postfix, dovecot, apache, roundcube, webroot, cron)"
}

step_apparmor() {
  sec "AppArmor (report)"
  if command -v aa-status >/dev/null && aa-status --enabled >/dev/null 2>&1; then aa-status 2>/dev/null | sed -n '1,6p' | indent
  else warn "AppArmor is not enabled"; todo "Enable AppArmor: systemctl enable --now apparmor"; fi
  todo "Put service profiles in enforce mode (aa-enforce /etc/apparmor.d/PROFILE) and re-test the mail services; use aa-complain if one breaks"
}

step_logs() {
  [ "$APPEND_LOGS" -eq 1 ] || return 0
  sec "Append-only logs"
  for f in /var/log/auth.log /var/log/mail.log; do
    [ -f "$f" ] || continue
    say "chattr +a $f"; apply && { chattr +a "$f" 2>/dev/null || warn "chattr failed on $f (file system may not support it)"; }
  done
  say "note: logrotate cannot rotate append-only files; undo with chattr -a FILE"
}

step_cron() {
  sec "Cron and timers (report)"
  for f in /var/spool/cron/crontabs/*; do
    [ -f "$f" ] || continue
    say "crontab of $(basename "$f"):"; grep -vE '^[[:space:]]*(#|$)' "$f" | indent
  done
  say "/etc/crontab and /etc/cron.d:"
  grep -hvE '^[[:space:]]*(#|$)' /etc/crontab /etc/cron.d/* 2>/dev/null | indent
  say "systemd timers:"; systemctl list-timers --all --no-pager 2>/dev/null | head -15 | indent
  todo "Review the cron jobs and timers listed above and remove anything you did not create (crontab -e -u USER)"
}

step_history() {
  sec "Shell history and logins (report)"
  say "logged in now:"; w -h 2>/dev/null | indent
  say "recent logins:"; last -a 2>/dev/null | head -10 | indent
  say "failed logins:"; lastb 2>/dev/null | head -10 | indent
  for f in /root/.bash_history /home/*/.bash_history; do
    [ -f "$f" ] || continue
    say "last commands in $f:"; tail -n 10 "$f" | indent
  done
}

step_procs() {
  sec "Suspicious processes (report)"
  odd=$(ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E 'deleted|/tmp/|/dev/shm/')
  if [ -n "$odd" ]; then
    echo "$odd" | indent; warn "processes running from temp folders or from deleted files ((deleted) is also normal right after a package upgrade)"
    todo "Investigate the processes listed above: ls -l /proc/PID/exe, then kill -9 PID"
  else say "none found"; fi
}

step_ports() {
  sec "Listening ports (report)"
  command -v ss >/dev/null || { say "ss not found"; return; }
  say "all listeners:"; ss -tulpnH 2>/dev/null | awk '{print $1, $5, $7}' | indent
  unexpected=$(ss -tulpnH 2>/dev/null | awk -v expected="${sshp:-22} 22 25 80 443 143 993 587 465 110 995 68" '
    BEGIN { n = split(expected, a, " "); for (i = 1; i <= n; i++) ok[a[i]] = 1 }
    { l = $5; p = l; sub(/.*:/, "", p); ad = l; sub(/:[^:]*$/, "", ad)
      if (ad ~ /^127\./ || ad == "[::1]" || ad == "::1") next
      if (!(p in ok)) print $1, l, $7 }')
  if [ -n "$unexpected" ]; then
    warn "listeners that are not part of the mail stack:"; echo "$unexpected" | indent
    todo "Identify and stop the unexpected listening ports listed above (ss -tulpn, then kill or disable the program)"
  else say "only expected ports are open to the network"; fi
}

step_rootkit() {
  if [ "$ROOTKIT" -ne 1 ]; then
    todo "Run the rootkit scan: re-run with -R (installs rkhunter and chkrootkit, takes a few minutes)"; return 0
  fi
  sec "Rootkit and package-integrity scans"
  need_pkg rkhunter; need_pkg chkrootkit
  apply || { say "would run rkhunter, chkrootkit and dpkg -V"; return; }
  rkhunter --update >/dev/null 2>&1
  say "rkhunter warnings:"; rkhunter --check --skip-keypress --report-warnings-only 2>/dev/null | indent
  say "chkrootkit (INFECTED lines only):"; chkrootkit 2>/dev/null | grep -w INFECTED | indent
  say "modified non-config package files:"; dpkg -V 2>/dev/null | grep -v ' c ' | head -30 | indent
}

step_verify() {
  sec "Service check"
  for s in ssh postfix dovecot apache2 mariadb; do
    systemctl cat "$s.service" >/dev/null 2>&1 || continue
    if systemctl is-active --quiet "$s" || { [ "$s" = ssh ] && systemctl is-active --quiet ssh.socket; }; then say "PASS  $s is active"
    else warn "FAIL  $s is not active"; fi
  done
  for p in 25 80 143 443 993; do
    if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then say "PASS  port $p answers"; else say "INFO  port $p is closed on this host"; fi
  done
  command -v curl >/dev/null && say "HTTP status on port 80: $(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1/ 2>/dev/null)"
}

summary() {
  sec "Summary"
  if apply; then say "backups and removed files are in $BK"; else say "dry run: nothing was changed"; fi
  if [ "${#MANUAL[@]}" -gt 0 ]; then
    echo; echo "Still to do by hand:"
    i=1; for m in "${MANUAL[@]}"; do printf '  %2d. %s\n' "$i" "$m"; i=$((i + 1)); done
  fi
  echo; echo "Network re-addressing (Netplan) is never changed by this script."
}

step_backup; step_passwords; step_admin; step_sudo; step_accounts; step_ssh; step_firewall
step_services; step_fail2ban; step_mariadb; step_postfix; step_dovecot; step_apache; step_roundcube
step_tls; step_auditd; step_apparmor; step_logs
step_cron; step_history; step_procs; step_ports; step_rootkit; step_verify
summary
