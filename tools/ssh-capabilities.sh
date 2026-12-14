#!/bin/sh
# Local, read-only. Ignores user SSH config and makes no network connections.
set -eu
export LC_ALL=C
ssh -V 2>&1
defaults=$(ssh -G -F /dev/null localhost 2>/dev/null)
check() {
  supported=unknown
  if list=$(ssh -Q "$1" 2>/dev/null); then
    supported=no
    if printf '%s\n' "$list" | grep -Fxq "$2"; then supported=yes; fi
  fi
  enabled=$(printf '%s\n' "$defaults" | awk -v field="$3" -v alg="$2" '
    BEGIN {result="unknown"}
    $1==field {result="no"; n=split($2,a,","); for (i=1;i<=n;i++) if(a[i]==alg) result="yes"}
    END {print result}')
  printf '%s %s supported=%s in_default_list=%s\n' "$3" "$2" "$supported" "$enabled"
}
for k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
  check kex "$k" kexalgorithms
done
for k in ssh-ed25519 ssh-mldsa44-ed25519 ssh-mldsa44-ed25519@openssh.com; do
  check sig "$k" pubkeyacceptedalgorithms
  check key "$k" hostkeyalgorithms
done
echo 'Client only. Server policy, target configuration and negotiated algorithms remain unknown.'
