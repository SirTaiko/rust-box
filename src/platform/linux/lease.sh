# The parent supplies validated numeric rule parameters through a private pipe.
# This process keeps the exact undo list so SIGKILL of the data plane also
# releases policy rules. Kernel routes and resolved settings follow the TUN link.
v4=''
v6=''
table=''
cleanup() {
    if [ -n "$table" ]; then /usr/sbin/nft delete table inet "$table" || :; fi
    if [ -n "$v6" ]; then printf '%s' "$v6" | /usr/sbin/ip -6 -force -batch - || :; fi
    if [ -n "$v4" ]; then printf '%s' "$v4" | /usr/sbin/ip -4 -force -batch - || :; fi
}
trap cleanup EXIT
while IFS=' ' read -r op fam priority mark target; do
    case "$op" in
      rule)
        case "$fam" in -4|-6) ;; *) exit 2;; esac
        case "$target" in
          main) set -- lookup main suppress_prefixlength 0 ;;
          unreachable) set -- unreachable ;;
          *[!0-9]*|'') exit 2 ;;
          *) set -- lookup "$target" ;;
        esac
        if /usr/sbin/ip "$fam" rule add pref "$priority" not fwmark "$mark" "$@"; then
            line="rule del pref $priority not fwmark $mark $*"
            case "$fam" in
              -4) v4="$line
$v4" ;;
              -6) v6="$line
$v6" ;;
            esac
            printf 'ok\n'
        else
            printf 'error\n'
        fi ;;
      nft)
        # One atomic transaction creates an exclusively named table and its hooks.
        script=''
        while IFS= read -r line && [ "$line" != END ]; do
            script="$script$line
"
        done
        if [ -z "$table" ] && printf '%s' "$script" | /usr/sbin/nft -f -; then
            table="$fam"
            printf 'ok\n'
        else
            printf 'error\n'
        fi ;;
      redirect)
        case "$priority" in create|delete) ;; *) exit 2;; esac
        if [ "$fam" = "$table" ] && /usr/sbin/nft "$priority" element inet "$table" redirect_protocols '{ tcp }'; then
            printf 'ok\n'
        else
            printf 'error\n'
        fi ;;
      *) exit 2 ;;
    esac
done
