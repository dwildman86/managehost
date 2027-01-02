# Managed by ManageHost (CIS Level 1, Phase D): new files aren't readable by others,
# and an idle shell signs out after 15 minutes.
umask 027
case "$(readonly -p 2>/dev/null)" in
*TMOUT*) ;;
*)
TMOUT=900
readonly TMOUT
export TMOUT
;;
esac
