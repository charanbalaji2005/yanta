# /etc/profile.d/yanta.sh — expose Yanta profiles on PATH
if [ -d /var/lib/yanta/profile/bin ]; then
  case ":$PATH:" in *":/var/lib/yanta/profile/bin:"*) ;; *) PATH="/var/lib/yanta/profile/bin:$PATH" ;; esac
fi
_yanta_user="${XDG_DATA_HOME:-$HOME/.local/share}/yanta/profile/bin"
if [ -d "$_yanta_user" ]; then
  case ":$PATH:" in *":$_yanta_user:"*) ;; *) PATH="$_yanta_user:$PATH" ;; esac
fi
unset _yanta_user
export PATH
