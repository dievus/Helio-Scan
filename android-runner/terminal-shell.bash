# HelioScan interactive terminal shell startup.
# Source the normal Debian Bash startup files first so the prompt and shell
# behavior stay the same, then define the slash commands as Bash functions.
if [ -r /etc/bash.bashrc ]; then
  . /etc/bash.bashrc
fi
if [ -r /root/.bashrc ]; then
  . /root/.bashrc
fi

# Slash commands are functions so they work even when the command name
# collides with a real path such as /root or /run.
function /help { helioscan-term /help "$@"; }
function /? { helioscan-term /help "$@"; }
function /attack { helioscan-term /attack "$@"; }
function /bypass { helioscan-term /bypass "$@"; }
function /frida { helioscan-term /frida "$@"; }
function /run { helioscan-term /run "$@"; }
function /enumerate { helioscan-term /enumerate "$@"; }
function /enum { helioscan-term /enum "$@"; }
function /recon { helioscan-term /recon "$@"; }
function /modules { helioscan-term /modules "$@"; }
function /module { helioscan-term /module "$@"; }
function /module-status { helioscan-term /module-status "$@"; }
function /module-result { helioscan-term /module-result "$@"; }
function /apps { helioscan-term /apps "$@"; }
function /packages { helioscan-term /packages "$@"; }
function /pkgs { helioscan-term /pkgs "$@"; }
function /components { helioscan-term /components "$@"; }
function /component { helioscan-term /component "$@"; }
function /files { helioscan-term /files "$@"; }
function /appfiles { helioscan-term /appfiles "$@"; }
function /network { helioscan-term /network "$@"; }
function /net { helioscan-term /net "$@"; }
function /netinfo { helioscan-term /netinfo "$@"; }
function /device { helioscan-term /device "$@"; }
function /device-info { helioscan-term /device-info "$@"; }
function /deviceinfo { helioscan-term /deviceinfo "$@"; }
function /proxy { helioscan-term /proxy "$@"; }
function /ca { helioscan-term /ca "$@"; }
function /root { helioscan-term /root "$@"; }
function /unroot { helioscan-term /unroot "$@"; }
function /unpin { helioscan-term /unpin "$@"; }
function /frida-on { helioscan-term /frida-on "$@"; }
function /frida-start { helioscan-term /frida-start "$@"; }
function /frida-off { helioscan-term /frida-off "$@"; }
function /frida-stop { helioscan-term /frida-stop "$@"; }
function /scripts { helioscan-term /scripts "$@"; }
function /list { helioscan-term /list "$@"; }
function /payloads { helioscan-term /payloads "$@"; }
function /uploaded-scripts { helioscan-term /uploaded-scripts "$@"; }
function /chain { helioscan-term /chain "$@"; }
function /stop { helioscan-term /stop "$@"; }
function /kill { helioscan-term /kill "$@"; }
function /log { helioscan-term /log "$@"; }
function /tools { helioscan-term /tools "$@"; }
function /toolbox { helioscan-term /toolbox "$@"; }
function /running { helioscan-term /running "$@"; }
function /ps-apps { helioscan-term /ps-apps "$@"; }
function /foreground { helioscan-term /foreground "$@"; }
function /fg { helioscan-term /fg "$@"; }
function /ps { helioscan-term /ps "$@"; }
function /apps-ps { helioscan-term /apps-ps "$@"; }
function /labels { helioscan-term /labels "$@"; }
function /label { helioscan-term /label "$@"; }
function /use { helioscan-term /use "$@"; }
function /select { helioscan-term /select "$@"; }
function /history { helioscan-term /history "$@"; }
function /activity { helioscan-term /activity "$@"; }
function /clear-history { helioscan-term /clear-history "$@"; }
function /activity-clear { helioscan-term /activity-clear "$@"; }
function /permissions { helioscan-term /permissions "$@"; }
function /perms { helioscan-term /perms "$@"; }
