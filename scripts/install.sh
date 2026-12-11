#!/bin/bash
# 把天网哨兵装到 /opt 并配上 polkit 免密规则。需要 root（用 pkexec/sudo 跑）。
#
#   ./scripts/install.sh
#
# 回滚（一条命令还原干净）：
#   sudo rm -f /usr/share/polkit-1/actions/club.skynet.fwmon.helper.policy \
#              /etc/polkit-1/rules.d/49-skynet-fwmon.rules
#   sudo rm -rf /opt/skynet-firewall
#   sudo systemctl restart polkit
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST=/opt/skynet-firewall
POLICY=/usr/share/polkit-1/actions/club.skynet.fwmon.helper.policy
RULES=/etc/polkit-1/rules.d/49-skynet-fwmon.rules

if [ "$(id -u)" -ne 0 ]; then
  echo "需要 root：pkexec $0" >&2
  exit 1
fi

for bin in Skynet-Firewall fwhelper; do
  if [ ! -x "$SRC/target/release/$bin" ]; then
    echo "缺 $SRC/target/release/$bin，先 cargo build --release" >&2
    exit 1
  fi
done

# 备份已有配置（如果这是第二次装）
[ -f "$POLICY" ] && cp -a "$POLICY" "$POLICY.bak.$(date +%s)"
[ -f "$RULES" ] && cp -a "$RULES" "$RULES.bak.$(date +%s)"

install -d -o root -g root -m 0755 "$DEST"
install -o root -g root -m 0755 "$SRC/target/release/Skynet-Firewall"    "$DEST/Skynet-Firewall"
install -o root -g root -m 0755 "$SRC/target/release/fwhelper" "$DEST/fwhelper"
install -o root -g root -m 0644 "$SRC/packaging/club.skynet.fwmon.helper.policy" "$POLICY"
install -o root -g root -m 0644 "$SRC/packaging/49-skynet-fwmon.rules" "$RULES"

# polkit 只在启动时读规则，必须重启才生效
systemctl restart polkit 2>/dev/null || systemctl restart polkitd 2>/dev/null || true

echo "装好了："
ls -l "$DEST" | sed 's/^/  /'
echo "  $POLICY"
echo "  $RULES"
echo
echo "启动：$DEST/Skynet-Firewall"
echo "免密验证（应在 5 秒内直接返回，不弹密码框）："
echo "  timeout 5 pkexec $DEST/fwhelper --once >/dev/null && echo 免密成功"
