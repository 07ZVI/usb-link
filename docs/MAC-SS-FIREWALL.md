# 圈 X SS 伺服器僅開放 USB

macOS 上 **Quantumult X Tunnel**（`NEPacketTunnelProvider`）開啟 SS 伺服器時雖顯示監聽 `*:8889`，但會將 socket 繫結至 Mac 主網路介面（如 Wi-Fi `en0`），導致 Windows 經由 USB 介面 `10.6.9.2:8889` 直連逾時，同時又會把 `8889` 暴露給同區域網路上的裝置。

解法分成兩步（零第三方安裝）：
1. 在 Mac 用系統內建的 `python3 mac/ss-usb-bridge.py` 僅在 `10.6.9.2:8890` 監聽（只允許 `10.6.9.1` 連入），轉發到 Mac 本機 `en0` IP 的 `8889`。
2. 在 Mac 用內建 `pfctl` 封鎖外部 Wi-Fi/有線網路裝置連入 `8889` 與 `8890`，僅允許本機橋接及 USB 端 `10.6.9.1 → 10.6.9.2`。

在 Windows 端 **安全中心 → 任務管理** 請將連接埠設為 **`8890`**（或自訂 `--usb-port`），再輸入圈 X 相同的 SS 密碼並按「測試連通」。

## 開啟

先在 Mac 關閉外部存取，連上 USB Link 後貼入下方整段開啟 PF 防火牆（自訂 USB 轉發連接埠可改 `PORT=8890`，圈 X SS 連接埠固定 `QX_PORT=8889`），接著執行：
`python3 mac/ss-usb-bridge.py --usb-port 8890 --qx-port 8889`

```sh
sudo /bin/sh -s -- "${PORT:-8889}" "${QX_PORT:-8889}" <<'USBLINK_PF'
set -eu
umask 077
PORT=$1
QX_PORT=$2
ANCHOR=com.apple/usblink-qx-ss
DIR=/var/run/usblink-qx-ss

for p in "$PORT" "$QX_PORT"; do
    case "$p" in ''|*[!0-9]*) echo "Invalid SS port" >&2; exit 1;; esac
    if ! [ "$p" -ge 1 ] || ! [ "$p" -le 65535 ]; then
        echo "Invalid SS port" >&2; exit 1
    fi
done
PORT=$(printf '%s\n' "$PORT" | /usr/bin/sed 's/^0*//')
QX_PORT=$(printf '%s\n' "$QX_PORT" | /usr/bin/sed 's/^0*//')
case "$PORT" in
    22|445|10690|4798[4-9]|47990|4799[89]|4800[0-9]|48010)
        echo "Port reserved for a direct USB service" >&2; exit 1;;
esac

USB_IF=$(/sbin/ifconfig -a | /usr/bin/awk '
    function emit() { if (up && usb && !inactive) print iface }
    /^[^[:space:]]/ {
        emit()
        iface=$1; sub(/:$/, "", iface)
        up=($0 ~ /[<,]UP[,>]/); usb=inactive=0
    }
    $1 == "inet" && $2 == "10.6.9.2" { usb=1 }
    $1 == "status:" && $2 == "inactive" { inactive=1 }
    END { emit() }')
case "$USB_IF" in
    ''|lo0|*[!a-zA-Z0-9]*) echo "No unique active USB interface with 10.6.9.2" >&2; exit 1;;
esac

LAN_IF=$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/interface:/ { print $2; exit }')
LAN_IP=""
if [ -n "$LAN_IF" ]; then
    LAN_IP=$(/sbin/ifconfig "$LAN_IF" 2>/dev/null | /usr/bin/awk '$1 == "inet" { print $2; exit }')
fi

/sbin/pfctl -sr | /usr/bin/grep -Fq 'anchor "com.apple/*"' || {
    echo 'The live PF rules need the macOS com.apple/* filter anchor.' >&2
    exit 1
}

/bin/mkdir -m 700 "$DIR" || {
    echo "Run the teardown command before changing an existing USB Link lock." >&2
    exit 1
}
TOKEN=
cleanup() {
    if [ -n "$TOKEN" ]; then
        /sbin/pfctl -a "$ANCHOR" -F rules && /sbin/pfctl -X "$TOKEN" || return
    fi
    /bin/rm -f "$DIR/rules" "$DIR/token"
    /bin/rmdir "$DIR"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

{
    echo "pass in quick on lo0 proto { tcp udp } to any port $QX_PORT keep state (if-bound)"
    echo "pass in quick on lo0 proto { tcp udp } to any port $PORT keep state (if-bound)"
    if [ -n "$LAN_IF" ] && [ -n "$LAN_IP" ]; then
        echo "pass in quick on $LAN_IF inet proto tcp from $LAN_IP/32 to $LAN_IP/32 port $QX_PORT keep state (if-bound)"
    fi
    echo "pass in quick on $USB_IF inet proto { tcp udp } from 10.6.9.1/32 to 10.6.9.2/32 port $PORT keep state (if-bound)"
    echo "block drop in quick inet proto { tcp udp } to any port $QX_PORT"
    echo "block drop in quick inet6 proto { tcp udp } to any port $QX_PORT"
    echo "block drop in quick inet proto { tcp udp } to any port $PORT"
    echo "block drop in quick inet6 proto { tcp udp } to any port $PORT"
} >"$DIR/rules"
/sbin/pfctl -a "$ANCHOR" -n -f "$DIR/rules"
OUTPUT=$(/sbin/pfctl -E 2>&1)
TOKEN=$(printf '%s\n' "$OUTPUT" | /usr/bin/awk '/^Token[[:space:]]*:/ { print $NF }')
case "$TOKEN" in
    ''|*[!0-9]*) printf '%s\n' "$OUTPUT" >&2; exit 1;;
esac
printf '%s\n' "$TOKEN" >"$DIR/token"
/sbin/pfctl -a "$ANCHOR" -f "$DIR/rules"
trap - EXIT HUP INT TERM
printf 'USB Link SS firewall active on %s port %s (QX %s)\n' "$USB_IF" "$PORT" "$QX_PORT"
USBLINK_PF
```

## 驗證

```sh
sudo pfctl -a com.apple/usblink-qx-ss -sr
nc -vz -G 3 10.6.9.2 "${PORT:-8889}"
```

從另一台 Wi-Fi 或有線網路裝置執行 `nc -vz -G 3 <Mac-Wi-Fi-IPv4> "${QX_PORT:-8889}"` 應逾時；在 Windows USB 端填入轉發連接埠（預設 `8890`）與 SS 密碼並按「測試連通」。

## 解除限制

先停止 `ss-usb-bridge.py` 與圈 X SS 伺服器，再執行下方整段清除 anchor 並釋放 PF token。

```sh
sudo /bin/sh <<'USBLINK_PF_OFF'
set -eu
DIR=/var/run/usblink-qx-ss
[ -d "$DIR" ] || exit 0
IFS= read -r TOKEN <"$DIR/token"
case "$TOKEN" in ''|*[!0-9]*) echo "Invalid PF token" >&2; exit 1;; esac
/sbin/pfctl -a com.apple/usblink-qx-ss -F rules
/sbin/pfctl -X "$TOKEN"
/bin/rm -f "$DIR/token" "$DIR/rules"
/bin/rmdir "$DIR"
USBLINK_PF_OFF
```
