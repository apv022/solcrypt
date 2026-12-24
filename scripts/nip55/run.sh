#!/bin/bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]]
cd scripts/nip55
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
sdkmanager="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
image='system-images;android-35;google_apis;x86_64'
"$sdkmanager" emulator platform-tools "$image" >/dev/null
export ANDROID_AVD_HOME="$RUNNER_TEMP/avds"
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd -p "$ANDROID_AVD_HOME/disposable.avd" -n disposable -k "$image"
df -h /tmp
echo "hw.fingerprint=yes" >> "$ANDROID_AVD_HOME/disposable.avd/config.ini"
echo 'disk.dataPartition.size=2048M' >> "$ANDROID_AVD_HOME/disposable.avd/config.ini"
sudo chown "$(id -u)" /dev/kvm
"$ANDROID_HOME/emulator/emulator" -avd disposable -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader -memory 4096 >"$RUNNER_TEMP/emulator.log" 2>&1 &
pid=$!
trap 'tail -25 "$RUNNER_TEMP/emulator.log"; kill "$pid" 2>/dev/null || true' EXIT
curl -fsSL --retry 3 https://github.com/vitorpamplona/amethyst/releases/download/v1.22.2/amethyst-fdroid-x86_64-v1.22.2.apk -o amethyst.apk
echo '6feaaad505524b061a87af1154625b1fe3e9ac9f02b9e397b249df5b753d225b  amethyst.apk' | sha256sum -c -
mkdir classes
javac --release 8 -cp "$TC/android.jar:../../android/build/classes" -d classes *.java
aapt2 link -I "$TC/android.jar" --manifest AndroidManifest.xml --min-sdk-version 26 --target-sdk-version 35 -o unsigned.apk
d8 --lib "$TC/android.jar" --min-api 26 classes/*/*/*.class
zip -q unsigned.apk classes.dex
apksigner sign --ks "$TC/debug.keystore" --ks-pass pass:android --out client.apk unsigned.apk
kill -0 "$pid"
timeout 150 adb wait-for-device
timeout 180 bash -c 'until adb shell getprop sys.boot_completed | grep -q 1; do sleep 2; done'
timeout 90 bash -c 'until adb shell service check phone | grep -q ": found"; do sleep 2; done'
adb shell wm size 720x1440
adb shell wm density 200
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put system screen_off_timeout 1800000
adb shell cmd connectivity airplane-mode enable
adb shell input keyevent 82
adb shell svc wifi disable
adb shell svc data disable
adb install --no-incremental ../../android/build/solcrypt.apk
adb install --no-incremental client.apk
adb install --no-incremental amethyst.apk
# Airplane mode can leave emulator Ethernet online. Isolate the installed
# test client before first launch, for both IP families, on this new AVD only.
# adbd may close its socket while switching UID. Never proceed unless
# the disposable emulator reports the expected UID and both firewall checks pass.
[[ $(adb shell getprop ro.kernel.qemu | tr -d '\r') == 1 ]]
for attempt in 1 2 3; do
  adb root || true
  timeout 40 adb wait-for-device
  if [[ $(adb shell id -u | tr -d '\r') == 0 ]]; then break; fi
  sleep 2
done
[[ $(adb shell id -u | tr -d '\r') == 0 ]]
uid=$(adb shell pm list packages -U com.vitorpamplona.amethyst | tr -d '\r' | sed -n 's/^package:com.vitorpamplona.amethyst uid://p')
[[ $uid =~ ^[0-9]+$ && $uid -ge 10000 ]]
for fw in iptables ip6tables; do
  adb shell "$fw" -w -I OUTPUT -m owner --uid-owner "$uid" -j REJECT
  adb shell "$fw" -w -C OUTPUT -m owner --uid-owner "$uid" -j REJECT
done
adb unroot
adb wait-for-device
adb shell am instrument -w test.nip55/app.solcrypt.Seed
javac -cp ../../android/build/bcprov-jdk15to18-1.87.jar verify/CheckUpload.java
# Test-only Python WebSocket server and independent reader (BSD-3-Clause).
ws="$RUNNER_TEMP/websockets-15.0.1-py3-none-any.whl"
curl -fsSL --retry 3 https://files.pythonhosted.org/packages/fa/a8/5b41e0da817d64113292ab1f8247140aac61cbf6cfd085d6a0fa77f4984f/websockets-15.0.1-py3-none-any.whl -o "$ws"
echo "f7a866fbc1e97b5c617ee4116daaa09b722101d4a3c170c787450ba409f9736f  $ws" | sha256sum -c -
PYTHONPATH="$ws" python3 smoke.py
