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
adb shell wm size 1080x2160
adb shell wm density 280
adb shell input keyevent 82
adb shell svc wifi disable
adb shell svc data disable
adb install ../../android/build/solcrypt.apk
adb install client.apk
adb install amethyst.apk
adb shell am instrument -w test.nip55/app.solcrypt.Seed
python3 smoke.py || {
  adb logcat -d -s FixtureCheck:D | tail -15
  exit 1
}
