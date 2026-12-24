#!/bin/bash
# CI only: Freeman Market's real page in Chrome on a throwaway Android, signed in with the built SolCrypt app.
#   run.sh <freemanmarket checkout with app/dist built>
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]]
freeman=$(realpath "$1")
cd "$(dirname "$0")"
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
image='system-images;android-35;google_apis;x86_64'
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" emulator platform-tools "$image" >/dev/null
export ANDROID_AVD_HOME="$RUNNER_TEMP/avds"
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd -p "$ANDROID_AVD_HOME/disposable.avd" -n disposable -k "$image"
echo 'disk.dataPartition.size=2048M' >> "$ANDROID_AVD_HOME/disposable.avd/config.ini"
sudo chown "$(id -u)" /dev/kvm
emulator -avd disposable -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader -memory 4096 >"$RUNNER_TEMP/emulator.log" 2>&1 &
pid=$!
trap 'tail -5 "$RUNNER_TEMP/emulator.log"; kill "$pid" 2>/dev/null || true' EXIT

# The seed, and a certificate for the one relay, trusted by this emulator only.
work=$(mktemp -d)
mkdir "$work/classes"
javac --release 8 -cp "$TC/android.jar:../../android/build/classes:../../android/build/bcprov-jdk15to18-1.87.jar" -d "$work/classes" SeedIdentity.java ../../android/trial/app/solcrypt/Trial.java
aapt2 link -I "$TC/android.jar" --manifest AndroidManifest.xml --min-sdk-version 26 --target-sdk-version 35 -o "$work/unsigned.apk"
d8 --lib "$TC/android.jar" --min-api 26 --output "$work" $(find "$work/classes" -name '*.class')
(cd "$work" && zip -q unsigned.apk classes.dex)
apksigner sign --ks "$TC/debug.keystore" --ks-pass pass:android --out "$work/seed.apk" "$work/unsigned.apk"
host=relay.solcrypt.test
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=SolCrypt throwaway test' -keyout "$work/ca.key" -out "$work/ca.pem" -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$host" -keyout "$work/relay.key" -out "$work/relay.csr" 2>/dev/null
openssl x509 -req -in "$work/relay.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile <(echo "subjectAltName=DNS:$host") -out "$work/relay.pem" 2>/dev/null
ca="$work/$(openssl x509 -subject_hash_old -noout -in "$work/ca.pem").0"
cp "$work/ca.pem" "$ca"

kill -0 "$pid"
timeout 150 adb wait-for-device
timeout 240 bash -c 'until adb shell getprop sys.boot_completed | grep -q 1; do sleep 2; done'
[[ $(adb shell getprop ro.kernel.qemu | tr -d '\r') == 1 ]]
for attempt in 1 2 3; do
  adb root || true
  timeout 40 adb wait-for-device
  if [[ $(adb shell id -u | tr -d '\r') == 0 ]]; then break; fi
  sleep 2
done
[[ $(adb shell id -u | tr -d '\r') == 0 ]]
adb push "$ca" /data/local/tmp/ >/dev/null
adb shell "set -e
  mkdir /data/local/tmp/ca
  cp /apex/com.android.conscrypt/cacerts/* /data/local/tmp/ca/
  mount -t tmpfs tmpfs /system/etc/security/cacerts
  cp /data/local/tmp/ca/* /data/local/tmp/$(basename "$ca") /system/etc/security/cacerts/
  chown root:root /system/etc/security/cacerts/*
  chmod 644 /system/etc/security/cacerts/*
  chcon u:object_r:system_file:s0 /system/etc/security/cacerts/*
  for z in \$(pidof zygote) \$(pidof zygote64); do nsenter --mount=/proc/\$z/ns/mnt -- /system/bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts; done
  (cat /system/etc/hosts; echo '10.0.2.2 $host') > /data/local/tmp/hosts
  chmod 644 /data/local/tmp/hosts
  chcon u:object_r:system_file:s0 /data/local/tmp/hosts
  mount --bind /data/local/tmp/hosts /system/etc/hosts"
adb shell wm size 720x1440
adb shell wm density 240
for s in window_animation_scale transition_animation_scale animator_duration_scale; do adb shell settings put global $s 0; done
adb shell settings put system screen_off_timeout 1800000
adb shell input keyevent 82
adb install --no-incremental ../../android/build/solcrypt.apk
adb install --no-incremental "$work/seed.apk"
adb shell am instrument -w test.nip46/app.solcrypt.SeedIdentity
npm install --no-save --no-audit --no-fund --ignore-scripts --prefix "$work" playwright-core@1.56.0 >/dev/null
sudo sysctl -qw net.ipv4.ip_unprivileged_port_start=443
PLAYWRIGHT="$work/x.js" RELAY_HOST=$host RELAY_KEY="$work/relay.key" RELAY_CERT="$work/relay.pem" TRIAL_APK="$PWD/../../android/build/solcrypt-trial.apk" node phone.mjs "$freeman"
