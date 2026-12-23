#!/usr/bin/env bash
# ACINQ 0.26.0. Extract only the native bitcoin-core/secp256k1 JNI library.
# The Kotlin and Android framework wrappers are not used.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/secp
cd build/secp
case "$1" in
 android) archive=android.aar; sha=8ab465d698cb3bed314179bc8771bc25b0df2f652c9f17d098e96429905d1dc6 ;;
 jvm-linux) archive=jvm-linux.jar; sha=849518096acb536913cc76afef8d4603424f4a5e677b9aaf77b34ec5002176c4 ;;
 *) exit 1 ;;
esac
if [[ ! -f "$archive" ]]; then
  curl -fsSL --retry 3 "https://repo.maven.apache.org/maven2/fr/acinq/secp256k1/secp256k1-kmp-jni-$1/0.26.0/secp256k1-kmp-jni-$1-0.26.0.${archive##*.}" -o "$archive.tmp"
  mv "$archive.tmp" "$archive"
fi
echo "$sha  $archive" | sha256sum -c -
if [[ "$1" == android ]]; then
  for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    mkdir -p "lib/$abi"
    unzip -ojq "$archive" "jni/$abi/libsecp256k1-jni.so" -d "lib/$abi"
  done
else
  unzip -ojq "$archive" "*/linux-$(uname -m)/libsecp256k1-jni.so" -d .
fi
