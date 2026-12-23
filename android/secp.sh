#!/usr/bin/env bash
# Sourced by build.sh and test.sh after changing into android/.
# Use the Java 8 artifact, with no multi-release classes or native library.
bc=build/bcprov-jdk15to18-1.87.jar
if [[ ! -f "$bc" ]]; then
  tmp=$(mktemp build/bc.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL --retry 3 "https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk15to18/1.87/${bc##*/}" -o "$tmp"
  mv "$tmp" "$bc"
  trap - EXIT
fi
echo "0f1ae1e90adbdf1804f53c5bd3b5e43085ae367c0bd82f1035911a810d9e796d  $bc" | sha256sum -c -
