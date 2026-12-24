// Command solcrypt-native is the standalone SolCrypt native messaging host.
package main

import "github.com/apv022/solcrypt/internal/nativehost"

var version = "dev"

func main() { nativehost.Main(version) }
