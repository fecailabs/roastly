package banner

import (
	"fmt"
	"io"
)

const Version = "0.1.0"

const art = ` ____    ___      _     ____   _____  _      __   __
|  _ \  / _ \    / \   / ___| |_   _| | |     \ \ / /
| |_) | | | | |  / _ \   \___ \   | |  | |       \ V /
|  _ < | |_| | / ___ \  ___) |   | |  | |___    | |
|_| \_\  \___/ /_/   \_\ |____/   |_|  |_____|   |_|`

func Print(w io.Writer, color bool) {
	if color {
		fmt.Fprintf(w, "\x1b[36m%s\x1b[0m\n", art)
	} else {
		fmt.Fprintln(w, art)
	}
	fmt.Fprintf(w, "\nroastly %s - Kerberoasting and AS-REP roast auditor\n", Version)
	fmt.Fprintln(w, "Authorised use only: run it solely against systems you are permitted to assess.")
}
