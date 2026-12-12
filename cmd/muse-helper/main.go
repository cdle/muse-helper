package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"muse-helper/internal/cli"
)

var version = "dev"

func main() {
	if err := cli.Run(os.Args[1:], version, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "muse-helper:", err)
		os.Exit(1)
	}
}
