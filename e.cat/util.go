package main

import (
	"strconv"
	"strings"
)

func atoiSh(s string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(s, "sh"))
	return n
}

func join(a []string, sep string) string {
	return strings.Join(a, sep)
}
