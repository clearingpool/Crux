package main

//go:generate go tool bpf2go -cc clang -type event monitor ./monitor.c -- -I. -O2 -g
//go:generate go tool bpf2go -cc clang lsm ./lsm.c -- -I. -O2 -g
