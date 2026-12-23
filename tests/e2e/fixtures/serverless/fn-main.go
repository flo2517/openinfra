package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Test image for the live function tests. The body (hex in OI_INVOKE_BODY) picks the mode.
// Default mode prints "ok:<body>|net=..|ro=..|tmp=.." with the sandbox facts.
func main() {
	body, _ := hex.DecodeString(os.Getenv("OI_INVOKE_BODY"))
	switch string(body) {
	case "sleep":
		time.Sleep(60 * time.Second)
		return
	case "alloc":
		buf := make([]byte, 256<<20)
		for i := range buf {
			buf[i] = 1
		}
		fmt.Print("allocated")
		return
	case "proc":
		status, _ := os.ReadFile("/proc/self/status")
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Cap") || strings.HasPrefix(line, "NoNewPrivs") {
				fmt.Println(line)
			}
		}
		return
	}
	netState := "closed"
	if c, err := net.DialTimeout("tcp", "1.1.1.1:53", time.Second); err == nil {
		c.Close()
		netState = "open"
	}
	ro := "no"
	if f, err := os.Create("/rootfile"); err != nil {
		ro = "yes"
	} else {
		f.Close()
	}
	tmp := "exec"
	if self, err := os.Open("/fn"); err == nil {
		defer self.Close()
		if dst, err := os.OpenFile("/tmp/fn-copy", os.O_CREATE|os.O_WRONLY, 0o755); err == nil {
			io.Copy(dst, self)
			dst.Close()
			if err := exec.Command("/tmp/fn-copy").Run(); err != nil {
				tmp = "noexec"
			}
		} else {
			tmp = "unwritable"
		}
	}
	fmt.Printf("ok:%s|net=%s|ro=%s|tmp=%s", body, netState, ro, tmp)
}
