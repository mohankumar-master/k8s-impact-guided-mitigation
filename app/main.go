// tenant application stub: serves its ports, calls its declared downstream services and Kubernetes API objects,
// and prints one JSON line per second with the number of successful and failed operations per dependency.
// "check" mode answers batches of TCP reachability questions read from stdin.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type cnt struct{ Ok, Fail int }

var (
	mu  sync.Mutex
	tab = map[string]*cnt{}
)

func rec(k string, ok bool) {
	mu.Lock()
	defer mu.Unlock()
	c := tab[k]
	if c == nil {
		c = &cnt{}
		tab[k] = c
	}
	if ok {
		c.Ok++
	} else {
		c.Fail++
	}
}

const sa = "/var/run/secrets/kubernetes.io/serviceaccount/"

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func check() {
	type P struct {
		I int    `json:"i"`
		A string `json:"a"`
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var b struct {
			T int `json:"t"`
			P []P `json:"p"`
		}
		if json.Unmarshal(sc.Bytes(), &b) != nil {
			continue
		}
		out := map[int]int{}
		var m sync.Mutex
		var wg sync.WaitGroup
		for _, p := range b.P {
			wg.Add(1)
			go func(p P) {
				defer wg.Done()
				c, err := net.DialTimeout("tcp", p.A, time.Duration(b.T)*time.Millisecond)
				v := 0
				if err == nil {
					c.Close()
					v = 1
				}
				m.Lock()
				out[p.I] = v
				m.Unlock()
			}(p)
		}
		wg.Wait()
		s, _ := json.Marshal(out)
		fmt.Println(string(s))
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		check()
		return
	}
	for _, p := range split(os.Getenv("PORTS")) {
		l, err := net.Listen("tcp", ":"+p)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err == nil {
					c.Write([]byte("ok"))
					c.Close()
				}
			}
		}()
	}
	for _, t := range split(os.Getenv("CALLS")) {
		go func(t string) {
			for {
				s := time.Now()
				c, err := net.DialTimeout("tcp", t, 300*time.Millisecond)
				ok := false
				if err == nil {
					b := make([]byte, 2)
					c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
					n, _ := c.Read(b)
					ok = n == 2
					c.Close()
				}
				rec(t, ok)
				if d := 200*time.Millisecond - time.Since(s); d > 0 {
					time.Sleep(d)
				}
			}
		}(t)
	}
	if a := split(os.Getenv("API")); len(a) > 0 {
		pool := x509.NewCertPool()
		if ca, err := os.ReadFile(sa + "ca.crt"); err == nil {
			pool.AppendCertsFromPEM(ca)
		}
		cl := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		host := "https://" + os.Getenv("KUBERNETES_SERVICE_HOST") + ":" + os.Getenv("KUBERNETES_SERVICE_PORT")
		for _, p := range a {
			go func(p string) {
				for {
					tok, _ := os.ReadFile(sa + "token")
					rq, _ := http.NewRequest("GET", host+p, nil)
					rq.Header.Set("Authorization", "Bearer "+string(tok))
					rq.Header.Set("User-Agent", "tenant-app/1.0")
					rs, err := cl.Do(rq)
					if err == nil {
						rs.Body.Close()
					}
					rec("api:"+p, err == nil && rs.StatusCode == 200)
					time.Sleep(2 * time.Second)
				}
			}(p)
		}
	}
	for range time.Tick(time.Second) {
		mu.Lock()
		s, _ := json.Marshal(map[string]any{"t": time.Now().UnixMilli(), "c": tab})
		tab = map[string]*cnt{}
		mu.Unlock()
		fmt.Println(string(s))
	}
}
