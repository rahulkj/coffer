// Command loadtest drives concurrent secret reads at a running cofferd
// and reports latency percentiles + throughput. It is the harness behind
// docs/LOAD-TEST.md — kept in-tree so anyone can reproduce the numbers.
//
// Usage (env): BASE=http://127.0.0.1:8080, token file via the TOKENS
// variable (one bearer token per line), CONC=100 TOTAL=20000 loadtest
//
// Each worker loops {pick random token, GET random /prod/s<0..9>, record
// latency}. Tokens are bearer tokens for users with read on /prod (seed
// them however you like — direct SQL inserts are fine for a load rig).
// Stdlib only; no module deps beyond the standard library.
package main

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	base := os.Getenv("BASE")        // http://127.0.0.1:18099
	tokenFile := os.Getenv("TOKENS") // one token per line
	concurrency, _ := strconv.Atoi(os.Getenv("CONC"))
	total, _ := strconv.Atoi(os.Getenv("TOTAL")) // default conc*200
	if total == 0 {
		total = concurrency * 200
	}
	f, err := os.Open(tokenFile)
	if err != nil {
		panic(err)
	}
	var tokens []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if t := sc.Text(); t != "" {
			tokens = append(tokens, t)
		}
	}
	f.Close()
	fmt.Printf("workers=%d total=%d tokens=%d base=%s\n", concurrency, total, len(tokens), base)

	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: concurrency, MaxIdleConns: concurrency}}
	var idx atomic.Int64
	var okCount, errCount atomic.Int64
	statuses := map[int]int{}
	var mu sync.Mutex
	lat := make([]float64, 0, total)
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			// xorshift rand per worker
			state := uint64(seed*2654435761 + 12345)
			next := func(n int) int {
				state ^= state << 13
				state ^= state >> 7
				state ^= state << 17
				return int(state % uint64(n))
			}
			for {
				i := idx.Add(1) - 1
				if i >= int64(total) {
					return
				}
				tok := tokens[next(len(tokens))]
				path := fmt.Sprintf("/api/v1/secrets/prod/s%d", next(10))
				reqStart := time.Now()
				req, _ := http.NewRequest("GET", base+path, nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				resp, err := client.Do(req)
				latMs := float64(time.Since(reqStart)) / float64(time.Millisecond)
				mu.Lock()
				lat = append(lat, latMs)
				mu.Unlock()
				if err != nil {
					errCount.Add(1)
					continue
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				mu.Lock()
				statuses[resp.StatusCode]++
				mu.Unlock()
				if resp.StatusCode == 200 {
					okCount.Add(1)
				} else {
					errCount.Add(1)
				}
			}
		}(int64(w + 1))
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	sort.Float64s(lat)
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat))*p)]
	}
	var sum float64
	for _, v := range lat {
		sum += v
	}
	fmt.Printf("elapsed=%.2fs rps=%.0f ok=%d err=%d statuses=%v\n", elapsed, float64(total)/elapsed, okCount.Load(), errCount.Load(), statuses)
	if len(lat) > 0 {
		fmt.Printf("latency ms: mean=%.2f p50=%.2f p90=%.2f p99=%.2f max=%.2f\n", sum/float64(len(lat)), pct(0.50), pct(0.90), pct(0.99), lat[len(lat)-1])
	}
	_ = math.MaxInt
}
