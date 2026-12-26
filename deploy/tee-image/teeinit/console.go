package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// console queues lines for the serial port. The port moves about 11 KB/s and a write to it blocks
// while it is behind, so nexus must never wait for it: under load its own work would stall on a log
// line. Ordinary lines that do not fit are dropped, then warnings and errors; key events (boot
// measurements, keys, attestation, configuration) are few and are always kept and written first.
type console struct {
	mu              sync.Mutex
	wake            chan struct{}
	queues          [3][][]byte // by class
	size            int         // bytes queued in the two classes that can be dropped
	dropped         int         // not reported yet
	droppedTotal    int
	writing         bool
	limit, reserved int // bytes queued at most; the last `reserved` of them are for urgent lines
}

type class int

const (
	key class = iota
	urgent
	ordinary
)

func newConsole(limit, reserved int) *console {
	return &console{wake: make(chan struct{}, 1), limit: limit, reserved: reserved}
}

var out = newConsole(512<<10, 128<<10)

func (c *console) put(line string, as class) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if as != key {
		room := c.limit - c.size
		if as == ordinary {
			room -= c.reserved
		}
		if len(line)+1 > room {
			c.dropped++
			c.droppedTotal++
			return
		}
		c.size += len(line) + 1
	}
	c.queues[as] = append(c.queues[as], append([]byte(line), '\n'))
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *console) next() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writing = true
	if len(c.queues[key]) == 0 && c.dropped > 0 {
		b := fmt.Appendf(nil, "teeinit: %d log lines dropped, the console is too slow for them\n", c.dropped)
		c.dropped = 0
		return b
	}
	for as := range c.queues {
		if q := c.queues[as]; len(q) > 0 {
			c.queues[as] = q[1:]
			if class(as) != key {
				c.size -= len(q[0])
			}
			return q[0]
		}
	}
	c.writing = false
	return nil
}

func (c *console) run(w io.Writer) {
	for {
		b := c.next()
		if b == nil {
			<-c.wake
			continue
		}
		_, _ = w.Write(b)
	}
}

func (c *console) droppedLines() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.droppedTotal
}

// drain waits until everything queued is written, at most for d.
func (c *console) drain(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		c.mu.Lock()
		idle := !c.writing && c.dropped == 0
		for _, q := range c.queues {
			idle = idle && len(q) == 0
		}
		c.mu.Unlock()
		if idle {
			return
		}
	}
}

func startConsole() { go out.run(os.Stdout) }
