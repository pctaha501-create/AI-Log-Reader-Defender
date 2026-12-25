package collector

import (
	"bytes"
	"fmt"
)

const maxCollectorCommandOutputBytes = 64 << 20

type limitedOutput struct {
	buffer bytes.Buffer
	limit  int
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if w.buffer.Len()+len(p) > w.limit {
		return 0, fmt.Errorf("collector command output exceeds %d MiB limit", w.limit>>20)
	}
	return w.buffer.Write(p)
}

func (w *limitedOutput) Bytes() []byte { return w.buffer.Bytes() }
