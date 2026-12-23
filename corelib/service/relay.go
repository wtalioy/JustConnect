package service

import (
	"errors"
	"io"
	"net"
	"sync"
)

// Both directions together use the space of one io.Copy fallback buffer.
type streamBuffer [16 << 10]byte

var streamBuffers = sync.Pool{New: func() any { return new(streamBuffer) }}

func relayStream(client io.Writer, reader io.Reader, target net.Conn, fail func(error)) {
	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			_ = target.Close()
			if closer, ok := client.(io.Closer); ok {
				_ = closer.Close()
			}
		})
	}
	var upstream sync.WaitGroup
	upstream.Add(1)
	go func() {
		defer upstream.Done()
		relayDirection(target, reader, abort, fail)
	}()
	relayDirection(client, target, abort, fail)
	upstream.Wait()
}

func relayDirection(dst io.Writer, src io.Reader, abort func(), fail func(error)) {
	var relayErr error
	defer func() {
		if recover() != nil {
			relayErr = errors.New("proxy relay panicked")
			if fail != nil {
				fail(relayErr)
			}
		}
		if relayErr != nil {
			abort()
		}
	}()
	buffer := streamBuffers.Get().(*streamBuffer)
	defer streamBuffers.Put(buffer)
	// Managed tunnels cannot splice. bufio.WriteTo uses small reads and TCP.ReadFrom allocates its own buffer.
	in, out := src, dst
	if _, ok := src.(io.WriterTo); ok {
		in = struct{ io.Reader }{src}
	}
	if _, ok := dst.(io.ReaderFrom); ok {
		out = struct{ io.Writer }{dst}
	}
	_, relayErr = io.CopyBuffer(out, in, buffer[:])
	// EOF ends one direction while the peer can still be preparing its response.
	if relayErr == nil {
		if conn, ok := dst.(interface{ CloseWrite() error }); ok {
			relayErr = conn.CloseWrite()
		}
	}
	if conn, ok := src.(interface{ CloseRead() error }); ok {
		_ = conn.CloseRead()
	}
}
