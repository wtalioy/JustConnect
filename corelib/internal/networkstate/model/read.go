package model

import (
	"errors"
	"fmt"
	"syscall"
)

// ReadError identifies a native snapshot operation without logging addresses or raw OS messages.
type ReadError struct {
	Stage string
	Err   error
}

func (e *ReadError) Unwrap() error { return e.Err }

func (e *ReadError) Error() string {
	if code, ok := errors.AsType[syscall.Errno](e.Err); ok {
		return fmt.Sprintf("%s errno=%d", e.Stage, code)
	}
	return e.Stage
}
