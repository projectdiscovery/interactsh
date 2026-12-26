package storage

import "github.com/projectdiscovery/utils/errkit"

var ErrCorrelationIdNotFound = errkit.New("could not get correlation-id from cache")

// ErrSessionBufferFull is returned when storing an interaction would take the
// data already buffered for a correlation-id past Options.MaxSessionSize.
var ErrSessionBufferFull = errkit.New("interaction buffer for correlation-id is full")

// ErrInvalidSecretKey is returned when the secret key presented for a
// correlation-id does not match the one stored at registration. It is
// distinguishable from ErrCorrelationIdNotFound so callers can tell "wrong
// session" apart from "no such session".
var ErrInvalidSecretKey = errkit.New("invalid secret key passed for correlation-id")
