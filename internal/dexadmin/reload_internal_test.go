package dexadmin

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestTheConnectionRefusesStreams(t *testing.T) {
	stream, err := (&reloadingConn{}).NewStream(context.Background(), nil, "/x")
	if stream != nil || status.Code(err) != codes.Unimplemented {
		t.Errorf("NewStream = %v, %v; want Unimplemented", stream, err)
	}
}
