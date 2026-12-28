package server

import (
	"net/url"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

func TestNewStorageAPIForXLUsesRemoteRESTClient(t *testing.T) {
	remote := types.Endpoint{URL: &url.URL{Scheme: "http", Host: "127.0.0.1:9000", Path: "/data"}}

	api, err := testApp.newStorageAPIForXL(remote, true)
	if err != nil {
		t.Fatalf("newStorageAPIForXL(remote): %v", err)
	}
	if _, ok := api.(*xl.StorageRESTClient); !ok {
		t.Fatalf("remote endpoint must use *xl.StorageRESTClient, got %T", api)
	}
}
