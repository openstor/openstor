package xl

import "testing"

func TestInvalidateParentWireValuesCarryEpochAndNeverDeadRevision(t *testing.T) {
	v := invalidateParentValues("iam", "alice", "", "epoch-123", 77)
	if v.Get(PeerRESTParentKind) != "iam" || v.Get(PeerRESTParentUser) != "alice" || v.Get(PeerRESTRevision) != "77" {
		t.Fatalf("unexpected base wire values: %v", v)
	}
	if got := v.Get(PeerRESTParentEpoch); got != "epoch-123" {
		t.Fatalf("parent-epoch not transmitted on wire: %q", got)
	}
	if _, present := v["provider-revision"]; present {
		t.Fatal("dead provider-revision query parameter must not be sent")
	}
	empty := invalidateParentValues("root", "", "", "", 5)
	if _, present := empty["parent-epoch"]; present {
		t.Fatal("empty parent-epoch must be omitted")
	}
}
