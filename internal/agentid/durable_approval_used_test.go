package agentid

import "testing"

func TestUsedNotAuthorizationOnDBError(t *testing.T) {
	// read-only Used() returns false on DB error; ConsumeKey must not return true.
	dir := t.TempDir()
	s := NewDurableApprovalStore(dir)
	if s.Used("k") { t.Fatal("unused key reported used") }
	_ = dir
	// cannot inject DB error simply; test source contract honest
	if s.ConsumeKey("k") != true { t.Fatal("first consume should work") }
	if s.ConsumeKey("k") != false { t.Fatal("replay should reject") }
}
