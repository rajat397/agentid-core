package agentid

import "testing"

func TestEvidenceVerifyExitCode(t *testing.T) {
	cases := []struct {
		name       string
		hasFailure bool
		pqPending  int
		unverified bool
		want       int
	}{
		{"clean", false, 0, false, 0},
		{"pending pq is not success", false, 1, false, 3},
		{"failure wins over pending", true, 2, false, 1},
		{"unverified is 2 not success", false, 0, true, 2},
		{"unverified wins over pending", false, 1, true, 2},
		{"failure wins over unverified", true, 1, true, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceVerifyExitCode(tc.hasFailure, tc.pqPending, tc.unverified); got != tc.want {
				t.Fatalf("exit = %d want %d", got, tc.want)
			}
		})
	}
}
